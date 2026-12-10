"""Authenticated configuration lifecycle.

Development-only configuration authority.

Configuration snapshots, approval history and activation
history remain separate from application source code.

An active configuration does not authorize scan execution.
"""

import json
from contextlib import contextmanager
from uuid import uuid4

from authorization import (
    Principal,
    valid_text,
    valid_timestamp,
)

from authorization_state import AuthorizationStateStore

from configuration import validate_configuration

from state import (
    StateError,
    RevisionConflict,
    canonical_json,
    digest,
    require,
)


CONFIGURATION_AUTHORITY_SCHEMA_VERSION = 1

APPROVE_PERMISSION = "configuration.approve"
ACTIVATE_PERMISSION = "configuration.activate"
ROLLBACK_PERMISSION = "configuration.rollback"


class ConfigurationAuthorityStore(AuthorizationStateStore):

    def _initialize(self):
        super()._initialize()

        with self._transaction():

            self.db.execute(
                """
                INSERT INTO metadata (key, value)
                VALUES (?, ?)
                """,
                (
                    "configuration_authority_schema_version",
                    str(CONFIGURATION_AUTHORITY_SCHEMA_VERSION),
                ),
            )

            self.db.execute("""
                CREATE TABLE configuration_approvals (
                    approval_id TEXT PRIMARY KEY,
                    revision TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    approved_at REAL NOT NULL,
                    FOREIGN KEY (revision)
                    REFERENCES configuration_revisions (revision)
                )
            """)

            self.db.execute("""
                CREATE TABLE configuration_activations (
                    generation INTEGER PRIMARY KEY
                        CHECK (generation >= 1),
                    revision TEXT NOT NULL,
                    previous_revision TEXT,
                    approval_id TEXT NOT NULL,
                    operation TEXT NOT NULL
                        CHECK (
                            operation IN (
                                'activate',
                                'rollback'
                            )
                        ),
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    activated_at REAL NOT NULL,
                    FOREIGN KEY (revision)
                    REFERENCES configuration_revisions (revision),
                    FOREIGN KEY (previous_revision)
                    REFERENCES configuration_revisions (revision),
                    FOREIGN KEY (approval_id)
                    REFERENCES configuration_approvals (approval_id)
                )
            """)

            self.db.execute("""
                CREATE TABLE active_configuration (
                    singleton INTEGER PRIMARY KEY
                        CHECK (singleton = 1),
                    generation INTEGER NOT NULL
                        CHECK (generation >= 0),
                    revision TEXT,
                    FOREIGN KEY (revision)
                    REFERENCES configuration_revisions (revision),
                    CHECK (
                        (generation = 0 AND revision IS NULL)
                        OR
                        (generation > 0 AND revision IS NOT NULL)
                    )
                )
            """)

            self.db.execute("""
                INSERT INTO active_configuration (
                    singleton,
                    generation,
                    revision
                )
                VALUES (1, 0, NULL)
            """)

    def _validate_database(self):
        super()._validate_database()

        row = self.db.execute(
            """
            SELECT value
            FROM metadata
            WHERE key = ?
            """,
            ("configuration_authority_schema_version",),
        ).fetchone()

        require(
            row is not None
            and row["value"]
            == str(CONFIGURATION_AUTHORITY_SCHEMA_VERSION),
            "Unsupported configuration authority schema",
        )

        self._read_active()

    def _authenticate_configuration_actor(
        self,
        credential,
        permission,
        reason,
    ):
        require(
            valid_text(reason),
            "Configuration reason required",
        )

        now = self._clock()

        require(
            valid_timestamp(now),
            "Invalid configuration authority clock",
        )

        try:
            principal = self._principal_provider.authenticate(
                credential
            )
        except Exception:
            raise StateError(
                "Configuration authentication failed"
            ) from None

        require(
            isinstance(principal, Principal)
            and valid_text(principal.subject),
            "Configuration authentication failed",
        )

        require(
            principal.customer_id
            == self.organization["customer_id"]
            and principal.environment
            == self.organization["environment"],
            "Configuration principal scope mismatch",
        )

        require(
            isinstance(principal.permissions, frozenset)
            and permission in principal.permissions,
            "Configuration permission missing",
        )

        require(
            valid_timestamp(principal.expires_at)
            and now < principal.expires_at,
            "Configuration principal expired",
        )

        return principal, now

    def _check_expiration(self, principal, started_at):
        now = self._clock()

        require(
            valid_timestamp(now)
            and started_at <= now
            and now < principal.expires_at,
            "Configuration authority expired before commit",
        )

        return now

    def _validated_snapshot(self, revision):
        require(
            isinstance(revision, str)
            and len(revision) == 64
            and all(
                character in "0123456789abcdef"
                for character in revision
            ),
            "Invalid configuration revision",
        )

        configs = self.get_configuration(revision)

        require(
            digest(configs) == revision,
            "Configuration revision integrity failure",
        )

        validate_configuration(configs)

        require(
            configs["organization.json"]["organization"]
            == self.organization,
            "Configuration organization mismatch",
        )

        return configs

    def _read_active(self):
        row = self.db.execute("""
            SELECT generation, revision
            FROM active_configuration
            WHERE singleton = 1
        """).fetchone()

        require(
            row is not None,
            "Active configuration pointer missing",
        )

        active = dict(row)

        require(
            type(active["generation"]) is int
            and active["generation"] >= 0,
            "Invalid configuration generation",
        )

        latest = self.db.execute("""
            SELECT generation, revision
            FROM configuration_activations
            ORDER BY generation DESC
            LIMIT 1
        """).fetchone()

        if active["generation"] == 0:

            require(
                active["revision"] is None
                and latest is None,
                "Invalid initial configuration state",
            )

        else:

            require(
                latest is not None
                and latest["generation"]
                == active["generation"]
                and latest["revision"]
                == active["revision"],
                "Active configuration history mismatch",
            )

            self._validated_snapshot(active["revision"])

        return active

    def get_active_configuration(self):
        active = self._read_active()

        require(
            active["revision"] is not None,
            "No active configuration",
        )

        return {
            **active,
            "configuration": self._validated_snapshot(
                active["revision"]
            ),
            "operational_policy_authorized": False,
            "assessment_execution_authorized": False,
        }

    def approve_configuration(
        self,
        revision,
        credential,
        reason,
    ):
        with self._transaction():

            principal, started_at = (
                self._authenticate_configuration_actor(
                    credential,
                    APPROVE_PERMISSION,
                    reason,
                )
            )

            self._validated_snapshot(revision)

            approval_id = str(uuid4())

            self.db.execute(
                """
                INSERT INTO configuration_approvals (
                    approval_id,
                    revision,
                    actor,
                    reason,
                    approved_at
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    approval_id,
                    revision,
                    principal.subject,
                    reason,
                    started_at,
                ),
            )

            self._check_expiration(
                principal,
                started_at,
            )

        return {
            "approval_id": approval_id,
            "revision": revision,
            "actor": principal.subject,
            "active": False,
            "assessment_execution_authorized": False,
        }

    def activate_configuration(
        self,
        revision,
        approval_id,
        credential,
        reason,
        expected_generation,
        *,
        rollback=False,
    ):
        require(
            type(expected_generation) is int
            and expected_generation >= 0,
            "Invalid expected configuration generation",
        )

        require(
            type(rollback) is bool,
            "Invalid rollback option",
        )

        permission = (
            ROLLBACK_PERMISSION
            if rollback
            else ACTIVATE_PERMISSION
        )

        operation = (
            "rollback"
            if rollback
            else "activate"
        )

        with self._transaction():

            principal, started_at = (
                self._authenticate_configuration_actor(
                    credential,
                    permission,
                    reason,
                )
            )

            active = self._read_active()

            if active["generation"] != expected_generation:
                raise RevisionConflict(
                    "Configuration generation conflict"
                )

            self._validated_snapshot(revision)

            approval = self.db.execute(
                """
                SELECT *
                FROM configuration_approvals
                WHERE approval_id = ?
                """,
                (approval_id,),
            ).fetchone()

            require(
                approval is not None
                and approval["revision"] == revision,
                "Matching configuration approval required",
            )

            require(
                approval["actor"] != principal.subject,
                "Configuration separation of duties required",
            )

            require(
                valid_timestamp(approval["approved_at"])
                and approval["approved_at"] <= started_at,
                "Invalid configuration approval timestamp",
            )

            consumed = self.db.execute(
                """
                SELECT generation
                FROM configuration_activations
                WHERE approval_id = ?
                """,
                (approval_id,),
            ).fetchone()

            require(
                consumed is None,
                "Configuration approval already consumed",
            )

            require(
                revision != active["revision"],
                "Configuration revision already active",
            )

            historical = self.db.execute(
                """
                SELECT generation
                FROM configuration_activations
                WHERE revision = ?
                LIMIT 1
                """,
                (revision,),
            ).fetchone()

            if rollback:

                require(
                    active["generation"] > 0
                    and historical is not None,
                    "Rollback requires historical active revision",
                )

            else:

                require(
                    historical is None,
                    "Historical revision requires explicit rollback",
                )

            generation = expected_generation + 1

            self.db.execute(
                """
                INSERT INTO configuration_activations (
                    generation,
                    revision,
                    previous_revision,
                    approval_id,
                    operation,
                    actor,
                    reason,
                    activated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    generation,
                    revision,
                    active["revision"],
                    approval_id,
                    operation,
                    principal.subject,
                    reason,
                    started_at,
                ),
            )

            updated = self.db.execute(
                """
                UPDATE active_configuration
                SET generation = ?, revision = ?
                WHERE singleton = 1
                AND generation = ?
                """,
                (
                    generation,
                    revision,
                    expected_generation,
                ),
            )

            if updated.rowcount != 1:
                raise RevisionConflict(
                    "Configuration generation conflict"
                )

            self._read_active()

            self._check_expiration(
                principal,
                started_at,
            )

        return {
            "generation": generation,
            "revision": revision,
            "previous_revision": active["revision"],
            "operation": operation,
            "actor": principal.subject,
            "operational_policy_authorized": False,
            "assessment_execution_authorized": False,
        }

    def list_configuration_activations(self):
        rows = self.db.execute("""
            SELECT *
            FROM configuration_activations
            ORDER BY generation
        """).fetchall()

        return [dict(row) for row in rows]

    def _build_policy(self, revision):
        active = self._read_active()

        require(
            active["revision"] is not None,
            "No active configuration",
        )

        require(
            revision == active["revision"],
            "Requested configuration is not active",
        )

        return super()._build_policy(revision)

    def authorize_active(
        self,
        endpoint_id,
        operation,
        credential,
        reason,
        expected_revision,
        expected_generation,
        *,
        evidence=None,
        proposed_address=None,
        proposed_operating_system=None,
    ):
        require(
            type(expected_generation) is int
            and expected_generation >= 1,
            "Invalid expected configuration generation",
        )

        # Acquire the outer write transaction before
        # reading the active configuration pointer.
        #
        # The parent authorization transaction is joined
        # using the nested transaction implementation below.

        with self._transaction():

            active = self._read_active()

            require(
                active["revision"] is not None,
                "No active configuration",
            )

            if active["generation"] != expected_generation:
                raise RevisionConflict(
                    "Configuration generation conflict"
                )

            result = super().authorize(
                endpoint_id,
                operation,
                credential,
                reason,
                expected_revision,
                active["revision"],
                evidence=evidence,
                proposed_address=proposed_address,
                proposed_operating_system=(
                    proposed_operating_system
                ),
            )

            require(
                self._read_active() == active,
                "Active configuration changed",
            )

            if result["persisted"]:

                now = self._clock()

                require(
                    valid_timestamp(now)
                    and result["decided_at"] <= now
                    and now < result["valid_until"],
                    "Authorization expired before outer commit",
                )

        return {
            **result,
            "configuration_generation": active["generation"],
            "configuration_revision": active["revision"],
        }

    def authorize(self, *args, **kwargs):
        raise StateError(
            "Use authorize_active with expected generation"
        )

    @contextmanager
    def _transaction(self):
        # Nested transactions use SQLite savepoints.
        # The outer transaction retains its write lock.

        if self.db.in_transaction:

            savepoint = "sp_" + uuid4().hex

            self.db.execute(
                f"SAVEPOINT {savepoint}"
            )

            try:
                yield
            except BaseException:
                self.db.execute(
                    f"ROLLBACK TO SAVEPOINT {savepoint}"
                )
                self.db.execute(
                    f"RELEASE SAVEPOINT {savepoint}"
                )
                raise
            else:
                self.db.execute(
                    f"RELEASE SAVEPOINT {savepoint}"
                )

        else:

            with super()._transaction():
                yield
