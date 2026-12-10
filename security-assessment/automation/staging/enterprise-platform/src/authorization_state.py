"""Transactional authorization integration.

Development implementation. Authentication providers must
be installed by trusted application infrastructure.

No assessment execution or operational policy activation
is implemented by this module.
"""

import time

from authorization import (
    AuthorizationEngine,
    AuthorizationPolicy,
    AuthorizationError,
    valid_timestamp,
)

from state import (
    SQLiteStateStore,
    StateError,
    RevisionConflict,
    canonical_json,
    digest,
    utc_now,
    require,
)


AUTHORIZATION_SCHEMA_VERSION = 1


class AuthorizationStateStore(SQLiteStateStore):

    def __init__(
        self,
        path,
        organization,
        *,
        principal_provider,
        identity_provider,
        create=False,
        timeout=5.0,
        clock=time.time,
    ):
        self._principal_provider = principal_provider
        self._identity_provider = identity_provider
        self._clock = clock

        super().__init__(
            path,
            organization,
            create=create,
            timeout=timeout,
        )

    def _initialize(self):
        super()._initialize()

        with self._transaction():

            self.db.execute(
                """
                INSERT INTO metadata (key, value)
                VALUES (?, ?)
                """,
                (
                    "authorization_schema_version",
                    str(AUTHORIZATION_SCHEMA_VERSION),
                ),
            )

            self.db.execute("""
                CREATE TABLE authorization_decisions (
                    endpoint_id TEXT NOT NULL,
                    endpoint_revision INTEGER NOT NULL,
                    operation TEXT NOT NULL,
                    policy_revision TEXT NOT NULL,
                    evidence_id TEXT UNIQUE,
                    decided_at REAL NOT NULL,
                    valid_until REAL NOT NULL,
                    decision_document TEXT NOT NULL,
                    PRIMARY KEY (
                        endpoint_id,
                        endpoint_revision
                    ),
                    FOREIGN KEY (
                        endpoint_id,
                        endpoint_revision
                    )
                    REFERENCES authorization_events (
                        endpoint_id,
                        endpoint_revision
                    ),
                    FOREIGN KEY (policy_revision)
                    REFERENCES configuration_revisions (
                        revision
                    )
                )
            """)

    def _validate_database(self):
        super()._validate_database()

        row = self.db.execute(
            """
            SELECT value
            FROM metadata
            WHERE key = ?
            """,
            ("authorization_schema_version",),
        ).fetchone()

        require(
            row is not None
            and row["value"]
            == str(AUTHORIZATION_SCHEMA_VERSION),
            "Unsupported authorization schema version",
        )

        table = self.db.execute("""
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
            AND name = 'authorization_decisions'
        """).fetchone()

        require(
            table is not None,
            "Authorization decision ledger missing",
        )

    def _build_policy(self, revision):
        configs = self.get_configuration(revision)

        require(
            digest(configs) == revision,
            "Configuration revision mismatch",
        )

        enrollment = configs["enrollment-policy.json"]
        organization = configs["organization.json"][
            "organization"
        ]

        policy = AuthorizationPolicy(
            revision=revision,
            customer_id=organization["customer_id"],
            environment=organization["environment"],
            approved_networks=tuple(
                enrollment["networks"]["approved"]
            ),
            supported_operating_systems=frozenset(
                enrollment["discovery"][
                    "supported_operating_systems"
                ]
            ),
            max_evidence_age_seconds=enrollment[
                "freshness"
            ]["max_collection_age_seconds"],
            automatic_approval_enabled=False,
            automatic_approval_exceptions=frozenset(),
        )

        return policy, enrollment

    def authorize(
        self,
        endpoint_id,
        operation,
        credential,
        reason,
        expected_revision,
        policy_revision,
        *,
        evidence=None,
        proposed_address=None,
        proposed_operating_system=None,
    ):
        """Evaluate and persist an authorization request.

        Callers cannot submit precomputed decisions.
        The policy revision is a development snapshot,
        not an operationally authorized configuration.
        """

        require(
            operation != "automatic_approve",
            "Automatic approval integration disabled",
        )

        require(
            type(expected_revision) is int
            and expected_revision >= 1,
            "Invalid expected revision",
        )

        with self._transaction():

            previous = self._read_endpoint(endpoint_id)

            if previous["revision"] != expected_revision:
                raise RevisionConflict(
                    "Endpoint revision conflict"
                )

            policy, enrollment = self._build_policy(
                policy_revision
            )

            if operation == "approve":
                require(
                    enrollment["authorization"]["mode"]
                    != "discovery_only",
                    "Discovery-only policy prohibits approval",
                )

                require(
                    enrollment["discovery"]["enabled"],
                    "Endpoint discovery disabled",
                )

            record = self._registry_projection(previous)
            record["revision"] = previous["revision"]

            engine = AuthorizationEngine(
                self._principal_provider,
                self._identity_provider,
                policy,
                self._clock,
            )

            decision = engine.decide(
                record,
                operation,
                credential,
                reason,
                expected_revision,
                evidence=evidence,
                proposed_address=proposed_address,
                proposed_operating_system=(
                    proposed_operating_system
                ),
            )

            now = self._clock()

            require(
                valid_timestamp(now)
                and decision["decided_at"] <= now
                and now < decision["valid_until"],
                "Authorization decision expired",
            )

            require(
                decision["policy_revision"]
                == policy_revision,
                "Authorization policy mismatch",
            )

            require(
                decision["previous_record"] == record,
                "Authorization previous state mismatch",
            )

            require(
                decision["assessment_execution_authorized"]
                is False,
                "Unexpected assessment authorization",
            )

            if not decision["changed"]:
                return {
                    **decision,
                    "persisted": False,
                    "current_record": previous,
                }

            proposed = decision["proposed_record"]

            require(
                proposed["revision"]
                == expected_revision + 1,
                "Invalid proposed revision",
            )

            self._validate_record(
                self._registry_projection(proposed)
            )

            evidence_id = decision["evidence_id"]

            if evidence_id is not None:

                consumed = self.db.execute(
                    """
                    SELECT evidence_id
                    FROM authorization_decisions
                    WHERE evidence_id = ?
                    """,
                    (evidence_id,),
                ).fetchone()

                require(
                    consumed is None,
                    "Identity evidence already consumed",
                )

            # Prevent multiple verified identities from
            # claiming the same address in this scope.
            if proposed["identity_verified"]:

                conflict = self.db.execute(
                    """
                    SELECT endpoint_id
                    FROM endpoints
                    WHERE customer_id = ?
                    AND environment = ?
                    AND approved_address = ?
                    AND identity_verified = 1
                    AND endpoint_id <> ?
                    """,
                    (
                        proposed["customer_id"],
                        proposed["environment"],
                        proposed["approved_address"],
                        endpoint_id,
                    ),
                ).fetchone()

                require(
                    conflict is None,
                    "Verified endpoint address conflict",
                )

            updated = self.db.execute(
                """
                UPDATE endpoints
                SET approved_address = ?,
                    operating_system = ?,
                    identity_verified = ?,
                    authorization = ?,
                    revision = revision + 1,
                    updated_at = ?
                WHERE endpoint_id = ?
                AND customer_id = ?
                AND environment = ?
                AND revision = ?
                """,
                (
                    proposed["approved_address"],
                    proposed["operating_system"],
                    int(proposed["identity_verified"]),
                    proposed["authorization"],
                    utc_now(),
                    endpoint_id,
                    self.organization["customer_id"],
                    self.organization["environment"],
                    expected_revision,
                ),
            )

            if updated.rowcount != 1:
                raise RevisionConflict(
                    "Endpoint revision conflict"
                )

            current = self._read_endpoint(endpoint_id)

            projection = self._registry_projection(current)
            projection["revision"] = current["revision"]

            require(
                projection == proposed,
                "Persisted state differs from decision",
            )

            self._append_event(
                operation,
                previous,
                current,
                decision["actor"],
                decision["reason"],
            )

            self.db.execute(
                """
                INSERT INTO authorization_decisions (
                    endpoint_id,
                    endpoint_revision,
                    operation,
                    policy_revision,
                    evidence_id,
                    decided_at,
                    valid_until,
                    decision_document
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    endpoint_id,
                    current["revision"],
                    operation,
                    policy_revision,
                    evidence_id,
                    decision["decided_at"],
                    decision["valid_until"],
                    canonical_json(decision),
                ),
            )

            # Final checks before transaction commit.
            require(
                self.get_configuration(policy_revision)
                is not None,
                "Configuration snapshot unavailable",
            )

            commit_time = self._clock()

            require(
                valid_timestamp(commit_time)
                and now <= commit_time
                and commit_time < decision["valid_until"],
                "Authorization expired before commit",
            )

        return {
            **decision,
            "persisted": True,
            "current_record": current,
            "operational_policy_authorized": False,
            "assessment_execution_authorized": False,
        }

    def list_decisions(self, endpoint_id):
        self._read_endpoint(endpoint_id)

        rows = self.db.execute(
            """
            SELECT *
            FROM authorization_decisions
            WHERE endpoint_id = ?
            ORDER BY endpoint_revision
            """,
            (endpoint_id,),
        ).fetchall()

        return [dict(row) for row in rows]
