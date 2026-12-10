"""Development provisioning journal and resource binding store.

No external API calls are performed by this module.
Caller-supplied evidence is not operational authorization.
"""

import json
import os
import sqlite3
import time

from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from state import StateError, digest

from greenbone_reconciliation import (
    valid_uuid,
    valid_digest,
    valid_revision,
    valid_text,
    valid_time,
    canonical_address,
    validate_bindings,
)


SCHEMA_VERSION = 1

RESOURCE_KINDS = {"target", "task"}

TERMINAL_STATES = {
    "VERIFIED",
    "ABORTED_BEFORE_SUBMISSION",
}

UNRESOLVED_STATES = {
    "INTENT_RECORDED",
    "SUBMISSION_STARTED",
    "OUTCOME_UNCERTAIN",
}

REQUEST_FIELDS = {
    "endpoint_id",
    "endpoint_revision",
    "address",
    "profile_digest",
    "configuration_generation",
    "configuration_revision",
    "reconciliation_digest",
    "valid_until",
    "resource_kind",
    "expected_binding_revision",
    "resource_specification",
}


class ProvisioningStateError(StateError):
    pass


def check(condition, message):
    if not condition:
        raise ProvisioningStateError(message)


def encode(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def decode(value):
    return json.loads(value)


def validate_scope(scope):
    check(
        isinstance(scope, dict)
        and set(scope) == {
            "customer_id",
            "environment",
        }
        and all(
            valid_text(value)
            for value in scope.values()
        ),
        "Invalid organization scope",
    )


def validate_request(request):
    check(
        isinstance(request, dict)
        and set(request) == REQUEST_FIELDS,
        "Invalid provisioning request fields",
    )

    check(
        valid_uuid(request["endpoint_id"]),
        "Invalid endpoint identifier",
    )

    canonical_address(request["address"])

    check(
        valid_revision(request["endpoint_revision"])
        and valid_revision(
            request["configuration_generation"]
        ),
        "Invalid endpoint or configuration revision",
    )

    for field in (
        "profile_digest",
        "configuration_revision",
        "reconciliation_digest",
    ):
        check(
            valid_digest(request[field]),
            f"Invalid {field}",
        )

    check(
        valid_time(request["valid_until"]),
        "Invalid request expiration",
    )

    check(
        isinstance(request["resource_kind"], str)
        and request["resource_kind"] in RESOURCE_KINDS,
        "Invalid resource kind",
    )

    revision = request["expected_binding_revision"]

    check(
        type(revision) is int and revision >= 0,
        "Invalid expected binding revision",
    )

    specification = request["resource_specification"]

    check(
        isinstance(specification, dict),
        "Invalid resource specification",
    )

    if request["resource_kind"] == "target":

        check(
            set(specification) == {
                "hosts",
                "excluded_hosts",
                "port_list_id",
                "alive_test",
                "credential_ids",
            },
            "Invalid target specification fields",
        )

        check(
            specification["hosts"] == [request["address"]]
            and specification["excluded_hosts"] == []
            and specification["credential_ids"] == [],
            "Unsafe target specification",
        )

        check(
            valid_uuid(specification["port_list_id"])
            and valid_text(specification["alive_test"]),
            "Invalid target configuration",
        )

        check(
            revision == 0,
            "Target creation requires absent binding",
        )

    else:

        check(
            set(specification) == {
                "target_id",
                "scanner_id",
                "scan_configuration_id",
                "schedule_id",
            },
            "Invalid task specification fields",
        )

        check(
            all(
                valid_uuid(specification[field])
                for field in (
                    "target_id",
                    "scanner_id",
                    "scan_configuration_id",
                )
            ),
            "Invalid task resource identifier",
        )

        check(
            specification["schedule_id"] is None,
            "Native scheduling is prohibited",
        )

        check(
            revision >= 1,
            "Task creation requires existing target binding",
        )


SCHEMA = """
CREATE TABLE metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE bindings (
    endpoint_id TEXT PRIMARY KEY,
    endpoint_revision INTEGER NOT NULL CHECK(endpoint_revision >= 1),
    profile_digest TEXT NOT NULL,
    target_id TEXT NOT NULL UNIQUE,
    task_id TEXT UNIQUE,
    revision INTEGER NOT NULL CHECK(revision >= 1)
);

CREATE TABLE operations (
    operation_id TEXT PRIMARY KEY,
    endpoint_id TEXT NOT NULL,
    address TEXT NOT NULL,
    resource_kind TEXT NOT NULL
        CHECK(resource_kind IN ('target', 'task')),
    request_json TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN (
        'INTENT_RECORDED',
        'SUBMISSION_STARTED',
        'OUTCOME_UNCERTAIN',
        'VERIFIED',
        'ABORTED_BEFORE_SUBMISSION'
    )),
    resource_id TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE UNIQUE INDEX one_unresolved_endpoint
ON operations(endpoint_id)
WHERE state IN (
    'INTENT_RECORDED',
    'SUBMISSION_STARTED',
    'OUTCOME_UNCERTAIN'
);

CREATE UNIQUE INDEX one_unresolved_address
ON operations(address)
WHERE state IN (
    'INTENT_RECORDED',
    'SUBMISSION_STARTED',
    'OUTCOME_UNCERTAIN'
);

CREATE TABLE audit_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    operation_id TEXT NOT NULL REFERENCES operations(operation_id),
    event_type TEXT NOT NULL,
    event_time REAL NOT NULL,
    details_json TEXT NOT NULL
);
"""


class ProvisioningStore:

    def __init__(self, path, scope, *, create=False, clock=time.time):
        validate_scope(scope)

        self.path = Path(path).resolve()
        self.scope = decode(encode(scope))
        self.clock = clock
        self.connection = None

        if create:
            # Exclusive creation: never overwrite an existing store.
            descriptor = os.open(
                self.path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
            os.close(descriptor)
        else:
            check(
                self.path.is_file(),
                "Provisioning database missing",
            )

        try:
            self.connection = sqlite3.connect(
                self.path.as_uri() + "?mode=rw",
                uri=True,
                isolation_level=None,
                timeout=5,
            )

            self.connection.row_factory = sqlite3.Row

            self.connection.execute(
                "PRAGMA foreign_keys = ON"
            )

            self.connection.execute(
                "PRAGMA synchronous = FULL"
            )

            if create:
                self.connection.executescript(
                    "BEGIN IMMEDIATE;\n" + SCHEMA
                )

                self.connection.executemany(
                    "INSERT INTO metadata VALUES (?, ?)",
                    [
                        ("schema_version", str(SCHEMA_VERSION)),
                        ("organization", encode(self.scope)),
                        ("store_id", str(uuid4())),
                    ],
                )

                self.connection.commit()

            self._validate_database()

        except Exception:
            self.close()
            raise

    def close(self):
        if self.connection is not None:
            self.connection.close()
            self.connection = None

    def _validate_database(self):
        metadata = dict(
            self.connection.execute(
                "SELECT key, value FROM metadata"
            ).fetchall()
        )

        check(
            set(metadata) == {
                "schema_version",
                "organization",
                "store_id",
            },
            "Invalid provisioning database metadata",
        )

        check(
            metadata["schema_version"] == str(SCHEMA_VERSION),
            "Unsupported provisioning schema",
        )

        check(
            decode(metadata["organization"]) == self.scope,
            "Provisioning database organization mismatch",
        )

        check(
            valid_uuid(metadata["store_id"]),
            "Invalid provisioning store identity",
        )

        check(
            self.connection.execute(
                "PRAGMA integrity_check"
            ).fetchone()[0] == "ok",
            "Provisioning database integrity failure",
        )

        check(
            not self.connection.execute(
                "PRAGMA foreign_key_check"
            ).fetchall(),
            "Provisioning database foreign key failure",
        )

    def _now(self):
        now = self.clock()

        check(
            valid_time(now),
            "Invalid provisioning timestamp",
        )

        return now

    @contextmanager
    def _transaction(self):
        self.connection.execute("BEGIN IMMEDIATE")

        try:
            yield
            self.connection.commit()
        except BaseException:
            self.connection.rollback()
            raise

    def _audit(self, operation_id, event_type, details):
        self.connection.execute(
            """
            INSERT INTO audit_events (
                operation_id,
                event_type,
                event_time,
                details_json
            ) VALUES (?, ?, ?, ?)
            """,
            (
                operation_id,
                event_type,
                self._now(),
                encode(details),
            ),
        )

    def _binding(self, endpoint_id):
        row = self.connection.execute(
            """
            SELECT * FROM bindings
            WHERE endpoint_id = ?
            """,
            (endpoint_id,),
        ).fetchone()

        return dict(row) if row else None

    def bindings(self):
        records = [
            dict(row)
            for row in self.connection.execute(
                "SELECT * FROM bindings ORDER BY endpoint_id"
            )
        ]

        validate_bindings(records)

        return records

    def operation(self, operation_id):
        check(
            valid_uuid(operation_id),
            "Invalid operation identifier",
        )

        row = self.connection.execute(
            """
            SELECT * FROM operations
            WHERE operation_id = ?
            """,
            (operation_id,),
        ).fetchone()

        check(
            row is not None,
            "Unknown provisioning operation",
        )

        result = dict(row)

        request = decode(result.pop("request_json"))

        validate_request(request)

        check(
            digest(request) == result["request_digest"],
            "Provisioning request integrity failure",
        )

        check(
            request["endpoint_id"] == result["endpoint_id"]
            and request["address"] == result["address"]
            and request["resource_kind"] == result["resource_kind"],
            "Provisioning request metadata mismatch",
        )

        result["request"] = request

        return result

    def unresolved_operations(self):
        rows = self.connection.execute(
            """
            SELECT operation_id FROM operations
            WHERE state IN (
                'INTENT_RECORDED',
                'SUBMISSION_STARTED',
                'OUTCOME_UNCERTAIN'
            )
            ORDER BY created_at, operation_id
            """
        ).fetchall()

        return [
            self.operation(row["operation_id"])
            for row in rows
        ]

    def audit_events(self, operation_id):
        self.operation(operation_id)

        return [
            dict(row)
            for row in self.connection.execute(
                """
                SELECT * FROM audit_events
                WHERE operation_id = ?
                ORDER BY sequence
                """,
                (operation_id,),
            )
        ]

    def _check_binding(self, request):
        binding = self._binding(request["endpoint_id"])

        if request["resource_kind"] == "target":

            check(
                binding is None,
                "Endpoint already owns a target",
            )

            return

        check(
            binding is not None,
            "Required target binding missing",
        )

        check(
            binding["revision"]
            == request["expected_binding_revision"],
            "Resource binding revision conflict",
        )

        check(
            binding["endpoint_revision"]
            == request["endpoint_revision"]
            and binding["profile_digest"]
            == request["profile_digest"],
            "Resource binding requires revalidation",
        )

        check(
            binding["target_id"]
            == request["resource_specification"]["target_id"],
            "Task target binding mismatch",
        )

        check(
            binding["task_id"] is None,
            "Endpoint already owns a task",
        )

    def reserve(self, request):
        request = decode(encode(request))

        validate_request(request)

        with self._transaction():

            now = self._now()

            check(
                now < request["valid_until"],
                "Provisioning request expired",
            )

            self._check_binding(request)

            existing = self.connection.execute(
                """
                SELECT operation_id FROM operations
                WHERE (endpoint_id = ? OR address = ?)
                AND state IN (
                    'INTENT_RECORDED',
                    'SUBMISSION_STARTED',
                    'OUTCOME_UNCERTAIN'
                )
                """,
                (
                    request["endpoint_id"],
                    request["address"],
                ),
            ).fetchone()

            check(
                existing is None,
                "Unresolved provisioning operation exists",
            )

            operation_id = str(uuid4())

            self.connection.execute(
                """
                INSERT INTO operations (
                    operation_id,
                    endpoint_id,
                    address,
                    resource_kind,
                    request_json,
                    request_digest,
                    state,
                    created_at,
                    updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    operation_id,
                    request["endpoint_id"],
                    request["address"],
                    request["resource_kind"],
                    encode(request),
                    digest(request),
                    "INTENT_RECORDED",
                    now,
                    now,
                ),
            )

            self._audit(
                operation_id,
                "INTENT_RECORDED",
                {"request_digest": digest(request)},
            )

            check(
                self._now() < request["valid_until"],
                "Provisioning request expired before commit",
            )

        return self.operation(operation_id)

    def _transition(self, operation, state, details, resource_id=None):
        cursor = self.connection.execute(
            """
            UPDATE operations
            SET state = ?, updated_at = ?, resource_id = ?
            WHERE operation_id = ? AND state = ?
            """,
            (
                state,
                self._now(),
                resource_id,
                operation["operation_id"],
                operation["state"],
            ),
        )

        check(
            cursor.rowcount == 1,
            "Provisioning operation state conflict",
        )

        self._audit(
            operation["operation_id"],
            state,
            details,
        )

    def mark_submission_started(self, operation_id):
        """Record the submission boundary.

        This transition does not grant permission to call an API.
        A future operational coordinator must establish authority.
        """

        with self._transaction():

            operation = self.operation(operation_id)

            check(
                operation["state"] == "INTENT_RECORDED",
                "Submission cannot be started",
            )

            request = operation["request"]

            check(
                self._now() < request["valid_until"],
                "Provisioning request expired",
            )

            self._check_binding(request)

            self._transition(
                operation,
                "SUBMISSION_STARTED",
                {},
            )

            check(
                self._now() < request["valid_until"],
                "Provisioning request expired before commit",
            )

        return self.operation(operation_id)

    def abort_before_submission(self, operation_id, reason):
        check(valid_text(reason), "Abort reason required")

        with self._transaction():

            operation = self.operation(operation_id)

            check(
                operation["state"] == "INTENT_RECORDED",
                "Cannot abort after submission boundary",
            )

            self._transition(
                operation,
                "ABORTED_BEFORE_SUBMISSION",
                {"reason": reason},
            )

        return self.operation(operation_id)

    def mark_uncertain(self, operation_id, reason):
        check(valid_text(reason), "Uncertainty reason required")

        with self._transaction():

            operation = self.operation(operation_id)

            check(
                operation["state"] == "SUBMISSION_STARTED",
                "Invalid uncertain-operation transition",
            )

            self._transition(
                operation,
                "OUTCOME_UNCERTAIN",
                {"reason": reason},
            )

        return self.operation(operation_id)

    def record_verified(self, operation_id, resource_id, specification):
        """Persist a resource observed by a future trusted adapter.

        Specification equality alone does not prove external ownership.
        This development method must not be exposed to untrusted callers.
        """

        check(
            valid_uuid(resource_id),
            "Invalid verified resource identifier",
        )

        specification = decode(encode(specification))

        with self._transaction():

            operation = self.operation(operation_id)

            check(
                operation["state"] == "SUBMISSION_STARTED",
                "Operation cannot be completed",
            )

            request = operation["request"]

            check(
                specification == request["resource_specification"],
                "Verified resource specification mismatch",
            )

            self._check_binding(request)

            if request["resource_kind"] == "target":

                self.connection.execute(
                    """
                    INSERT INTO bindings (
                        endpoint_id,
                        endpoint_revision,
                        profile_digest,
                        target_id,
                        task_id,
                        revision
                    ) VALUES (?, ?, ?, ?, NULL, 1)
                    """,
                    (
                        request["endpoint_id"],
                        request["endpoint_revision"],
                        request["profile_digest"],
                        resource_id,
                    ),
                )

            else:

                cursor = self.connection.execute(
                    """
                    UPDATE bindings
                    SET task_id = ?, revision = revision + 1
                    WHERE endpoint_id = ?
                    AND revision = ?
                    AND task_id IS NULL
                    """,
                    (
                        resource_id,
                        request["endpoint_id"],
                        request["expected_binding_revision"],
                    ),
                )

                check(
                    cursor.rowcount == 1,
                    "Resource binding revision conflict",
                )

            self._transition(
                operation,
                "VERIFIED",
                {
                    "resource_id": resource_id,
                    "specification_digest": digest(specification),
                },
                resource_id,
            )

        return self.operation(operation_id)

    def summary(self):
        return {
            "schema_version": SCHEMA_VERSION,
            "organization": self.scope.copy(),
            "binding_count": len(self.bindings()),
            "unresolved_operation_count": len(
                self.unresolved_operations()
            ),
            "external_mutations_performed": False,
            "provisioning_authorized": False,
            "assessment_execution_authorized": False,
        }
