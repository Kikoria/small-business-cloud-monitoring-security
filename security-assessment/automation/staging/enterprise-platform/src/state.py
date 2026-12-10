"""Transactional enterprise state storage.

Storage operations do not establish operator authenticity
or authorize assessment execution.
"""

from abc import ABC, abstractmethod
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import hashlib
import json
import sqlite3

from identity import (
    canonical_uuid,
    validate_registry,
)

from configuration import validate_configuration


SCHEMA_VERSION = 1


class StateError(RuntimeError):
    """Invalid or unavailable operational state."""


class RevisionConflict(StateError):
    """Expected revision no longer matches stored state."""


def require(condition, message):
    if not condition:
        raise StateError(message)


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def canonical_json(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def digest(value):
    return hashlib.sha256(
        canonical_json(value).encode("utf-8")
    ).hexdigest()


def valid_text(value):
    return (
        isinstance(value, str)
        and bool(value.strip())
        and value == value.strip()
    )


class StateStore(ABC):
    """Application-facing storage contract."""

    @abstractmethod
    def record_configuration(self, configs):
        raise NotImplementedError

    @abstractmethod
    def get_configuration(self, revision):
        raise NotImplementedError

    @abstractmethod
    def register_endpoint(self, record, actor, reason):
        raise NotImplementedError

    @abstractmethod
    def get_endpoint(self, endpoint_id):
        raise NotImplementedError

    @abstractmethod
    def list_registry(self):
        raise NotImplementedError

    @abstractmethod
    def update_pending_endpoint(
        self,
        record,
        expected_revision,
        actor,
        reason,
    ):
        raise NotImplementedError

    @abstractmethod
    def list_events(self, endpoint_id):
        raise NotImplementedError

    @abstractmethod
    def close(self):
        raise NotImplementedError


SCHEMA = (
    """
    CREATE TABLE metadata (
        key TEXT PRIMARY KEY NOT NULL,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE configuration_revisions (
        revision TEXT PRIMARY KEY NOT NULL,
        document TEXT NOT NULL,
        recorded_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE endpoints (
        endpoint_id TEXT PRIMARY KEY NOT NULL,
        customer_id TEXT NOT NULL,
        environment TEXT NOT NULL,
        approved_address TEXT NOT NULL,
        operating_system TEXT NOT NULL,
        identity_verified INTEGER NOT NULL
            CHECK (identity_verified IN (0, 1)),
        authorization TEXT NOT NULL
            CHECK (
                authorization IN (
                    'pending',
                    'approved',
                    'denied',
                    'revoked'
                )
            ),
        revision INTEGER NOT NULL
            CHECK (revision >= 1),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE authorization_events (
        event_id TEXT PRIMARY KEY NOT NULL,
        endpoint_id TEXT NOT NULL,
        endpoint_revision INTEGER NOT NULL,
        event_type TEXT NOT NULL,
        actor TEXT NOT NULL,
        reason TEXT NOT NULL,
        previous_record TEXT,
        current_record TEXT NOT NULL,
        recorded_at TEXT NOT NULL,
        UNIQUE (endpoint_id, endpoint_revision),
        FOREIGN KEY (endpoint_id)
            REFERENCES endpoints(endpoint_id)
    )
    """,
    """
    CREATE INDEX authorization_events_endpoint
    ON authorization_events (
        endpoint_id,
        endpoint_revision
    )
    """,
)


class SQLiteStateStore(StateStore):

    def __init__(
        self,
        path,
        organization,
        *,
        create=False,
        timeout=5.0,
    ):
        require(
            isinstance(organization, dict)
            and set(organization) == {
                "customer_id",
                "environment",
            },
            "Invalid organization scope",
        )

        require(
            all(
                valid_text(value)
                for value in organization.values()
            ),
            "Invalid organization scope values",
        )

        self.organization = dict(organization)
        self.path = Path(path).resolve()
        self.db = None

        if create:
            require(
                self.path.parent.is_dir(),
                "State directory does not exist",
            )

            # Exclusive creation prevents silent overwrite.
            try:
                with self.path.open("xb"):
                    pass
            except FileExistsError as exc:
                raise StateError(
                    "State database already exists"
                ) from exc
        else:
            require(
                self.path.is_file(),
                "State database does not exist",
            )

        try:
            self.db = sqlite3.connect(
                self.path.as_uri() + "?mode=rw",
                uri=True,
                timeout=timeout,
                isolation_level=None,
            )

            self.db.row_factory = sqlite3.Row

            self.db.execute("PRAGMA foreign_keys = ON")
            self.db.execute("PRAGMA synchronous = FULL")

            require(
                self.db.execute(
                    "PRAGMA foreign_keys"
                ).fetchone()[0] == 1,
                "Foreign key enforcement unavailable",
            )

            if create:
                self._initialize()

            self._validate_database()

        except Exception:
            self.close()

            # Preserve failed initialization evidence.
            # Never silently delete or recreate state.
            raise

    @contextmanager
    def _transaction(self):
        require(
            self.db is not None,
            "State database is closed",
        )

        self.db.execute("BEGIN IMMEDIATE")

        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def _initialize(self):
        with self._transaction():

            for statement in SCHEMA:
                self.db.execute(statement)

            metadata = {
                "schema_version": str(SCHEMA_VERSION),
                "database_id": str(uuid4()),
                "customer_id": self.organization["customer_id"],
                "environment": self.organization["environment"],
                "created_at": utc_now(),
            }

            self.db.executemany(
                "INSERT INTO metadata VALUES (?, ?)",
                metadata.items(),
            )

            self.db.execute(
                f"PRAGMA user_version = {SCHEMA_VERSION}"
            )

    def _validate_database(self):
        version = self.db.execute(
            "PRAGMA user_version"
        ).fetchone()[0]

        require(
            version == SCHEMA_VERSION,
            "Unsupported state schema version",
        )

        metadata = dict(
            self.db.execute(
                "SELECT key, value FROM metadata"
            ).fetchall()
        )

        require(
            metadata.get("schema_version")
            == str(SCHEMA_VERSION),
            "State schema metadata mismatch",
        )

        require(
            canonical_uuid(metadata.get("database_id")),
            "Invalid state database identity",
        )

        for key, value in self.organization.items():
            require(
                metadata.get(key) == value,
                "State organization scope mismatch",
            )

        integrity = self.db.execute(
            "PRAGMA integrity_check"
        ).fetchall()

        require(
            len(integrity) == 1
            and integrity[0][0] == "ok",
            "State database integrity failure",
        )

        require(
            not self.db.execute(
                "PRAGMA foreign_key_check"
            ).fetchall(),
            "State database reference failure",
        )

    def record_configuration(self, configs):
        validate_configuration(configs)

        require(
            configs["organization.json"]["organization"]
            == self.organization,
            "Configuration organization scope mismatch",
        )

        document = canonical_json(configs)
        revision = digest(configs)

        with self._transaction():
            existing = self.db.execute(
                """
                SELECT document
                FROM configuration_revisions
                WHERE revision = ?
                """,
                (revision,),
            ).fetchone()

            if existing is None:
                self.db.execute(
                    """
                    INSERT INTO configuration_revisions
                    VALUES (?, ?, ?)
                    """,
                    (revision, document, utc_now()),
                )
            else:
                require(
                    existing["document"] == document,
                    "Configuration revision content mismatch",
                )

        return revision

    def get_configuration(self, revision):
        row = self.db.execute(
            """
            SELECT document
            FROM configuration_revisions
            WHERE revision = ?
            """,
            (revision,),
        ).fetchone()

        if row is None:
            raise StateError(
                "Configuration revision not found"
            )

        document = json.loads(row["document"])

        require(
            digest(document) == revision,
            "Configuration revision integrity failure",
        )

        validate_configuration(document)

        require(
            document["organization.json"]["organization"]
            == self.organization,
            "Configuration organization scope mismatch",
        )

        return document

    def _validate_record(self, record):
        validate_registry(
            [record],
            self.organization,
        )

    def _validate_attribution(self, actor, reason):
        require(
            valid_text(actor),
            "Actor attribution is required",
        )

        require(
            valid_text(reason),
            "Change reason is required",
        )

    def _read_endpoint(self, endpoint_id):
        require(
            canonical_uuid(endpoint_id),
            "Invalid endpoint identifier",
        )

        row = self.db.execute(
            """
            SELECT *
            FROM endpoints
            WHERE endpoint_id = ?
            AND customer_id = ?
            AND environment = ?
            """,
            (
                endpoint_id,
                self.organization["customer_id"],
                self.organization["environment"],
            ),
        ).fetchone()

        if row is None:
            raise StateError("Endpoint not found")

        record = dict(row)

        record["identity_verified"] = bool(
            record["identity_verified"]
        )

        return record

    @staticmethod
    def _registry_projection(record):
        return {
            key: record[key]
            for key in (
                "endpoint_id",
                "customer_id",
                "environment",
                "approved_address",
                "operating_system",
                "identity_verified",
                "authorization",
            )
        }

    def _append_event(
        self,
        event_type,
        previous,
        current,
        actor,
        reason,
    ):
        self.db.execute(
            """
            INSERT INTO authorization_events
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid4()),
                current["endpoint_id"],
                current["revision"],
                event_type,
                actor,
                reason,
                (
                    canonical_json(previous)
                    if previous is not None
                    else None
                ),
                canonical_json(current),
                utc_now(),
            ),
        )

    def register_endpoint(self, record, actor, reason):
        self._validate_record(record)
        self._validate_attribution(actor, reason)

        require(
            record["authorization"] == "pending"
            and record["identity_verified"] is False,
            "New endpoints must be pending and unverified",
        )

        timestamp = utc_now()

        with self._transaction():

            existing = self.db.execute(
                """
                SELECT endpoint_id
                FROM endpoints
                WHERE endpoint_id = ?
                """,
                (record["endpoint_id"],),
            ).fetchone()

            require(
                existing is None,
                "Endpoint already registered",
            )

            self.db.execute(
                """
                INSERT INTO endpoints (
                    endpoint_id,
                    customer_id,
                    environment,
                    approved_address,
                    operating_system,
                    identity_verified,
                    authorization,
                    revision,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["endpoint_id"],
                    record["customer_id"],
                    record["environment"],
                    record["approved_address"],
                    record["operating_system"],
                    0,
                    "pending",
                    1,
                    timestamp,
                    timestamp,
                ),
            )

            current = self._read_endpoint(
                record["endpoint_id"]
            )

            self._append_event(
                "registered",
                None,
                current,
                actor,
                reason,
            )

        return current

    def get_endpoint(self, endpoint_id):
        return self._read_endpoint(endpoint_id)

    def list_registry(self):
        rows = self.db.execute(
            """
            SELECT *
            FROM endpoints
            ORDER BY endpoint_id
            """
        ).fetchall()

        records = []

        for row in rows:
            record = dict(row)

            record["identity_verified"] = bool(
                record["identity_verified"]
            )

            records.append(
                self._registry_projection(record)
            )

        validate_registry(
            records,
            self.organization,
        )

        return records

    def update_pending_endpoint(
        self,
        record,
        expected_revision,
        actor,
        reason,
    ):
        self._validate_record(record)
        self._validate_attribution(actor, reason)

        require(
            type(expected_revision) is int
            and expected_revision >= 1,
            "Invalid expected revision",
        )

        require(
            record["authorization"] == "pending"
            and record["identity_verified"] is False,
            "Trusted authorization transition required",
        )

        with self._transaction():

            previous = self._read_endpoint(
                record["endpoint_id"]
            )

            if previous["revision"] != expected_revision:
                raise RevisionConflict(
                    "Endpoint revision conflict"
                )

            require(
                previous["authorization"] == "pending"
                and previous["identity_verified"] is False,
                "Trusted authorization transition required",
            )

            if (
                self._registry_projection(previous)
                == record
            ):
                return previous

            updated = self.db.execute(
                """
                UPDATE endpoints
                SET approved_address = ?,
                    operating_system = ?,
                    revision = revision + 1,
                    updated_at = ?
                WHERE endpoint_id = ?
                AND revision = ?
                AND customer_id = ?
                AND environment = ?
                """,
                (
                    record["approved_address"],
                    record["operating_system"],
                    utc_now(),
                    record["endpoint_id"],
                    expected_revision,
                    self.organization["customer_id"],
                    self.organization["environment"],
                ),
            )

            if updated.rowcount != 1:
                raise RevisionConflict(
                    "Endpoint revision conflict"
                )

            current = self._read_endpoint(
                record["endpoint_id"]
            )

            self._append_event(
                "pending_record_updated",
                previous,
                current,
                actor,
                reason,
            )

        return current

    def list_events(self, endpoint_id):
        self._read_endpoint(endpoint_id)

        rows = self.db.execute(
            """
            SELECT *
            FROM authorization_events
            WHERE endpoint_id = ?
            ORDER BY endpoint_revision
            """,
            (endpoint_id,),
        ).fetchall()

        events = []

        for row in rows:
            event = dict(row)

            for key in (
                "previous_record",
                "current_record",
            ):
                if event[key] is not None:
                    event[key] = json.loads(event[key])

            events.append(event)

        return events

    def close(self):
        if self.db is not None:
            self.db.close()
            self.db = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
