"""Explicit administrative schema and durable review integration.

This is a non-executable receipt journal. It never calls Greenbone or issues
an operation grant. The existing experimental v1 journal is not migrated
implicitly; any such data requires explicit review before promotion.
"""
import json
import re
from uuid import UUID

from authorization import valid_timestamp, valid_text
from state import require, digest, canonical_json
from permission_operator_authority import record_operator_review

INIT_PERMISSION = "greenbone.permission.operator_journal.initialize"
AUDIT_PERMISSION = "authority.audit.read"
KEY = "operator_review_journal_schema_version"
VERSION = "2"
RECEIPTS = "operator_review_receipts_v2"
INITIALIZATION = "operator_review_journal_initialization_v2"
LEGACY = "operator_review_receipts_v1"
DDL = {
    RECEIPTS: """CREATE TABLE operator_review_receipts_v2 (
        publication_id TEXT PRIMARY KEY NOT NULL REFERENCES permission_reviews(publication_id),
        receipt_id TEXT NOT NULL UNIQUE,
        document TEXT NOT NULL)""",
    INITIALIZATION: """CREATE TABLE operator_review_journal_initialization_v2 (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        actor TEXT NOT NULL, reason TEXT NOT NULL, recorded_at REAL NOT NULL)""",
}
RECEIPT_FIELDS = frozenset({
    "receipt_id", "operator", "reason", "publication_id",
    "publication_sha256", "plan_sha256", "generation", "revision",
    "readiness_sha256", "blockers", "recorded_at", "expires_at",
    "durable", "permission_application_authorized",
    "assessment_execution_authorized", "receipt_sha256",
})


def _hash(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _uuid(value):
    try:
        parsed = UUID(value)
        return str(parsed) == value and parsed.version == 4
    except (TypeError, ValueError, AttributeError):
        return False


def _sql(value):
    return " ".join(value.split()) if isinstance(value, str) else None


def _object(db, name):
    return db.execute(
        "SELECT type,sql FROM sqlite_master WHERE name=?", (name,)
    ).fetchone()


def validate_schema(authority, *, required=False):
    """Allow old administrative schema without implicitly changing it."""
    db = authority.db
    version = db.execute("SELECT value FROM metadata WHERE key=?", (KEY,)).fetchone()
    objects = {name: _object(db, name) for name in DDL}
    if version is None:
        require(not any(row is not None for row in objects.values()),
                "Unversioned operator journal schema")
        if required:
            require(_object(db, LEGACY) is None,
                    "Legacy operator journal requires explicit review")
            require(False, "Explicit operator journal initialization required")
        return False
    require(version[0] == VERSION, "Unsupported operator journal schema")
    require(_object(db, LEGACY) is None, "Legacy operator journal requires explicit review")
    for name, statement in DDL.items():
        row = objects[name]
        require(row is not None and row[0] == "table" and _sql(row[1]) == _sql(statement),
                "Operator journal schema mismatch")
    require(db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='trigger' AND tbl_name IN (?,?)",
        (RECEIPTS, INITIALIZATION),
    ).fetchone() is None, "Unexpected operator journal trigger")
    rows = db.execute("SELECT * FROM " + INITIALIZATION).fetchall()
    require(len(rows) == 1 and rows[0]["singleton"] == 1
            and valid_text(rows[0]["actor"]) and valid_text(rows[0]["reason"])
            and valid_timestamp(rows[0]["recorded_at"]),
            "Operator journal initialization evidence invalid")
    return True


def initialize(authority, credential, reason):
    """Explicit, separately authenticated additive migration."""
    with authority._transaction():
        principal, started = authority._authenticate_configuration_actor(
            credential, INIT_PERMISSION, reason)
        require(not validate_schema(authority), "Operator journal already initialized")
        require(_object(authority.db, LEGACY) is None,
                "Legacy operator journal requires explicit review")
        for statement in DDL.values():
            authority.db.execute(statement)
        now = authority._check_expiration(principal, started)
        authority.db.execute("INSERT INTO " + INITIALIZATION + " VALUES (1,?,?,?)",
                             (principal.subject, reason, now))
        authority.db.execute("INSERT INTO metadata VALUES (?,?)", (KEY, VERSION))
        require(validate_schema(authority), "Operator journal schema missing")
        authority._check_expiration(principal, started)
    return dict(initialized=True, schema_version=int(VERSION), actor=principal.subject,
                permission_application_authorized=False, assessment_execution_authorized=False)


def _validate_receipt(authority, receipt, *, durable):
    require(type(receipt) is dict and set(receipt) == RECEIPT_FIELDS,
            "Operator receipt fields invalid")
    require(receipt["durable"] is durable
            and receipt["permission_application_authorized"] is False
            and receipt["assessment_execution_authorized"] is False,
            "Executable or invalid operator receipt prohibited")
    for field in ("publication_sha256", "plan_sha256", "revision",
                  "readiness_sha256", "receipt_sha256"):
        require(_hash(receipt[field]), "Operator receipt digest invalid")
    require(_uuid(receipt["receipt_id"]) and _uuid(receipt["publication_id"]),
            "Operator receipt identifier invalid")
    require(valid_text(receipt["operator"]) and valid_text(receipt["reason"])
            and type(receipt["generation"]) is int and receipt["generation"] >= 1,
            "Operator receipt attribution invalid")
    require(valid_timestamp(receipt["recorded_at"]) and valid_timestamp(receipt["expires_at"])
            and receipt["recorded_at"] < receipt["expires_at"], "Operator receipt time invalid")
    blockers = receipt["blockers"]
    require(type(blockers) is list and all(valid_text(x) for x in blockers)
            and blockers == sorted(set(blockers)) and "application_policy_disabled" in blockers,
            "Operator receipt blockers invalid")
    body = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
    require(digest(body) == receipt["receipt_sha256"], "Operator receipt integrity mismatch")
    row = authority.db.execute("SELECT * FROM permission_reviews WHERE publication_id=?",
                               (receipt["publication_id"],)).fetchone()
    require(row is not None and row["status"] in ("approved", "consumed")
            and valid_text(row["registrant"]) and valid_text(row["reviewer"])
            and len({row["registrant"], row["reviewer"], receipt["operator"]}) == 3,
            "Independent approved review required")
    publication = json.loads(row["document"])
    require((row["generation"], row["revision"]) == (receipt["generation"], receipt["revision"])
            and publication["publication_id"] == receipt["publication_id"]
            and publication["publication_sha256"] == receipt["publication_sha256"]
            and publication["plan_sha256"] == receipt["plan_sha256"]
            and publication["created_at"] <= receipt["recorded_at"] < receipt["expires_at"] <= publication["expires_at"],
            "Operator receipt publication binding mismatch")


def persist(authority, publication_id, publication_sha256, credential, reason):
    """Authenticate and record inside the existing real authority transaction."""
    with authority._transaction():
        validate_schema(authority, required=True)
        # Existing readiness planner verifies publication, approved audit and active revision.
        receipt = record_operator_review(authority, publication_id, publication_sha256, credential, reason)
        _validate_receipt(authority, receipt, durable=False)
        require(receipt["publication_id"] == publication_id
                and receipt["publication_sha256"] == publication_sha256,
                "Operator receipt request mismatch")
        require(authority.db.execute("SELECT 1 FROM " + RECEIPTS + " WHERE publication_id=?",
                                     (publication_id,)).fetchone() is None,
                "Operator review already recorded")
        receipt["durable"] = True
        receipt.pop("receipt_sha256")
        receipt["receipt_sha256"] = digest(receipt)
        _validate_receipt(authority, receipt, durable=True)
        authority.db.execute("INSERT INTO " + RECEIPTS + " VALUES (?,?,?)",
                             (publication_id, receipt["receipt_id"], canonical_json(receipt)))
        require(authority._read_active() == {"generation": receipt["generation"], "revision": receipt["revision"]},
                "Active configuration changed")
        now = authority._clock()
        require(valid_timestamp(now) and receipt["recorded_at"] <= now < receipt["expires_at"],
                "Operator receipt expired before commit")
    return receipt


def read(authority, publication_id, credential):
    """Authenticated historical audit read; never treats a receipt as a grant."""
    with authority._transaction():
        principal, started = authority._authenticate_configuration_actor(
            credential, AUDIT_PERMISSION, "Operator review audit")
        validate_schema(authority, required=True)
        row = authority.db.execute("SELECT * FROM " + RECEIPTS + " WHERE publication_id=?",
                                   (publication_id,)).fetchone()
        require(row is not None, "Operator review receipt not found")
        receipt = json.loads(row["document"])
        _validate_receipt(authority, receipt, durable=True)
        require(row["publication_id"] == receipt["publication_id"] and row["receipt_id"] == receipt["receipt_id"]
                and row["document"] == canonical_json(receipt), "Operator receipt row mismatch")
        authority._check_expiration(principal, started)
        return receipt
