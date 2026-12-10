"""Persistent assessment submission audit and duplicate protection."""

import json
import os
import re
import uuid
import hashlib

from pathlib import Path
from datetime import datetime, timezone


SCHEMA_VERSION = 1

INTENT_FIELDS = {
    "schema_version",
    "execution_id",
    "created_at",
    "enrollment_run_id",
    "manifest_sha256",
    "registry_sha256",
    "policy_sha256",
    "hostname",
    "address",
    "target_id",
    "task_id",
    "state",
}

OUTCOME_FIELDS = {
    "schema_version",
    "execution_id",
    "recorded_at",
    "state",
    "report_id",
    "intent_sha256",
}

OUTCOME_STATES = {
    "SUBMITTED",
    "SUBMISSION_UNCERTAIN",
    "ABORTED_BEFORE_SUBMISSION",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def validate_uuid(value):
    require(
        isinstance(value, str),
        "Invalid UUID type",
    )

    require(
        str(uuid.UUID(value)) == value,
        "Invalid canonical UUID",
    )

    return value


def validate_hash(value):
    require(
        isinstance(value, str)
        and re.fullmatch(
            r"[0-9a-f]{64}",
            value,
        ) is not None,
        "Invalid SHA256 identity",
    )

    return value


def validate_run_id(value):
    require(
        isinstance(value, str)
        and re.fullmatch(
            r"[0-9]{8}-[0-9]{6}-[0-9]{3}",
            value,
        ) is not None,
        "Invalid enrollment run identity",
    )

    return value


def validate_text(value):
    require(
        isinstance(value, str)
        and bool(value)
        and value == value.strip(),
        "Invalid audit text",
    )

    return value


def validate_timestamp(value):
    require(
        isinstance(value, str),
        "Invalid timestamp type",
    )

    timestamp = datetime.fromisoformat(value)

    require(
        timestamp.tzinfo is not None
        and timestamp.utcoffset() is not None,
        "Audit timestamp lacks timezone",
    )

    require(
        timestamp <= datetime.now(timezone.utc),
        "Future audit timestamp",
    )

    return timestamp


def reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        require(
            key not in result,
            "Duplicate audit JSON key",
        )

        result[key] = value

    return result


def reject_constant(value):
    raise ValueError("Invalid audit JSON constant")


def encode_json(record):
    return (
        json.dumps(
            record,
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        ) + "\n"
    ).encode("utf-8")


def read_record(path):
    require(
        path.is_file()
        and not path.is_symlink(),
        "Audit record missing or invalid",
    )

    data = path.read_bytes()

    require(
        0 < len(data) <= 65536,
        "Invalid audit record size",
    )

    record = json.loads(
        data.decode("utf-8"),
        object_pairs_hook=reject_duplicate_keys,
        parse_constant=reject_constant,
    )

    require(
        isinstance(record, dict),
        "Invalid audit record structure",
    )

    return record, hashlib.sha256(data).hexdigest()


def sync_directory(path):
    """Request directory metadata persistence."""

    flags = os.O_RDONLY | getattr(
        os,
        "O_DIRECTORY",
        0,
    )

    descriptor = os.open(str(path), flags)

    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_new_record(path, record):
    """Create an immutable-by-convention audit record."""

    require(
        not path.is_symlink(),
        "Audit path is a symbolic link",
    )

    data = encode_json(record)

    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
    )

    descriptor = os.open(
        str(path),
        flags,
        0o600,
    )

    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())

    sync_directory(path.parent)

    return hashlib.sha256(data).hexdigest()


def validate_intent(record):
    require(
        isinstance(record, dict)
        and set(record) == INTENT_FIELDS,
        "Invalid execution intent fields",
    )

    require(
        type(record["schema_version"]) is int
        and record["schema_version"] == SCHEMA_VERSION,
        "Unsupported execution intent schema",
    )

    validate_uuid(record["execution_id"])
    validate_timestamp(record["created_at"])
    validate_run_id(record["enrollment_run_id"])

    for field in (
        "manifest_sha256",
        "registry_sha256",
        "policy_sha256",
    ):
        validate_hash(record[field])

    validate_text(record["hostname"])
    validate_text(record["address"])
    validate_uuid(record["target_id"])
    validate_uuid(record["task_id"])

    require(
        record["state"] == "INTENT_RECORDED",
        "Invalid execution intent state",
    )

    return record


def validate_outcome(record, intent, intent_hash):
    require(
        isinstance(record, dict)
        and set(record) == OUTCOME_FIELDS,
        "Invalid execution outcome fields",
    )

    require(
        type(record["schema_version"]) is int
        and record["schema_version"] == SCHEMA_VERSION,
        "Unsupported execution outcome schema",
    )

    require(
        record["execution_id"] == intent["execution_id"],
        "Execution outcome identity mismatch",
    )

    require(
        record["intent_sha256"] == intent_hash,
        "Execution intent checksum mismatch",
    )

    recorded_at = validate_timestamp(
        record["recorded_at"]
    )

    created_at = validate_timestamp(
        intent["created_at"]
    )

    require(
        recorded_at >= created_at,
        "Execution outcome predates intent",
    )

    require(
        record["state"] in OUTCOME_STATES,
        "Invalid execution outcome state",
    )

    if record["state"] == "SUBMITTED":
        validate_uuid(record["report_id"])
    else:
        require(
            record["report_id"] is None,
            "Unexpected execution report identity",
        )

    return record


class ExecutionAudit:
    """
    Persistent execution journal.

    Caller must hold the assessment workflow and
    shared provisioning locks for the entire operation.
    """

    def __init__(self, root):
        self.root = Path(root)

        require(
            self.root.is_dir()
            and not self.root.is_symlink(),
            "Execution audit root missing or invalid",
        )

        self.executions = self.root / "executions"

        require(
            not self.executions.is_symlink(),
            "Invalid executions directory",
        )

        if not self.executions.exists():
            self.executions.mkdir(mode=0o700)
            sync_directory(self.root)

        require(
            self.executions.is_dir(),
            "Invalid executions directory",
        )

    def read_execution(self, directory):
        require(
            directory.is_dir()
            and not directory.is_symlink(),
            "Invalid execution directory",
        )

        validate_uuid(directory.name)

        names = {
            item.name
            for item in directory.iterdir()
        }

        require(
            names in (
                {"intent.json"},
                {"intent.json", "outcome.json"},
            ),
            "Incomplete or unexpected execution records",
        )

        intent, intent_hash = read_record(
            directory / "intent.json"
        )

        validate_intent(intent)

        require(
            intent["execution_id"] == directory.name,
            "Execution directory identity mismatch",
        )

        outcome_path = directory / "outcome.json"

        if "outcome.json" not in names:
            return intent, intent_hash, None

        outcome, _ = read_record(outcome_path)

        validate_outcome(
            outcome,
            intent,
            intent_hash,
        )

        return intent, intent_hash, outcome

    def assert_ready(self, enrollment_run_id):
        validate_run_id(enrollment_run_id)

        seen_runs = set()
        seen_reports = set()

        for directory in sorted(
            self.executions.iterdir()
        ):
            intent, _, outcome = self.read_execution(
                directory
            )

            run_id = intent["enrollment_run_id"]

            require(
                run_id not in seen_runs,
                "Duplicate historical enrollment execution",
            )

            seen_runs.add(run_id)

            require(
                outcome is not None,
                "Unresolved execution intent",
            )

            require(
                outcome["state"]
                != "SUBMISSION_UNCERTAIN",
                "Unresolved uncertain submission",
            )

            if outcome["state"] == "SUBMITTED":
                report_id = outcome["report_id"]

                require(
                    report_id not in seen_reports,
                    "Duplicate historical report identity",
                )

                seen_reports.add(report_id)

            require(
                run_id != enrollment_run_id,
                "Enrollment run already consumed",
            )

        return True

    def create_intent(
        self,
        enrollment_run_id,
        manifest_sha256,
        registry_sha256,
        policy_sha256,
        hostname,
        address,
        target_id,
        task_id,
    ):
        self.assert_ready(enrollment_run_id)

        execution_id = str(uuid.uuid4())

        intent = {
            "schema_version": SCHEMA_VERSION,
            "execution_id": execution_id,
            "created_at": utc_now(),
            "enrollment_run_id": enrollment_run_id,
            "manifest_sha256": manifest_sha256,
            "registry_sha256": registry_sha256,
            "policy_sha256": policy_sha256,
            "hostname": hostname,
            "address": address,
            "target_id": target_id,
            "task_id": task_id,
            "state": "INTENT_RECORDED",
        }

        validate_intent(intent)

        directory = self.executions / execution_id

        directory.mkdir(mode=0o700)

        sync_directory(self.executions)

        intent_hash = write_new_record(
            directory / "intent.json",
            intent,
        )

        stored_intent, stored_hash, outcome = (
            self.read_execution(directory)
        )

        require(
            stored_intent == intent
            and stored_hash == intent_hash
            and outcome is None,
            "Persisted execution intent mismatch",
        )

        return intent

    def record_outcome(
        self,
        execution_id,
        state,
        report_id=None,
    ):
        validate_uuid(execution_id)

        directory = self.executions / execution_id

        intent, intent_hash, existing = (
            self.read_execution(directory)
        )

        require(
            existing is None,
            "Execution outcome already recorded",
        )

        outcome = {
            "schema_version": SCHEMA_VERSION,
            "execution_id": execution_id,
            "recorded_at": utc_now(),
            "state": state,
            "report_id": report_id,
            "intent_sha256": intent_hash,
        }

        validate_outcome(
            outcome,
            intent,
            intent_hash,
        )

        write_new_record(
            directory / "outcome.json",
            outcome,
        )

        _, _, stored_outcome = self.read_execution(
            directory
        )

        require(
            stored_outcome == outcome,
            "Persisted execution outcome mismatch",
        )

        return outcome