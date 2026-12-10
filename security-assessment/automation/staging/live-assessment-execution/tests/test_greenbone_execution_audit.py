import json
import sys
import uuid

from pathlib import Path
from datetime import datetime, timezone, timedelta

sys.path.insert(0, "/candidate")

from greenbone_execution_audit import (
    ExecutionAudit,
    read_record,
    write_new_record,
)


ROOT = Path("/audit-test")

RUN_A = "20260101-010101-001"
RUN_B = "20260101-010102-002"
RUN_C = "20260101-010103-003"

TARGET_ID = "ac4702b0-a8d1-4e45-8d93-6126326270f9"
TASK_ID = "67ef1dbf-7a71-40a9-97ca-9916d7887c92"

REPORT_A = "11111111-1111-4111-8111-111111111111"
REPORT_B = "22222222-2222-4222-8222-222222222222"

passed = 0


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def positive(name, operation):
    global passed

    operation()
    passed += 1

    print("PASS:", name)


def negative(name, operation, expected=None):
    global passed

    try:
        operation()
    except (ValueError, FileExistsError) as error:
        if expected is not None:
            require(
                expected in str(error),
                "Unexpected rejection reason",
            )

        passed += 1

        print("PASS: Rejected", name)

        return

    raise AssertionError(
        "Expected rejection missing: " + name
    )


def new_audit(name):
    path = ROOT / name
    path.mkdir()

    return ExecutionAudit(path)


def create_intent(audit, run_id=RUN_A, **overrides):
    fields = {
        "enrollment_run_id": run_id,
        "manifest_sha256": "a" * 64,
        "registry_sha256": "b" * 64,
        "policy_sha256": "c" * 64,
        "hostname": "KIKORIO",
        "address": "192.168.86.225",
        "target_id": TARGET_ID,
        "task_id": TASK_ID,
    }

    fields.update(overrides)

    return audit.create_intent(**fields)


def directory_for(audit, intent):
    return audit.executions / intent["execution_id"]


def submitted(name, run_id=RUN_A):
    audit = new_audit(name)
    intent = create_intent(audit, run_id)

    audit.record_outcome(
        intent["execution_id"],
        "SUBMITTED",
        REPORT_A,
    )

    return audit, intent


def replace_json(path, record):
    # Intentional corruption of isolated test data.
    path.write_text(
        json.dumps(record),
        encoding="utf-8",
    )


def run_regressions():
    audit = new_audit("normal")

    positive(
        "Empty audit permits new enrollment",
        lambda: require(
            audit.assert_ready(RUN_A) is True,
            "Empty audit rejected",
        ),
    )

    intent = create_intent(audit)

    directory = directory_for(audit, intent)

    def check_intent():
        stored, digest, outcome = (
            audit.read_execution(directory)
        )

        require(stored == intent, "Intent mismatch")
        require(len(digest) == 64, "Hash mismatch")
        require(outcome is None, "Unexpected outcome")

    positive(
        "Persistent intent round trip",
        check_intent,
    )

    negative(
        "unresolved intent with a different enrollment",
        lambda: audit.assert_ready(RUN_B),
        "Unresolved execution intent",
    )

    negative(
        "duplicate exclusive intent file creation",
        lambda: write_new_record(
            directory / "intent.json",
            intent,
        ),
    )

    outcome = audit.record_outcome(
        intent["execution_id"],
        "SUBMITTED",
        REPORT_A,
    )

    def check_outcome():
        _, _, stored = audit.read_execution(directory)

        require(
            stored == outcome,
            "Outcome mismatch",
        )

        require(
            stored["report_id"] == REPORT_A,
            "Report UUID mismatch",
        )

    positive(
        "Persistent submitted outcome round trip",
        check_outcome,
    )

    negative(
        "duplicate enrollment execution",
        lambda: audit.assert_ready(RUN_A),
        "Enrollment run already consumed",
    )

    positive(
        "Confirmed submission permits new enrollment",
        lambda: require(
            audit.assert_ready(RUN_B) is True,
            "New enrollment rejected",
        ),
    )

    negative(
        "duplicate outcome creation",
        lambda: audit.record_outcome(
            intent["execution_id"],
            "SUBMITTED",
            REPORT_B,
        ),
        "Execution outcome already recorded",
    )

    uncertain = new_audit("uncertain")
    uncertain_intent = create_intent(uncertain)

    uncertain.record_outcome(
        uncertain_intent["execution_id"],
        "SUBMISSION_UNCERTAIN",
    )

    negative(
        "uncertain submission with new enrollment",
        lambda: uncertain.assert_ready(RUN_B),
        "Unresolved uncertain submission",
    )

    aborted = new_audit("aborted")
    aborted_intent = create_intent(aborted)

    aborted.record_outcome(
        aborted_intent["execution_id"],
        "ABORTED_BEFORE_SUBMISSION",
    )

    positive(
        "Aborted execution permits new enrollment",
        lambda: require(
            aborted.assert_ready(RUN_B) is True,
            "New enrollment rejected",
        ),
    )

    negative(
        "reuse of aborted enrollment",
        lambda: aborted.assert_ready(RUN_A),
        "Enrollment run already consumed",
    )

    invalid = new_audit("invalid-input")

    negative(
        "invalid enrollment identity",
        lambda: create_intent(
            invalid,
            "invalid-run",
        ),
    )

    negative(
        "invalid manifest checksum",
        lambda: create_intent(
            invalid,
            manifest_sha256="invalid",
        ),
    )

    negative(
        "invalid target UUID",
        lambda: create_intent(
            invalid,
            target_id="invalid",
        ),
    )

    negative(
        "empty endpoint hostname",
        lambda: create_intent(
            invalid,
            hostname="",
        ),
    )

    invalid_intent = create_intent(invalid)

    negative(
        "submitted outcome without report UUID",
        lambda: invalid.record_outcome(
            invalid_intent["execution_id"],
            "SUBMITTED",
        ),
    )

    negative(
        "uncertain outcome containing report UUID",
        lambda: invalid.record_outcome(
            invalid_intent["execution_id"],
            "SUBMISSION_UNCERTAIN",
            REPORT_A,
        ),
    )

    negative(
        "unknown outcome state",
        lambda: invalid.record_outcome(
            invalid_intent["execution_id"],
            "UNKNOWN",
        ),
    )

    corrupt, corrupt_intent = submitted(
        "corrupt-intent"
    )

    path = (
        directory_for(corrupt, corrupt_intent)
        / "intent.json"
    )

    changed = dict(corrupt_intent)
    changed["hostname"] = "CHANGED-ENDPOINT"

    replace_json(path, changed)

    negative(
        "modified intent checksum",
        lambda: corrupt.assert_ready(RUN_B),
        "Execution intent checksum mismatch",
    )

    missing, missing_intent = submitted(
        "missing-intent"
    )

    (
        directory_for(missing, missing_intent)
        / "intent.json"
    ).unlink()

    negative(
        "missing execution intent",
        lambda: missing.assert_ready(RUN_B),
    )

    malformed = new_audit("malformed")
    malformed_intent = create_intent(malformed)

    (
        directory_for(malformed, malformed_intent)
        / "intent.json"
    ).write_text(
        '{"broken":',
        encoding="utf-8",
    )

    negative(
        "malformed audit JSON",
        lambda: malformed.assert_ready(RUN_B),
    )

    duplicate = new_audit("duplicate-json")
    duplicate_intent = create_intent(duplicate)

    (
        directory_for(duplicate, duplicate_intent)
        / "intent.json"
    ).write_text(
        '{"state":"one","state":"two"}',
        encoding="utf-8",
    )

    negative(
        "duplicate JSON keys",
        lambda: duplicate.assert_ready(RUN_B),
        "Duplicate audit JSON key",
    )

    extra, extra_intent = submitted(
        "unexpected-file"
    )

    (
        directory_for(extra, extra_intent)
        / "unexpected.txt"
    ).write_text(
        "unexpected",
        encoding="utf-8",
    )

    negative(
        "unexpected execution directory contents",
        lambda: extra.assert_ready(RUN_B),
    )

    incomplete = new_audit("incomplete")

    (
        incomplete.executions / str(uuid.uuid4())
    ).mkdir()

    negative(
        "incomplete execution directory",
        lambda: incomplete.assert_ready(RUN_B),
    )

    future = new_audit("future")
    future_intent = create_intent(future)

    future_intent["created_at"] = (
        datetime.now(timezone.utc)
        + timedelta(hours=1)
    ).isoformat()

    replace_json(
        directory_for(future, future_intent)
        / "intent.json",
        future_intent,
    )

    negative(
        "future-dated execution intent",
        lambda: future.assert_ready(RUN_B),
        "Future audit timestamp",
    )

    reports, _ = submitted("duplicate-report")

    second_intent = create_intent(
        reports,
        RUN_B,
    )

    reports.record_outcome(
        second_intent["execution_id"],
        "SUBMITTED",
        REPORT_A,
    )

    negative(
        "duplicate historical report UUID",
        lambda: reports.assert_ready(RUN_C),
        "Duplicate historical report identity",
    )

    require(
        passed == 26,
        f"Unexpected regression count: {passed}",
    )

    print("Execution audit regression tests: 26/26")

    # Prepare evidence for a separate container process.
    persistence = new_audit("persistence")
    create_intent(persistence)

    print("PASS: Persistent cross-process intent prepared")
    print("PASS: Execution audit regression suite")


def verify_persistence():
    audit = ExecutionAudit(
        ROOT / "persistence"
    )

    directories = list(
        audit.executions.iterdir()
    )

    require(
        len(directories) == 1,
        "Persistent execution directory missing",
    )

    intent, _, outcome = audit.read_execution(
        directories[0]
    )

    require(
        intent["enrollment_run_id"] == RUN_A,
        "Persistent enrollment identity mismatch",
    )

    require(
        outcome is None,
        "Unexpected persistent outcome",
    )

    print("PASS: Intent survived container removal")

    negative(
        "unresolved intent after process restart",
        lambda: audit.assert_ready(RUN_B),
        "Unresolved execution intent",
    )

    audit.record_outcome(
        intent["execution_id"],
        "SUBMITTED",
        REPORT_A,
    )

    print("PASS: Persistent outcome recorded")

    print("PASS: Cross-process intent verification")


def verify_outcome():
    audit = ExecutionAudit(
        ROOT / "persistence"
    )

    directories = list(
        audit.executions.iterdir()
    )

    require(
        len(directories) == 1,
        "Persistent execution directory missing",
    )

    intent, _, outcome = audit.read_execution(
        directories[0]
    )

    require(
        outcome is not None
        and outcome["state"] == "SUBMITTED"
        and outcome["report_id"] == REPORT_A,
        "Persistent outcome mismatch",
    )

    print("PASS: Outcome survived container removal")

    negative(
        "consumed enrollment after process restart",
        lambda: audit.assert_ready(RUN_A),
        "Enrollment run already consumed",
    )

    require(
        audit.assert_ready(RUN_B) is True,
        "New enrollment rejected",
    )

    print("PASS: New enrollment permitted")
    print("PASS: Cross-process outcome verification")


if __name__ == "__main__":
    require(
        len(sys.argv) == 2,
        "Test mode required",
    )

    modes = {
        "regressions": run_regressions,
        "verify-intent": verify_persistence,
        "verify-outcome": verify_outcome,
    }

    require(
        sys.argv[1] in modes,
        "Unknown test mode",
    )

    modes[sys.argv[1]]()