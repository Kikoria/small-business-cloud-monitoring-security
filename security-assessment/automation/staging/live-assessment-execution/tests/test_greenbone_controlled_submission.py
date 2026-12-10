import copy
import hashlib
import json
import sys

from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, "/candidate")

from greenbone_execution_audit import ExecutionAudit
from greenbone_controlled_submission import submit_assessment


ROOT = Path("/submission-test")

RUN_A = "20260101-010101-001"
RUN_B = "20260101-010102-002"

REPORT_ID = "11111111-1111-4111-8111-111111111111"
TARGET_ID = "ac4702b0-a8d1-4e45-8d93-6126326270f9"
TASK_ID = "67ef1dbf-7a71-40a9-97ca-9916d7887c92"

VALID_RESPONSE = (
    '<start_task_response status="202">'
    f'<report_id>{REPORT_ID}</report_id>'
    '</start_task_response>'
)

POLICY = {
    "execution_mode": "live",
    "assessment_execution_enabled": True,
    "require_fresh_enrollment": True,
    "require_exact_target_hosts": True,
    "require_no_native_schedule": True,
    "assessments": [{
        "enabled": True,
        "hostname": "KIKORIO",
        "ip": "192.168.86.225",
        "target_id": TARGET_ID,
        "task_id": TASK_ID,
    }],
}

passed = []


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def verified(run_id=RUN_A):
    return SimpleNamespace(
        run_id=run_id,
        manifest_sha256="a" * 64,
        registry_sha256="b" * 64,
    )


def new_audit(name):
    path = ROOT / name
    path.mkdir()
    return ExecutionAudit(path)


def read_single_execution(audit):
    directories = list(audit.executions.iterdir())

    require(
        len(directories) == 1,
        "Unexpected execution record count",
    )

    return audit.read_execution(directories[0])


class MockGmp:
    def __init__(
        self,
        audit,
        response=VALID_RESPONSE,
        failure=None,
    ):
        self.audit = audit
        self.response = response
        self.failure = failure
        self.calls = 0

    def start_task(self, task_id):
        self.calls += 1

        require(
            task_id == TASK_ID,
            "Unexpected task submission identity",
        )

        intent, _, outcome = read_single_execution(
            self.audit
        )

        require(
            intent["task_id"] == task_id
            and outcome is None,
            "Persistent intent missing before submission",
        )

        if self.failure is not None:
            raise self.failure

        return self.response


def invoke(
    audit,
    gmp,
    policy=None,
    run_id=RUN_A,
    callback=None,
):
    if policy is None:
        policy = copy.deepcopy(POLICY)

    if callback is None:
        callback = lambda: None

    policy_bytes = json.dumps(
        policy,
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")

    return submit_assessment(
        gmp,
        audit,
        policy,
        policy_bytes,
        verified(run_id),
        callback,
    )


def expect_failure(operation, expected=None):
    try:
        operation()

    except (ValueError, RuntimeError) as error:
        if expected is not None:
            require(
                expected in str(error),
                "Unexpected rejection reason",
            )

        return

    raise AssertionError("Expected rejection missing")


def mark(name):
    require(
        name not in passed,
        "Duplicate test identity",
    )

    passed.append(name)
    print("PASS:", name)


def test_policy_rejection(name, change):
    audit = new_audit(name)
    gmp = MockGmp(audit)
    policy = copy.deepcopy(POLICY)

    change(policy)

    expect_failure(
        lambda: invoke(audit, gmp, policy)
    )

    require(
        gmp.calls == 0,
        "Disabled policy reached submission",
    )

    require(
        not list(audit.executions.iterdir()),
        "Rejected policy created execution intent",
    )

    mark(name)


def test_success():
    audit = new_audit("success")
    gmp = MockGmp(audit)

    callback_calls = []

    def final_validation():
        callback_calls.append(True)

        _, _, outcome = read_single_execution(audit)

        require(
            outcome is None,
            "Final validation occurred after outcome",
        )

        require(
            gmp.calls == 0,
            "Submission preceded final validation",
        )

    result = invoke(
        audit,
        gmp,
        callback=final_validation,
    )

    intent, _, outcome = read_single_execution(audit)

    require(gmp.calls == 1, "Incorrect submission count")

    require(
        len(callback_calls) == 1,
        "Incorrect final validation count",
    )

    require(
        result == outcome
        and outcome["state"] == "SUBMITTED"
        and outcome["report_id"] == REPORT_ID,
        "Incorrect confirmed submission outcome",
    )

    expected_hash = hashlib.sha256(
        json.dumps(
            POLICY,
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()

    require(
        intent["policy_sha256"] == expected_hash,
        "Policy checksum binding failed",
    )

    mark("Confirmed single-attempt submission")
    mark("Intent persisted before submission")
    mark("Final authorization before submission")
    mark("Policy checksum binding")
    mark("Confirmed report identity persisted")

    expect_failure(
        lambda: invoke(audit, gmp),
        "Enrollment run already consumed",
    )

    require(
        gmp.calls == 1,
        "Duplicate enrollment triggered submission",
    )

    mark("Duplicate enrollment submission blocked")


def test_final_validation_failure():
    audit = new_audit("final-validation-failure")
    gmp = MockGmp(audit)

    def reject():
        raise ValueError("Final authorization rejected")

    expect_failure(
        lambda: invoke(
            audit,
            gmp,
            callback=reject,
        ),
        "Final authorization rejected",
    )

    _, _, outcome = read_single_execution(audit)

    require(
        gmp.calls == 0
        and outcome["state"] == "ABORTED_BEFORE_SUBMISSION",
        "Incorrect aborted execution outcome",
    )

    mark("Final authorization failure prevents submission")
    mark("Aborted outcome persisted")


def test_uncertain(name, response=None, failure=None):
    audit = new_audit(name)

    gmp = MockGmp(
        audit,
        response=response,
        failure=failure,
    )

    expect_failure(
        lambda: invoke(audit, gmp),
        "Submission outcome requires reconciliation",
    )

    _, _, outcome = read_single_execution(audit)

    require(
        gmp.calls == 1,
        "Unexpected submission retry",
    )

    require(
        outcome["state"] == "SUBMISSION_UNCERTAIN"
        and outcome["report_id"] is None,
        "Incorrect uncertain outcome",
    )

    expect_failure(
        lambda: invoke(
            audit,
            gmp,
            run_id=RUN_B,
        ),
        "Unresolved uncertain submission",
    )

    require(
        gmp.calls == 1,
        "Uncertain execution allowed new submission",
    )

    mark(name)


def test_intent_persistence_failure():
    audit = new_audit("intent-persistence-failure")
    gmp = MockGmp(audit)

    def fail_intent(*args, **kwargs):
        raise RuntimeError("Simulated intent persistence failure")

    audit.create_intent = fail_intent

    expect_failure(
        lambda: invoke(audit, gmp),
        "Simulated intent persistence failure",
    )

    require(
        gmp.calls == 0,
        "Submission occurred without persistent intent",
    )

    mark("Intent persistence failure prevents submission")


def test_outcome_persistence_failure(
    name,
    submission_failure=None,
):
    audit = new_audit(name)

    gmp = MockGmp(
        audit,
        failure=submission_failure,
    )

    def fail_outcome(*args, **kwargs):
        raise OSError("Simulated outcome persistence failure")

    audit.record_outcome = fail_outcome

    expect_failure(
        lambda: invoke(audit, gmp)
    )

    _, _, outcome = read_single_execution(audit)

    require(
        gmp.calls == 1
        and outcome is None,
        "Incorrect unresolved execution state",
    )

    expect_failure(
        lambda: invoke(
            audit,
            gmp,
            run_id=RUN_B,
        ),
        "Unresolved execution intent",
    )

    require(
        gmp.calls == 1,
        "Unresolved intent allowed another submission",
    )

    mark(name)


def main():
    print("=== Execution policy rejection ===")

    test_policy_rejection(
        "Dry-run policy rejected",
        lambda p: p.update(execution_mode="dry_run"),
    )

    test_policy_rejection(
        "Disabled execution rejected",
        lambda p: p.update(
            assessment_execution_enabled=False
        ),
    )

    for field in (
        "require_fresh_enrollment",
        "require_exact_target_hosts",
        "require_no_native_schedule",
    ):
        test_policy_rejection(
            "Disabled safeguard " + field,
            lambda p, key=field: p.update(
                {key: False}
            ),
        )

    test_policy_rejection(
        "Disabled assessment rejected",
        lambda p: p["assessments"][0].update(
            enabled=False
        ),
    )

    test_policy_rejection(
        "Empty assessment list rejected",
        lambda p: p.update(assessments=[]),
    )

    test_policy_rejection(
        "Multiple assessments rejected",
        lambda p: p["assessments"].append(
            copy.deepcopy(p["assessments"][0])
        ),
    )

    print("\n=== Confirmed submission lifecycle ===")

    test_success()
    test_final_validation_failure()

    print("\n=== Uncertain submission handling ===")

    test_uncertain(
        "Connection failure blocks further submission",
        failure=ConnectionError("Simulated connection loss"),
    )

    test_uncertain(
        "Rejected GMP status blocks further submission",
        response='<start_task_response status="400"/>',
    )

    test_uncertain(
        "Malformed GMP response blocks further submission",
        response='<broken',
    )

    test_uncertain(
        "Unexpected response type blocks further submission",
        response='<unexpected_response status="202"/>',
    )

    test_uncertain(
        "Missing report UUID blocks further submission",
        response='<start_task_response status="202"/>',
    )

    test_uncertain(
        "Invalid report UUID blocks further submission",
        response=(
            '<start_task_response status="202">'
            '<report_id>invalid</report_id>'
            '</start_task_response>'
        ),
    )

    test_uncertain(
        "Duplicate report elements block further submission",
        response=(
            '<start_task_response status="202">'
            f'<report_id>{REPORT_ID}</report_id>'
            f'<report_id>{REPORT_ID}</report_id>'
            '</start_task_response>'
        ),
    )

    print("\n=== Audit persistence failure handling ===")

    test_intent_persistence_failure()

    test_outcome_persistence_failure(
        "Confirmed outcome persistence failure blocks retry",
    )

    test_outcome_persistence_failure(
        "Uncertain outcome persistence failure blocks retry",
        submission_failure=ConnectionError(
            "Simulated connection loss"
        ),
    )

    require(
        len(passed) == 26,
        f"Unexpected regression count: {len(passed)}",
    )

    print("\nControlled submission regression tests: 26/26")
    print("Real GMP connections opened: 0")
    print("Real assessments started: 0")
    print("PASS: Controlled submission regression suite")


if __name__ == "__main__":
    main()