import copy
import hashlib
import sys

sys.path.insert(0, "/candidate")

from greenbone_execution_policy import (
    BASELINE_PATH,
    canonical_policy,
    load_trusted_baseline,
    validate_execution_policy,
    validate_policy_binding,
    validate_candidate_only,
)

from invoke_greenbone_assessments import validate_policy


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def expect_rejection(name, operation):
    try:
        operation()
    except (ValueError, RuntimeError):
        print("PASS: Rejected", name)
        return

    raise AssertionError(
        "Expected rejection missing: " + name
    )


def main():
    print("=== Positive policy validation ===")

    require(
        validate_candidate_only() == 0,
        "Candidate validation failed",
    )

    baseline, baseline_bytes = load_trusted_baseline()

    candidate = copy.deepcopy(baseline)
    candidate["execution_mode"] = "live"
    candidate["assessment_execution_enabled"] = True

    candidate_bytes = canonical_policy(candidate)

    execution_policy, authorization_policy = (
        validate_execution_policy(candidate_bytes)
    )

    require(
        canonical_policy(execution_policy)
        == candidate_bytes,
        "Execution policy identity mismatch",
    )

    require(
        canonical_policy(authorization_policy)
        == canonical_policy(baseline),
        "Authorization scope mismatch",
    )

    require(
        validate_policy_binding(
            execution_policy,
            candidate_bytes,
        )
        == hashlib.sha256(candidate_bytes).hexdigest(),
        "Policy checksum mismatch",
    )

    print("PASS: Execution and authorization policies bound")

    validate_policy(authorization_policy)

    print("PASS: Existing authorization validator compatible")

    print("\n=== Negative policy validation ===")

    def reject_change(name, change):
        changed = copy.deepcopy(candidate)
        change(changed)

        expect_rejection(
            name,
            lambda: validate_execution_policy(
                canonical_policy(changed)
            ),
        )

    tests = [
        (
            "dry-run execution mode",
            lambda p: p.update(execution_mode="dry_run"),
        ),
        (
            "disabled execution",
            lambda p: p.update(
                assessment_execution_enabled=False
            ),
        ),
        (
            "disabled fresh enrollment requirement",
            lambda p: p.update(
                require_fresh_enrollment=False
            ),
        ),
        (
            "disabled exact host requirement",
            lambda p: p.update(
                require_exact_target_hosts=False
            ),
        ),
        (
            "native schedule permitted",
            lambda p: p.update(
                require_no_native_schedule=False
            ),
        ),
        (
            "expanded enrollment freshness window",
            lambda p: p.update(
                max_enrollment_age_seconds=7200
            ),
        ),
        (
            "expanded sample freshness window",
            lambda p: p.update(
                max_sample_age_seconds=3600
            ),
        ),
        (
            "expanded collection freshness window",
            lambda p: p.update(
                max_collection_age_seconds=3600
            ),
        ),
        (
            "changed endpoint identity",
            lambda p: p["assessments"][0].update(
                hostname="UNAPPROVED-ENDPOINT"
            ),
        ),
        (
            "changed endpoint address",
            lambda p: p["assessments"][0].update(
                ip="192.168.86.226"
            ),
        ),
        (
            "expanded target hosts",
            lambda p: p["assessments"][0][
                "expected_hosts"
            ].append("192.168.86.226"),
        ),
        (
            "changed task identity",
            lambda p: p["assessments"][0].update(
                task_id="11111111-1111-4111-8111-111111111111"
            ),
        ),
        (
            "changed target identity",
            lambda p: p["assessments"][0].update(
                target_id="22222222-2222-4222-8222-222222222222"
            ),
        ),
        (
            "changed scanner identity",
            lambda p: p["assessments"][0].update(
                scanner_id="33333333-3333-4333-8333-333333333333"
            ),
        ),
        (
            "changed scan configuration",
            lambda p: p["assessments"][0].update(
                scan_config_id="44444444-4444-4444-8444-444444444444"
            ),
        ),
        (
            "additional assessment",
            lambda p: p["assessments"].append(
                copy.deepcopy(p["assessments"][0])
            ),
        ),
        (
            "unexpected policy field",
            lambda p: p.update(unexpected=True),
        ),
        (
            "missing policy field",
            lambda p: p.pop("schema_version"),
        ),
    ]

    passed = 0

    for name, change in tests:
        reject_change(name, change)
        passed += 1

    expect_rejection(
        "duplicate JSON keys",
        lambda: validate_execution_policy(
            b'{"execution_mode":"live",'
            b'"execution_mode":"dry_run"}'
        ),
    )
    passed += 1

    expect_rejection(
        "nonfinite JSON value",
        lambda: validate_execution_policy(
            b'{"schema_version":NaN}'
        ),
    )
    passed += 1

    expect_rejection(
        "policy object and bytes mismatch",
        lambda: validate_policy_binding(
            baseline,
            candidate_bytes,
        ),
    )
    passed += 1

    expect_rejection(
        "live policy passed directly to dry-run validator",
        lambda: validate_policy(execution_policy),
    )
    passed += 1

    require(
        passed == len(tests) + 4,
        "Unexpected regression count",
    )

    require(
        BASELINE_PATH.read_bytes() == baseline_bytes,
        "Production policy changed",
    )

    print("\nPolicy rejection tests:", f"{passed}/{len(tests) + 4}")
    print("PASS: Production policy bytes unchanged")
    print("PASS: Execution scope cannot be expanded")
    print("PASS: Policy object and byte mismatch rejected")
    print("PASS: Existing dry-run restriction preserved")
    print("PASS: Execution policy integration validation")

    print("Assessment execution authorized: False")
    print("Real GMP connections opened: 0")
    print("Assessments started: 0")


if __name__ == "__main__":
    main()