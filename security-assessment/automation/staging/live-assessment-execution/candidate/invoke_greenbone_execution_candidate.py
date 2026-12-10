"""Integrated assessment readiness controller.

This controller is intentionally non-executing.
Production execution remains disabled.
"""

import copy
import hashlib
import json
import re
import sys

from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, "/automation")

from greenbone_execution_policy import (
    canonical_policy,
    load_trusted_baseline,
    validate_execution_policy,
    validate_policy_binding,
)

from greenbone_execution_audit import ExecutionAudit

from invoke_greenbone_global_assessment import (
    load_input,
    run_assessment,
    EXPECTED_USERS,
)

from invoke_greenbone_assessments import (
    reject_duplicate_keys,
    reject_constant,
)


ROOT = Path("/automation")

AUDIT_ROOT = ROOT / "output" / "assessment-execution"

LEDGER_ID = "0ed3852b-1fa8-4640-aeb7-07b488fa5ec4"

LEDGER_SHA256 = (
    "af157116ae2515b1e5453e76e489e1c53"
    "e19c77d8a58041f9644505f088164f8"
)

CANDIDATE_SHA256 = (
    "905d33f4969a17373ed9b3bedfdd7a5f"
    "2865a3398e69b8ebaf1fb9f2adceba83"
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_ledger():
    require(
        AUDIT_ROOT.is_dir()
        and not AUDIT_ROOT.is_symlink(),
        "Trusted execution ledger unavailable",
    )

    require(
        {item.name for item in AUDIT_ROOT.iterdir()}
        == {"ledger-identity.json", "executions"},
        "Unexpected execution ledger contents",
    )

    identity_path = AUDIT_ROOT / "ledger-identity.json"
    executions = AUDIT_ROOT / "executions"

    require(
        identity_path.is_file()
        and not identity_path.is_symlink(),
        "Ledger identity unavailable",
    )

    require(
        executions.is_dir()
        and not executions.is_symlink(),
        "Execution history missing or invalid",
    )

    identity_bytes = identity_path.read_bytes()

    require(
        hashlib.sha256(identity_bytes).hexdigest()
        == LEDGER_SHA256,
        "Ledger identity checksum mismatch",
    )

    identity = json.loads(
        identity_bytes.decode("utf-8"),
        object_pairs_hook=reject_duplicate_keys,
        parse_constant=reject_constant,
    )

    require(
        isinstance(identity, dict)
        and set(identity) == {
            "schema_version",
            "ledger_id",
            "created_at",
            "purpose",
        },
        "Unexpected ledger identity schema",
    )

    require(
        type(identity["schema_version"]) is int
        and identity["schema_version"] == 1,
        "Unsupported ledger schema",
    )

    require(
        identity["ledger_id"] == LEDGER_ID,
        "Unexpected ledger identity",
    )

    require(
        identity["purpose"]
        == "greenbone-assessment-execution",
        "Unexpected ledger purpose",
    )

    created = datetime.fromisoformat(
        identity["created_at"]
    )

    require(
        created.tzinfo is not None
        and created.utcoffset() is not None
        and created <= datetime.now(timezone.utc),
        "Invalid ledger creation timestamp",
    )

    print("PASS: Trusted ledger identity")
    print("PASS: Existing execution history required")

    return ExecutionAudit(AUDIT_ROOT)


def prepare_policy_candidate():
    baseline, baseline_bytes = load_trusted_baseline()

    candidate = copy.deepcopy(baseline)

    candidate["execution_mode"] = "live"
    candidate["assessment_execution_enabled"] = True

    candidate_bytes = canonical_policy(candidate)

    execution_policy, authorization_policy = (
        validate_execution_policy(candidate_bytes)
    )

    digest = validate_policy_binding(
        execution_policy,
        candidate_bytes,
    )

    require(
        digest == CANDIDATE_SHA256,
        "Unexpected execution policy candidate",
    )

    require(
        canonical_policy(authorization_policy)
        == canonical_policy(baseline),
        "Authorization policy differs from baseline",
    )

    print("PASS: Trusted execution policy candidate")
    print("PASS: Execution policy byte binding")
    print("PASS: Exact authorization scope preserved")

    return authorization_policy, baseline_bytes


def validate_readiness(run_id, bundle):
    require(
        isinstance(run_id, str)
        and re.fullmatch(
            r"[0-9]{8}-[0-9]{6}-[0-9]{3}",
            run_id,
        ) is not None,
        "Invalid enrollment run identity",
    )

    policy, baseline_bytes = prepare_policy_candidate()

    audit = validate_ledger()

    audit.assert_ready(run_id)

    print("PASS: Execution audit readiness")

    result = run_assessment(
        policy,
        run_id,
        bundle,
    )

    require(
        result == 0,
        "Integrated authorization failed",
    )

    final_audit = validate_ledger()

    final_audit.assert_ready(run_id)

    require(
        (ROOT / "assessment-policy.json").read_bytes()
        == baseline_bytes,
        "Production policy changed during validation",
    )

    print("PASS: Final execution ledger readiness")
    print("PASS: Production policy remains unchanged")

    print("\n===== COMBINED READINESS DECISION =====")

    print("Decision: EXECUTION_READINESS_VALIDATED")
    print("Enrollment run:", run_id)
    print("Execution ledger validated: True")
    print("Execution policy candidate validated: True")
    print("Global authorization validated: True")
    print("Persistent execution intent created: False")
    print("Continuous concurrency protection: False")
    print("Assessment execution authorized: False")
    print("Assessment execution enabled: False")
    print("Assessments started: 0")

    print("PASS: Combined execution readiness")

    return 0


def main():
    require(
        len(sys.argv) == 2,
        "Expected enrollment run ID required",
    )

    bundle = load_input(sys.stdin)

    try:
        return validate_readiness(
            sys.argv[1],
            bundle,
        )
    finally:
        for key in EXPECTED_USERS:
            bundle[key].clear()

        bundle.clear()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(
            f"FAIL: {type(error).__name__}",
            file=sys.stderr,
        )
        sys.exit(1)