"""Strict policy binding for controlled assessment integration."""

import copy
import hashlib
import json
import sys

from pathlib import Path

sys.path.insert(0, "/automation")

from invoke_greenbone_assessments import (
    validate_policy,
    reject_duplicate_keys,
    reject_constant,
)


BASELINE_SHA256 = (
    "9a303a554ff1b9ce029e86432d92f84118"
    "e1f3ced52512854364f2e0ede0b6ef"
)

BASELINE_PATH = Path(
    "/automation/assessment-policy.json"
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def parse_policy(data):
    require(
        isinstance(data, bytes)
        and 0 < len(data) <= 65536,
        "Invalid policy bytes",
    )

    policy = json.loads(
        data.decode("utf-8-sig"),
        object_pairs_hook=reject_duplicate_keys,
        parse_constant=reject_constant,
    )

    require(
        isinstance(policy, dict),
        "Invalid policy structure",
    )

    return policy


def canonical_policy(policy):
    return json.dumps(
        policy,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def load_trusted_baseline():
    require(
        BASELINE_PATH.is_file()
        and not BASELINE_PATH.is_symlink(),
        "Trusted baseline unavailable",
    )

    data = BASELINE_PATH.read_bytes()

    digest = hashlib.sha256(data).hexdigest()

    require(
        digest == BASELINE_SHA256,
        "Trusted baseline checksum mismatch",
    )

    policy = parse_policy(data)

    validate_policy(policy)

    return policy, data


def validate_execution_policy(policy_bytes):
    """
    Validate an execution-policy candidate.

    Successful validation does not authorize execution.
    """

    baseline, _ = load_trusted_baseline()

    candidate = parse_policy(policy_bytes)

    require(
        set(candidate) == set(baseline),
        "Unexpected execution policy fields",
    )

    require(
        candidate["execution_mode"] == "live",
        "Live policy candidate required",
    )

    require(
        candidate["assessment_execution_enabled"] is True,
        "Execution policy candidate is disabled",
    )

    authorization_policy = copy.deepcopy(candidate)

    authorization_policy["execution_mode"] = "dry_run"

    authorization_policy[
        "assessment_execution_enabled"
    ] = False

    validate_policy(authorization_policy)

    require(
        canonical_policy(authorization_policy)
        == canonical_policy(baseline),
        "Execution policy differs from trusted scope",
    )

    return candidate, authorization_policy


def validate_policy_binding(policy, policy_bytes):
    parsed = parse_policy(policy_bytes)

    require(
        canonical_policy(policy)
        == canonical_policy(parsed),
        "Policy object and bytes disagree",
    )

    return hashlib.sha256(
        policy_bytes
    ).hexdigest()


def validate_candidate_only():
    baseline, original_bytes = load_trusted_baseline()

    candidate = copy.deepcopy(baseline)

    candidate["execution_mode"] = "live"

    candidate[
        "assessment_execution_enabled"
    ] = True

    candidate_bytes = canonical_policy(candidate)

    parsed, authorization_policy = (
        validate_execution_policy(candidate_bytes)
    )

    digest = validate_policy_binding(
        parsed,
        candidate_bytes,
    )

    require(
        canonical_policy(authorization_policy)
        == canonical_policy(baseline),
        "Authorization scope changed",
    )

    require(
        BASELINE_PATH.read_bytes() == original_bytes,
        "Production policy changed",
    )

    print("PASS: Trusted production policy")
    print("PASS: Complete candidate policy validation")
    print("PASS: Exact authorization scope preserved")
    print("PASS: Policy object and byte binding")
    print("PASS: Production policy remains unchanged")

    print("Candidate policy SHA256:", digest)

    print("Execution policy candidate validated: True")
    print("Assessment execution authorized: False")
    print("Assessments started: 0")

    return 0


if __name__ == "__main__":
    try:
        sys.exit(validate_candidate_only())
    except Exception as error:
        print(
            f"FAIL: {type(error).__name__}",
            file=sys.stderr,
        )
        sys.exit(1)