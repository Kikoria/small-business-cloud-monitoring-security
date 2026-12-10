"""Read-only permission evidence reconciliation.

Explicit assignments are not proof of effective access.
This module never authorizes or applies permission changes.
"""

import argparse
import hashlib
import json
import math
import sys
import time

from pathlib import Path

from adapters.greenbone.permission_discovery import (
    DiscoveryError,
    normalize_permissions,
)

from adapters.greenbone.permissions import validate_policy


MAX_EVIDENCE_BYTES = 32 * 1024 * 1024

EXPECTED_FIELDS = {
    "schema_version",
    "read_only",
    "observed_at",
    "users",
    "roles",
    "groups",
    "role_memberships",
    "group_memberships",
    "permissions",
    "permissions_trash",
    "resources",
    "tasks",
}


class ReconciliationError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ReconciliationError(message)


def unique_pairs(pairs):
    result = {}

    for key, value in pairs:
        require(key not in result, "Duplicate JSON key")
        result[key] = value

    return result


def reject_constant(value):
    raise ReconciliationError("Nonfinite JSON constant")


def parse_json(raw):
    require(
        isinstance(raw, bytes)
        and 0 < len(raw) <= MAX_EVIDENCE_BYTES,
        "Invalid evidence size",
    )

    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_pairs,
            parse_constant=reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError):
        raise ReconciliationError("Invalid JSON evidence") from None


def numeric(value):
    return (
        type(value) in (int, float)
        and math.isfinite(value)
    )


def reconcile(
    raw,
    principal_name,
    policy,
    *,
    now=None,
    max_age=60,
):
    validate_policy(policy)

    require(
        numeric(max_age) and 0 < max_age <= 300,
        "Invalid evidence age limit",
    )

    snapshot = parse_json(raw)

    require(
        isinstance(snapshot, dict)
        and set(snapshot) == EXPECTED_FIELDS,
        "Unexpected evidence fields",
    )

    observed = snapshot["observed_at"]
    now = time.time() if now is None else now

    require(
        numeric(observed) and observed > 0 and numeric(now),
        "Invalid evidence timestamp",
    )

    age = now - observed

    require(age >= 0, "Future evidence timestamp")
    require(age <= max_age, "Expired permission evidence")

    require(
        isinstance(snapshot["permissions_trash"], list)
        and all(
            isinstance(row, dict)
            for row in snapshot["permissions_trash"]
        ),
        "Invalid trashed permission collection",
    )

    result = normalize_permissions(
        snapshot,
        principal_name,
        policy,
    )

    require(
        result["permission_application_authorized"] is False
        and result["assessment_execution_authorized"] is False
        and result["mutations_performed"] is False,
        "Unexpected authorization result",
    )

    blockers = set(result["blockers"])

    if policy["inventory"]["role_name"] not in result["assigned_roles"]:
        blockers.add("dedicated_role_not_assigned")

    if result["desired_commands_not_explicitly_assigned"]:
        blockers.add("desired_commands_require_validation")

    if result["additional_read_command_names"]:
        blockers.add("additional_read_commands_present")

    if result["resources_without_explicit_read_grants"]:
        blockers.add("resource_visibility_requires_validation")

    result.update({
        "mode": "dry_run",
        "evidence_sha256": hashlib.sha256(raw).hexdigest(),
        "evidence_observed_at": observed,
        "evidence_age_seconds": age,
        "evidence_freshness_verified": True,
        "evidence_authenticity_verified": False,
        "trashed_permission_count": len(
            snapshot["permissions_trash"]
        ),
        "blockers": sorted(blockers),
        "policy_matches_evidence": False,
        "legacy_permission_planner_invoked": False,
        "effective_access_verified": False,
        "permission_application_authorized": False,
        "assessment_execution_authorized": False,
    })

    return result


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--policy", required=True)
    parser.add_argument("--principal", required=True)
    parser.add_argument("--max-age", type=float, default=60)

    args = parser.parse_args()

    try:
        policy = parse_json(Path(args.policy).read_bytes())

        raw = sys.stdin.buffer.read(MAX_EVIDENCE_BYTES + 1)

        result = reconcile(
            raw,
            args.principal,
            policy,
            max_age=args.max_age,
        )

        print(json.dumps(result, indent=2, sort_keys=True))
        return 0

    except (ValueError, OSError, TypeError, KeyError):
        print(
            "FAIL: Permission reconciliation rejected evidence",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())