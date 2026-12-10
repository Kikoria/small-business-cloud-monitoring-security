import json
import re
import sys

from pathlib import Path
from datetime import datetime, timezone

sys.path.insert(0, "/automation")

from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import Gmp

from invoke_greenbone_assessments import (
    load_policy,
    validate_policy,
    validate_enrollment_evidence,
    validate_live_inventory,
    validate_live_target_response,
    validate_live_task_response,
    reject_duplicate_keys,
    reject_constant,
)

from export_greenbone_task_inventory import (
    validate_inventory,
    validate_response,
)

from greenbone_global_inventory import (
    validate_global_inventory,
)


ROOT = Path("/automation")

EXPECTED_USERS = {
    "inventory_reader": "greenbone-inventory-reader",
    "scan_provisioner": "greenbone-scan-provisioner",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load_input(stream):
    bundle = json.load(
        stream,
        object_pairs_hook=reject_duplicate_keys,
        parse_constant=reject_constant,
    )

    require(
        isinstance(bundle, dict)
        and set(bundle) == {
            "database_inventory",
            "inventory_reader",
            "scan_provisioner",
        },
        "Invalid input bundle",
    )

    require(
        isinstance(bundle["database_inventory"], dict),
        "Invalid database evidence",
    )

    for key, expected_username in EXPECTED_USERS.items():
        credentials = bundle[key]

        require(
            isinstance(credentials, dict)
            and set(credentials) == {
                "username",
                "password",
            },
            "Invalid credential structure",
        )

        require(
            credentials["username"] == expected_username,
            "Unexpected credential identity",
        )

        require(
            isinstance(credentials["password"], str)
            and bool(credentials["password"].strip()),
            "Invalid credential password",
        )

    return bundle


def connect():
    return UnixSocketConnection(
        path="/run/gvmd/gvmd.sock",
        timeout=60,
    )


def authenticate(gmp, credentials, expected_username):
    require(
        credentials["username"] == expected_username,
        "Unexpected authentication identity",
    )

    try:
        response = gmp.authenticate(
            credentials["username"],
            credentials["password"],
        )

        validate_response(
            response,
            "authenticate_response",
        )
    finally:
        credentials.clear()

    print(f"PASS: {expected_username} authentication")


def collect_tasks(gmp):
    response = gmp.get_tasks(
        filter_string="rows=-1",
    )

    tasks = validate_inventory(response)

    require(
        isinstance(tasks, list),
        "Invalid GMP inventory collection",
    )

    return tasks


def collect_reader_tasks(credentials):
    with Gmp(connection=connect()) as gmp:
        authenticate(
            gmp,
            credentials,
            EXPECTED_USERS["inventory_reader"],
        )

        tasks = collect_tasks(gmp)

        print("Inventory reader tasks:", len(tasks))

        return tasks


def compare_enrollment(initial, final):
    for field in (
        "run_id",
        "manifest_sha256",
        "registry_sha256",
        "publication_bytes",
    ):
        require(
            getattr(initial, field) == getattr(final, field),
            "Enrollment evidence changed during validation",
        )

    print("PASS: Enrollment evidence remains consistent")


def validate_database_freshness(evidence):
    timestamp = datetime.fromisoformat(
        evidence["collected_at"]
    )

    require(
        timestamp.tzinfo is not None
        and timestamp.utcoffset() is not None,
        "Database timestamp lacks timezone",
    )

    age = (
        datetime.now(timezone.utc) - timestamp
    ).total_seconds()

    require(
        0 <= age <= 60,
        "Database evidence expired",
    )

    return age


def run_assessment(policy, run_id, bundle):
    validate_policy(policy)

    require(
        policy["execution_mode"] == "dry_run"
        and policy["assessment_execution_enabled"] is False,
        "Assessment execution must remain disabled",
    )

    require(
        isinstance(run_id, str)
        and re.fullmatch(
            r"[0-9]{8}-[0-9]{6}-[0-9]{3}",
            run_id,
        ) is not None,
        "Invalid enrollment run ID",
    )

    assessment = policy["assessments"][0]
    evidence = bundle["database_inventory"]

    print("=== Integrated global assessment dry run ===")
    print("Expected enrollment run:", run_id)
    print("Endpoint:", assessment["hostname"])
    print("Address:", assessment["ip"])

    print("\n=== Enrollment evidence authorization ===")

    verified = validate_enrollment_evidence(
        ROOT,
        run_id,
        policy,
    )

    validate_database_freshness(evidence)

    print("\n=== Inventory reader authentication ===")

    reader_tasks = collect_reader_tasks(
        bundle["inventory_reader"],
    )

    print("\n=== Provisioner authentication ===")

    with Gmp(connection=connect()) as gmp:
        authenticate(
            gmp,
            bundle["scan_provisioner"],
            EXPECTED_USERS["scan_provisioner"],
        )

        print("\n=== Live inventory validation ===")

        inventory = validate_live_inventory(
            gmp,
            verified,
            policy,
        )

        require(
            inventory["visible_blocking_tasks"] == 0,
            "Blocking visible assessments detected",
        )

        print("\n=== Exact live target validation ===")

        target = validate_live_target_response(
            gmp.get_target(
                target_id=assessment["target_id"],
            ),
            policy,
        )

        print("\n=== Exact live task validation ===")

        task = validate_live_task_response(
            gmp.get_task(
                task_id=assessment["task_id"],
            ),
            policy,
        )

        print("\n=== Authoritative global inventory gate ===")

        provisioner_tasks = collect_tasks(gmp)

        decision = validate_global_inventory(
            evidence,
            reader_tasks,
            provisioner_tasks,
            policy,
        )

        require(
            decision["decision"]
            == "GLOBAL_INVENTORY_VALIDATED_DRY_RUN",
            "Unexpected global inventory decision",
        )

        require(
            decision["global_inventory_consistent"] is True,
            "Global inventory inconsistency",
        )

        require(
            decision["assessment_execution_authorized"] is False
            and decision["assessment_execution_enabled"] is False,
            "Unexpected execution authorization",
        )

        print(
            json.dumps(
                decision,
                indent=2,
                allow_nan=False,
            )
        )

        print("PASS: Global inventory authorization gate")

        print("\n=== Final enrollment revalidation ===")

        final_verified = validate_enrollment_evidence(
            ROOT,
            run_id,
            policy,
        )

        compare_enrollment(
            verified,
            final_verified,
        )

        final_age = validate_database_freshness(
            evidence,
        )

        print(
            "Final database inventory age:",
            round(final_age, 3),
        )

        print("PASS: Final database inventory freshness")

        print("\n===== GLOBAL ASSESSMENT DECISION =====")

        print("Decision: GLOBAL_ASSESSMENT_VALIDATED_DRY_RUN")
        print("Enrollment run:", final_verified.run_id)
        print("Endpoint:", assessment["hostname"])
        print("Address:", assessment["ip"])
        print("Target UUID:", target.get("id"))
        print("Task UUID:", task.get("id"))
        print("Task status:", task.findtext("status"))
        print("Global inventory consistent: True")
        print("Continuous concurrency protection: False")
        print("Assessment execution authorized: False")
        print("Assessment execution enabled: False")
        print("Greenbone resources modified: False")
        print("Assessments started: 0")
        print("PASS: Integrated global assessment dry run")

    return 0


def main():
    require(
        len(sys.argv) == 3,
        "Policy path and enrollment run ID required",
    )

    policy_path = Path(sys.argv[1])

    require(
        policy_path == ROOT / "assessment-policy.json",
        "Unexpected policy path",
    )

    policy = load_policy(policy_path)
    bundle = load_input(sys.stdin)

    try:
        return run_assessment(
            policy,
            sys.argv[2],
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