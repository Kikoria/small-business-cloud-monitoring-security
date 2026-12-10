"""Integrated assessment candidate. Read-only execution."""

import json
import re
import sys

from datetime import datetime, timezone
from pathlib import Path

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

from greenbone_assessment_inventory import (
    validate_assessment_inventory,
)

ROOT = Path("/automation")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def load_credentials(stream):
    credentials = json.load(
        stream,
        object_pairs_hook=reject_duplicate_keys,
        parse_constant=reject_constant,
    )

    require(
        isinstance(credentials, dict)
        and set(credentials) == {
            "inventory_reader",
            "scan_provisioner",
        },
        "Invalid credential bundle",
    )

    expected_accounts = {
        "inventory_reader": "greenbone-inventory-reader",
        "scan_provisioner": "greenbone-scan-provisioner",
    }

    for key, username in expected_accounts.items():
        account = credentials[key]

        require(
            isinstance(account, dict)
            and set(account) == {"username", "password"},
            "Invalid account credential structure",
        )

        require(
            account["username"] == username,
            "Unexpected authentication identity",
        )

        require(
            isinstance(account["password"], str)
            and bool(account["password"].strip()),
            "Missing account password",
        )

    return credentials


def connection():
    return UnixSocketConnection(
        path="/run/gvmd/gvmd.sock",
        timeout=60,
    )


def authenticate(gmp, credentials):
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


def collect_reader_inventory(credentials):
    with Gmp(connection=connection()) as gmp:
        authenticate(gmp, credentials)

        print("PASS: Inventory reader authentication")

        tasks = validate_inventory(
            gmp.get_tasks(filter_string="rows=-1")
        )

        evidence = {
            "schema_version": 1,
            "collected_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "account": "greenbone-inventory-reader",
            "visible_task_count": len(tasks),
            "global_visibility_established": False,
            "tasks": tasks,
        }

    print("Inventory reader visible tasks:", len(tasks))

    return evidence


def compare_enrollment(initial, final):
    require(
        initial.run_id == final.run_id,
        "Enrollment run changed",
    )

    require(
        initial.manifest_sha256 == final.manifest_sha256,
        "Enrollment manifest changed",
    )

    require(
        initial.registry_sha256 == final.registry_sha256,
        "Endpoint registry changed",
    )

    require(
        initial.publication_bytes == final.publication_bytes,
        "Enrollment publication changed",
    )


def run_candidate(policy, expected_run_id):
    validate_policy(policy)

    require(
        re.fullmatch(
            r"[0-9]{8}-[0-9]{6}-[0-9]{3}",
            expected_run_id,
        ) is not None,
        "Invalid enrollment run ID",
    )

    require(
        policy["execution_mode"] == "dry_run"
        and policy["assessment_execution_enabled"] is False,
        "Candidate requires disabled assessment execution",
    )

    assessment = policy["assessments"][0]

    print("===== INTEGRATED ASSESSMENT CANDIDATE =====")
    print("Expected enrollment run:", expected_run_id)
    print("Endpoint:", assessment["hostname"])
    print("Execution mode: dry_run")

    print("\n=== Stage 1: Enrollment authorization ===")

    verified = validate_enrollment_evidence(
        ROOT,
        expected_run_id,
        policy,
    )

    credentials = load_credentials(sys.stdin)

    try:
        print("\n=== Stage 2: Inventory reader collection ===")

        evidence = collect_reader_inventory(
            credentials["inventory_reader"]
        )

        print("\n=== Stage 3: Provisioner authentication ===")

        with Gmp(connection=connection()) as gmp:
            authenticate(
                gmp,
                credentials["scan_provisioner"],
            )

            print("PASS: Scan provisioner authentication")

            print("\n=== Stage 4: Existing inventory safeguards ===")

            inventory = validate_live_inventory(
                gmp,
                verified,
                policy,
            )

            print("\n=== Stage 5: Exact target and task validation ===")

            target = validate_live_target_response(
                gmp.get_target(
                    target_id=assessment["target_id"],
                ),
                policy,
            )

            task = validate_live_task_response(
                gmp.get_task(
                    task_id=assessment["task_id"],
                ),
                policy,
            )

            print("\n=== Stage 6: Cross-account inventory validation ===")

            decision = validate_assessment_inventory(
                evidence,
                gmp.get_tasks(filter_string="rows=-1"),
                policy,
            )

            require(
                decision["decision"]
                == "VISIBLE_INVENTORY_VALIDATED",
                "Unexpected inventory decision",
            )

            require(
                decision["assessment_execution_authorized"]
                is False,
                "Unexpected execution authorization",
            )

            print("PASS: Cross-account inventory consistency")

            print("\n=== Stage 7: Final enrollment revalidation ===")

            final_verified = validate_enrollment_evidence(
                ROOT,
                expected_run_id,
                policy,
            )

            compare_enrollment(
                verified,
                final_verified,
            )

            print("PASS: Enrollment evidence remains consistent")

            print("\n===== CANDIDATE DECISION =====")

            print("Decision: VALIDATED_DRY_RUN")
            print("Enrollment run:", final_verified.run_id)
            print("Target UUID:", target.get("id"))
            print("Task UUID:", task.get("id"))
            print("Task status:", task.findtext("status"))
            print("Visible targets:", inventory["visible_targets"])

            print(
                "Inventory reader tasks:",
                decision["inventory_reader_tasks"],
            )

            print(
                "Provisioner tasks:",
                decision["provisioner_tasks"],
            )

            print(
                "Visible blocking tasks:",
                decision["visible_blocking_tasks"],
            )

            print("Global task visibility established: False")
            print("Assessment execution authorized: False")
            print("Assessment execution enabled: False")
            print("Greenbone resources modified: False")
            print("Assessments started: 0")

            print("PASS: Integrated assessment candidate")

    finally:
        for account in credentials.values():
            account.clear()

        credentials.clear()

    return 0


def main():
    require(
        len(sys.argv) == 3,
        "Expected policy path and enrollment run ID",
    )

    policy = load_policy(Path(sys.argv[1]))

    return run_candidate(
        policy,
        sys.argv[2],
    )


if __name__ == "__main__":
    try:
        sys.exit(main())

    except Exception as error:
        print(
            "Assessment candidate rejected: "
            + type(error).__name__,
            file=sys.stderr,
        )

        sys.exit(1)
