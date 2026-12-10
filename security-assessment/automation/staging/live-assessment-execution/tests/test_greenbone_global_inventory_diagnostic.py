"""Live, read-only global inventory integration test."""

import copy
import json
import sys

from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, "/automation")
sys.path.insert(0, "/candidate")

from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import Gmp

from invoke_greenbone_assessments import (
    load_policy,
    validate_policy,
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


def collect_tasks(credentials, expected_username):
    if credentials["username"] != expected_username:
        raise ValueError("Unexpected credential identity")

    connection = UnixSocketConnection(
        path="/run/gvmd/gvmd.sock",
        timeout=60,
    )

    with Gmp(connection=connection) as gmp:
        response = gmp.authenticate(
            credentials["username"],
            credentials["password"],
        )

        validate_response(
            response,
            "authenticate_response",
        )

        print(f"PASS: {expected_username} authentication")

        response = gmp.get_tasks(
            filter_string="rows=-1"
        )

        tasks = validate_inventory(response)

        if not isinstance(tasks, list):
            raise ValueError("Unexpected GMP inventory format")

        print(f"Visible tasks: {len(tasks)}")

        return tasks


def run_regression_tests(evidence, reader, provisioner, policy):
    passed = 0

    def expect_rejection(name, mutation):
        nonlocal passed

        candidate = copy.deepcopy(evidence)

        mutation(candidate)

        try:
            validate_global_inventory(
                candidate,
                reader,
                provisioner,
                policy,
            )
        except (ValueError, TypeError, KeyError):
            print(f"PASS: Rejected {name}")
            passed += 1
            return

        raise RuntimeError(
            f"Unexpected acceptance: {name}"
        )

    def approved(data):
        return next(
            task for task in data["tasks"]
            if task["hidden"] == 0
        )

    def trashed(data):
        return next(
            task for task in data["tasks"]
            if task["hidden"] == 2
        )

    def add_unexpected_task(data):
        task = copy.deepcopy(approved(data))

        task["task_id"] = (
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
        )

        data["tasks"].append(task)
        data["task_count"] += 1

    def add_duplicate_task(data):
        data["tasks"].append(
            copy.deepcopy(approved(data))
        )

        data["task_count"] += 1

    def set_running(data):
        approved(data)["run_status"] = 4
        approved(data)["status"] = "Running"

    def set_queued(data):
        approved(data)["run_status"] = 18
        approved(data)["status"] = "Queued"

    expect_rejection(
        "stale inventory",
        lambda d: d.update(
            collected_at=(
                datetime.now(timezone.utc)
                - timedelta(seconds=120)
            ).isoformat()
        ),
    )

    expect_rejection(
        "future-dated inventory",
        lambda d: d.update(
            collected_at=(
                datetime.now(timezone.utc)
                + timedelta(seconds=120)
            ).isoformat()
        ),
    )

    expect_rejection(
        "non-read-only evidence",
        lambda d: d.update(
            transaction_read_only=False
        ),
    )

    expect_rejection(
        "filtered inventory",
        lambda d: d.update(
            inventory_unfiltered=False
        ),
    )

    expect_rejection(
        "incorrect task count",
        lambda d: d.update(task_count=99),
    )

    expect_rejection(
        "unexpected executable task",
        add_unexpected_task,
    )

    expect_rejection(
        "duplicate task identity",
        add_duplicate_task,
    )

    expect_rejection(
        "running assessment",
        set_running,
    )

    expect_rejection(
        "queued assessment",
        set_queued,
    )

    expect_rejection(
        "unknown execution status",
        lambda d: approved(d).update(
            run_status=999
        ),
    )

    expect_rejection(
        "changed target scope",
        lambda d: approved(d).update(
            target_hosts="192.168.86.226"
        ),
    )

    expect_rejection(
        "native schedule",
        lambda d: approved(d).update(
            schedule_reference=1
        ),
    )

    expect_rejection(
        "restored temporary task",
        lambda d: trashed(d).update(hidden=0),
    )

    expect_rejection(
        "unexpected hidden task",
        lambda d: trashed(d).update(
            task_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
        ),
    )

    expect_rejection(
        "trashed task execution history",
        lambda d: trashed(d).update(start_time=1),
    )

    if passed != 15:
        raise RuntimeError(
            "Regression test count mismatch"
        )

    print(f"Global inventory negative tests: {passed}/15")


def main():
    bundle = json.load(
        sys.stdin,
        object_pairs_hook=reject_duplicate_keys,
        parse_constant=reject_constant,
    )

    policy = load_policy(
        Path("/automation/assessment-policy.json")
    )

    validate_policy(policy)

    evidence = bundle["database_inventory"]

    print("=== Live GMP inventory collection ===")

    try:
        reader = collect_tasks(
            bundle["inventory_reader"],
            "greenbone-inventory-reader",
        )

        provisioner = collect_tasks(
            bundle["scan_provisioner"],
            "greenbone-scan-provisioner",
        )
    finally:
        bundle["inventory_reader"].clear()
        bundle["scan_provisioner"].clear()

    print("=== Authoritative global inventory validation ===")

    import ast

    validator_path = Path(
        "/candidate/greenbone_global_inventory.py"
    )

    tree = ast.parse(
        validator_path.read_text(encoding="utf-8")
    )

    allowed_messages = set()

    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "require"
            and len(node.args) == 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
        ):
            allowed_messages.add(node.args[1].value)

    print("=== Safe inventory field diagnostics ===")

    for label, tasks in (
        ("Reader", reader),
        ("Provisioner", provisioner),
        ("Database", evidence["tasks"]),
    ):
        print(f"{label} task count: {len(tasks)}")

        for task in tasks:
            print(
                f"{label} record fields: "
                f"{sorted(task.keys())}"
            )

            for field in (
                "task_id",
                "task_name",
                "target_id",
                "target_name",
                "status",
                "hidden",
                "run_status",
            ):
                if field in task:
                    print(
                        f"{label} {field}: "
                        f"{task[field]!r}"
                    )

    print(
        "Database collection timestamp: "
        f"{evidence['collected_at']}"
    )

    print(
        "Current UTC timestamp: "
        f"{datetime.now(timezone.utc).isoformat()}"
    )

    try:
        result = validate_global_inventory(
            evidence,
            reader,
            provisioner,
            policy,
        )
    except ValueError as error:
        message = str(error)

        if message in allowed_messages:
            print(f"VALIDATION REJECTION: {message}")
        else:
            print(
                "VALIDATION REJECTION: "
                "Unclassified ValueError"
            )

        raise

    print(json.dumps(result, indent=2))

    print("PASS: Global database and GMP inventory consistency")

    print("=== Consolidated negative regression tests ===")

    run_regression_tests(
        evidence,
        reader,
        provisioner,
        policy,
    )

    print("Assessment execution authorized: False")
    print("Greenbone resources modified: False")
    print("Assessments started: 0")
    print("PASS: Consolidated global inventory integration")

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(
            f"FAIL: {type(error).__name__}",
            file=sys.stderr,
        )
        sys.exit(1)