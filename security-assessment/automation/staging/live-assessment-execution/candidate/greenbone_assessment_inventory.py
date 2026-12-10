"""Read-only assessment inventory authorization checks."""

from datetime import datetime, timezone

from export_greenbone_task_inventory import validate_inventory


class InventoryAuthorizationError(RuntimeError):
    """Inventory authorization could not be established."""


def require(condition, message):
    if not condition:
        raise InventoryAuthorizationError(message)


def validate_inventory_evidence(evidence, max_age_seconds=60):
    require(
        isinstance(evidence, dict),
        "Invalid inventory evidence"
    )

    require(
        set(evidence) == {
            "schema_version",
            "collected_at",
            "account",
            "visible_task_count",
            "global_visibility_established",
            "tasks"
        },
        "Unexpected inventory evidence fields"
    )

    require(
        type(evidence["schema_version"]) is int
        and evidence["schema_version"] == 1,
        "Unsupported inventory schema"
    )

    require(
        evidence["account"] == "greenbone-inventory-reader",
        "Unexpected inventory account"
    )

    require(
        evidence["global_visibility_established"] is False,
        "Unsupported global visibility assertion"
    )

    collected_at = datetime.fromisoformat(
        evidence["collected_at"]
    )

    require(
        collected_at.tzinfo is not None,
        "Inventory timestamp lacks timezone"
    )

    age = (
        datetime.now(timezone.utc) - collected_at
    ).total_seconds()

    require(
        0 <= age <= max_age_seconds,
        "Inventory evidence is stale or future dated"
    )

    tasks = evidence["tasks"]

    require(
        isinstance(tasks, list),
        "Invalid inventory task collection"
    )

    require(
        type(evidence["visible_task_count"]) is int
        and evidence["visible_task_count"] == len(tasks),
        "Inventory task count mismatch"
    )

    return tasks


def index_tasks(tasks):
    indexed = {}

    for task in tasks:
        require(
            isinstance(task, dict)
            and set(task) == {
                "task_id",
                "name",
                "status",
                "target_id",
                "target_name"
            },
            "Unexpected task inventory fields"
        )

        require(
            all(
                isinstance(value, str) and bool(value.strip())
                for value in task.values()
            ),
            "Invalid task inventory value"
        )

        task_id = task["task_id"]

        require(
            task_id not in indexed,
            "Duplicate task inventory UUID"
        )

        indexed[task_id] = task

    return indexed


def validate_assessment_inventory(
    evidence,
    provisioner_response,
    policy
):
    reader_tasks = index_tasks(
        validate_inventory_evidence(evidence)
    )

    provisioner_tasks = index_tasks(
        validate_inventory(provisioner_response)
    )

    approved = {}

    for assessment in policy["assessments"]:
        if assessment["enabled"] is not True:
            continue

        task_id = assessment["task_id"]

        require(
            task_id not in approved,
            "Duplicate approved task UUID"
        )

        approved[task_id] = assessment

    require(
        bool(approved),
        "No approved assessment tasks"
    )

    require(
        set(reader_tasks) == set(approved),
        "Inventory reader task set differs from policy"
    )

    require(
        set(provisioner_tasks) == set(approved),
        "Provisioner task set differs from policy"
    )

    for task_id, assessment in approved.items():
        reader = reader_tasks[task_id]
        provisioner = provisioner_tasks[task_id]

        require(
            reader == provisioner,
            "Task inventories disagree"
        )

        require(
            reader["name"] == assessment["task_name"],
            "Task name differs from policy"
        )

        require(
            reader["target_id"] == assessment["target_id"],
            "Target UUID differs from policy"
        )

        require(
            reader["target_name"] == assessment["target_name"],
            "Target name differs from policy"
        )

        require(
            reader["status"] == "Done",
            "Task is not in the approved idle state"
        )

        require(
            reader["status"]
            in assessment["allowed_task_statuses"],
            "Task status differs from policy"
        )

    return {
        "decision": "VISIBLE_INVENTORY_VALIDATED",
        "approved_tasks": len(approved),
        "inventory_reader_tasks": len(reader_tasks),
        "provisioner_tasks": len(provisioner_tasks),
        "visible_blocking_tasks": 0,
        "global_visibility_established": False,
        "assessment_execution_authorized": False
    }
