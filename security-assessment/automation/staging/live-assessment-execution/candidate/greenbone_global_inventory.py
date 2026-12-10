"""Fail-closed validation of authoritative Greenbone task inventory."""

from datetime import datetime, timezone
from uuid import UUID


MAX_INVENTORY_AGE_SECONDS = 60

KNOWN_TRASHED_TASK_ID = "f7c9b792-5b59-4707-8a4b-48e1958e3a13"
KNOWN_TRASHED_TASK_NAME = "Visibility-Validation-Temporary"

EVIDENCE_FIELDS = {
    "schema_version",
    "source",
    "collected_at",
    "database_name",
    "transaction_read_only",
    "inventory_unfiltered",
    "task_count",
    "tasks",
}

DATABASE_TASK_FIELDS = {
    "task_id",
    "task_name",
    "hidden",
    "run_status",
    "status",
    "usage_type",
    "target_location",
    "target_id",
    "target_name",
    "target_hosts",
    "exclude_hosts",
    "schedule_reference",
    "start_time",
    "end_time",
}

STATUS_NAMES = {
    0: "Delete Requested",
    1: "Done",
    2: "New",
    3: "Requested",
    4: "Running",
    10: "Stop Requested",
    11: "Stop Requested",
    12: "Stopped",
    14: "Ultimate Delete Requested",
    16: "Delete Requested",
    17: "Ultimate Delete Requested",
    18: "Queued",
    19: "Processing",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_uuid(value):
    require(
        isinstance(value, str),
        "UUID must be a string",
    )

    require(
        str(UUID(value)) == value,
        "UUID must be canonical",
    )

    return value


def validate_text(value, field):
    require(
        isinstance(value, str)
        and bool(value.strip())
        and value == value.strip(),
        f"Invalid {field}",
    )

    return value


def validate_timestamp(value):
    require(
        isinstance(value, str),
        "Invalid inventory timestamp",
    )

    timestamp = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    require(
        timestamp.tzinfo is not None,
        "Inventory timestamp has no timezone",
    )

    age = (
        datetime.now(timezone.utc)
        - timestamp.astimezone(timezone.utc)
    ).total_seconds()

    require(
        0 <= age <= MAX_INVENTORY_AGE_SECONDS,
        "Global inventory evidence is stale or future-dated",
    )

    return age


def validate_database_task(task):
    require(
        isinstance(task, dict)
        and set(task) == DATABASE_TASK_FIELDS,
        "Invalid database task schema",
    )

    validate_uuid(task["task_id"])
    validate_uuid(task["target_id"])

    for field in (
        "task_name",
        "target_name",
        "target_hosts",
        "usage_type",
        "status",
    ):
        validate_text(task[field], field)

    for field in (
        "hidden",
        "run_status",
        "target_location",
        "schedule_reference",
    ):
        require(
            type(task[field]) is int,
            f"Invalid integer field: {field}",
        )

    require(
        task["hidden"] in (0, 2),
        "Unknown task visibility classification",
    )

    require(
        task["run_status"] in STATUS_NAMES,
        "Unknown database execution status",
    )

    require(
        STATUS_NAMES[task["run_status"]] == task["status"],
        "Database execution status mapping mismatch",
    )

    require(
        task["usage_type"] == "scan",
        "Unexpected task usage type",
    )

    require(
        task["target_location"] == 0,
        "Unexpected target location",
    )

    require(
        task["schedule_reference"] == 0,
        "Native task schedule detected",
    )

    require(
        task["exclude_hosts"] == "",
        "Unexpected excluded hosts",
    )

    for field in ("start_time", "end_time"):
        value = task[field]

        require(
            value is None
            or (type(value) is int and value >= 0),
            f"Invalid execution history: {field}",
        )

    return task


def validate_global_evidence(evidence):
    require(
        isinstance(evidence, dict)
        and set(evidence) == EVIDENCE_FIELDS,
        "Invalid global inventory evidence schema",
    )

    require(
        type(evidence["schema_version"]) is int
        and evidence["schema_version"] == 1,
        "Unsupported global inventory schema",
    )

    require(
        evidence["source"] == "greenbone-postgresql",
        "Unexpected inventory source",
    )

    require(
        evidence["database_name"] == "gvmd",
        "Unexpected database name",
    )

    require(
        evidence["transaction_read_only"] is True,
        "Read-only database evidence required",
    )

    require(
        evidence["inventory_unfiltered"] is True,
        "Unfiltered database inventory required",
    )

    validate_timestamp(evidence["collected_at"])

    tasks = evidence["tasks"]

    require(
        isinstance(tasks, list),
        "Invalid database task collection",
    )

    require(
        type(evidence["task_count"]) is int
        and evidence["task_count"] == len(tasks),
        "Global database task count mismatch",
    )

    indexed = {}

    for task in tasks:
        validate_database_task(task)

        task_id = task["task_id"]

        require(
            task_id not in indexed,
            "Duplicate database task UUID",
        )

        indexed[task_id] = task

    return indexed


def index_gmp_tasks(tasks):
    require(
        isinstance(tasks, list),
        "Invalid GMP task collection",
    )

    indexed = {}

    required_fields = {
        "task_id",
        "name",
        "status",
        "target_id",
        "target_name",
    }

    for task in tasks:
        require(
            isinstance(task, dict)
            and set(task) == required_fields,
            "Invalid GMP task record",
        )

        task_id = validate_uuid(task["task_id"])

        target_id = validate_uuid(task["target_id"])

        task_name = validate_text(
            task["name"],
            "name",
        )

        status = validate_text(
            task["status"],
            "status",
        )

        target_name = validate_text(
            task["target_name"],
            "target_name",
        )

        require(
            task_id not in indexed,
            "Duplicate GMP task UUID",
        )

        indexed[task_id] = {
            "task_id": task_id,
            "task_name": task_name,
            "status": status,
            "target_id": target_id,
            "target_name": target_name,
        }

    return indexed


def validate_known_trashed_task(task, approved):
    require(
        task["task_id"] == KNOWN_TRASHED_TASK_ID,
        "Unexpected hidden task",
    )

    require(
        task["task_name"] == KNOWN_TRASHED_TASK_NAME,
        "Trashed task name mismatch",
    )

    require(
        task["hidden"] == 2
        and task["run_status"] == 2
        and task["status"] == "New",
        "Trashed task classification changed",
    )

    require(
        task["start_time"] is None
        and task["end_time"] is None,
        "Trashed task has execution history",
    )

    require(
        task["schedule_reference"] == 0,
        "Trashed task has a schedule",
    )

    require(
        task["target_id"] == approved["target_id"]
        and task["target_name"] == approved["target_name"],
        "Trashed task target binding changed",
    )

    require(
        task["target_hosts"]
        == ",".join(approved["expected_hosts"]),
        "Trashed task host scope changed",
    )


def validate_global_inventory(
    evidence,
    reader_tasks,
    provisioner_tasks,
    policy,
):
    require(
        isinstance(policy, dict),
        "Invalid assessment policy",
    )

    require(
        policy.get("execution_mode") == "dry_run"
        and policy.get("assessment_execution_enabled") is False,
        "Global inventory candidate requires dry-run mode",
    )

    assessments = policy.get("assessments")

    require(
        isinstance(assessments, list)
        and len(assessments) == 1,
        "Exactly one policy assessment is required",
    )

    approved = assessments[0]

    require(
        approved.get("enabled") is True,
        "Approved assessment is disabled",
    )

    approved_id = validate_uuid(approved["task_id"])

    database = validate_global_evidence(evidence)

    reader = index_gmp_tasks(reader_tasks)

    provisioner = index_gmp_tasks(provisioner_tasks)

    require(
        set(reader) == {approved_id},
        "Inventory reader task set differs from policy",
    )

    require(
        set(provisioner) == {approved_id},
        "Provisioner task set differs from policy",
    )

    require(
        reader == provisioner,
        "Cross-account GMP inventory mismatch",
    )

    executable = {}
    excluded_trash = []

    for task_id, task in database.items():
        if task["hidden"] == 2:
            validate_known_trashed_task(task, approved)

            excluded_trash.append(task_id)

            continue

        require(
            task_id == approved_id,
            "Unexpected executable database task",
        )

        require(
            task["hidden"] == 0,
            "Executable task visibility mismatch",
        )

        require(
            task["run_status"] == 1
            and task["status"] == "Done",
            "Approved database task is not Done",
        )

        require(
            task["status"] in approved["allowed_task_statuses"],
            "Database task status is not policy-authorized",
        )

        require(
            task["task_name"] == approved["task_name"],
            "Database task name mismatch",
        )

        require(
            task["target_id"] == approved["target_id"]
            and task["target_name"] == approved["target_name"],
            "Database target binding mismatch",
        )

        require(
            task["target_hosts"]
            == ",".join(approved["expected_hosts"]),
            "Database target scope mismatch",
        )

        executable[task_id] = {
            "task_id": task_id,
            "task_name": task["task_name"],
            "status": task["status"],
            "target_id": task["target_id"],
            "target_name": task["target_name"],
        }

    require(
        set(executable) == {approved_id},
        "Executable database inventory differs from policy",
    )

    require(
        executable == reader == provisioner,
        "Database and GMP inventories disagree",
    )

    age = validate_timestamp(evidence["collected_at"])

    return {
        "decision": "GLOBAL_INVENTORY_VALIDATED_DRY_RUN",
        "database_task_count": len(database),
        "executable_task_count": len(executable),
        "excluded_trashed_task_count": len(excluded_trash),
        "excluded_trashed_task_ids": sorted(excluded_trash),
        "inventory_reader_tasks": len(reader),
        "provisioner_tasks": len(provisioner),
        "inventory_age_seconds": round(age, 3),
        "global_inventory_consistent": True,
        "continuous_concurrency_protection": False,
        "assessment_execution_authorized": False,
        "assessment_execution_enabled": False,
    }