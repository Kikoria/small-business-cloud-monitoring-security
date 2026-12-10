import json
import sys
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import Gmp


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def validate_response(response, expected_tag):
    root = (
        response
        if hasattr(response, "tag")
        else ET.fromstring(response)
    )

    require(root.tag == expected_tag, "Unexpected response type")
    require(root.get("status") == "200", "GMP request rejected")

    return root


def canonical_uuid(value):
    require(isinstance(value, str), "Missing UUID")

    normalized = str(uuid.UUID(value))

    require(value == normalized, "Noncanonical UUID")

    return normalized


def required_text(element, path):
    value = element.findtext(path)

    require(
        isinstance(value, str) and bool(value.strip()),
        "Missing required task field"
    )

    return value.strip()


def validate_inventory(response):
    root = validate_response(response, "get_tasks_response")

    tasks = []
    seen = set()

    for task in root.findall("task"):
        task_id = canonical_uuid(task.get("id"))

        require(task_id not in seen, "Duplicate task UUID")
        seen.add(task_id)

        target = task.find("target")
        require(target is not None, "Missing task target")

        tasks.append({
            "task_id": task_id,
            "name": required_text(task, "name"),
            "status": required_text(task, "status"),
            "target_id": canonical_uuid(target.get("id")),
            "target_name": required_text(target, "name")
        })

    count = root.find("task_count")
    require(count is not None, "Missing task count")

    total = int(count.text.strip())
    filtered = int(required_text(count, "filtered"))
    page = int(required_text(count, "page"))

    require(
        total == filtered == page == len(tasks),
        "Visible task inventory count mismatch"
    )

    return sorted(tasks, key=lambda task: task["task_id"])


def main():
    credentials = json.load(sys.stdin)

    require(
        isinstance(credentials, dict)
        and set(credentials) == {"username", "password"},
        "Invalid credential structure"
    )

    require(
        credentials["username"] == "greenbone-inventory-reader",
        "Unexpected inventory account"
    )

    require(
        isinstance(credentials["password"], str)
        and bool(credentials["password"]),
        "Missing password"
    )

    connection = UnixSocketConnection(
        path="/run/gvmd/gvmd.sock",
        timeout=60
    )

    with Gmp(connection=connection) as gmp:
        response = gmp.authenticate(
            credentials["username"],
            credentials["password"]
        )

        credentials.clear()

        validate_response(response, "authenticate_response")

        response = gmp.get_tasks(filter_string="rows=-1")
        tasks = validate_inventory(response)

    inventory = {
        "schema_version": 1,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "account": "greenbone-inventory-reader",
        "visible_task_count": len(tasks),
        "global_visibility_established": False,
        "tasks": tasks
    }

    print(json.dumps(inventory, indent=2))

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(
            "Task inventory failed: " + type(error).__name__,
            file=sys.stderr
        )
        sys.exit(1)
