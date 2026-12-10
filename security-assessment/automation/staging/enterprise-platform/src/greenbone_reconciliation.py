"""Read-only, OS-independent Greenbone resource reconciliation.

All inventory and ownership evidence must eventually originate
from trusted operational adapters.

Reconciliation does not authorize external mutations.
"""

import copy
import ipaddress
import math
import time

from uuid import UUID, uuid4

from state import StateError, digest, require


SCHEMA_VERSION = 1

INVENTORY_FIELDS = {
    "schema_version",
    "observed_at",
    "complete",
    "global_visibility",
    "scanners",
    "scan_configurations",
    "port_lists",
    "targets",
    "tasks",
}

CATALOG_FIELDS = {
    "id",
    "name",
}

TARGET_FIELDS = {
    "id",
    "name",
    "hosts",
    "excluded_hosts",
    "port_list_id",
    "alive_test",
    "credential_ids",
    "trashed",
}

TASK_FIELDS = {
    "id",
    "name",
    "target_id",
    "scanner_id",
    "scan_configuration_id",
    "schedule_id",
    "status",
    "trashed",
}

BINDING_FIELDS = {
    "endpoint_id",
    "endpoint_revision",
    "profile_digest",
    "target_id",
    "task_id",
    "revision",
}

INACTIVE_TASK_STATES = {
    "new",
    "done",
    "stopped",
    "interrupted",
}

ACTIVE_TASK_STATES = {
    "requested",
    "queued",
    "running",
    "stop_requested",
    "resume_requested",
    "processing",
}


class ReconciliationError(StateError):
    pass


def check(condition, message):
    if not condition:
        raise ReconciliationError(message)


def valid_text(value):
    return (
        isinstance(value, str)
        and bool(value)
        and value == value.strip()
    )


def valid_uuid(value):
    if not isinstance(value, str):
        return False

    try:
        return str(UUID(value)) == value
    except (ValueError, AttributeError):
        return False


def valid_revision(value):
    return type(value) is int and value >= 1


def valid_digest(value):
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(c in "0123456789abcdef" for c in value)
    )


def valid_time(value):
    if type(value) not in (int, float):
        return False

    try:
        return math.isfinite(value) and value > 0
    except (OverflowError, ValueError):
        return False


def exact_fields(record, fields, label):
    check(
        isinstance(record, dict)
        and set(record) == fields,
        f"Invalid {label} fields",
    )


def canonical_address(value):
    check(valid_text(value), "Invalid endpoint address")

    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ReconciliationError(
            "Invalid endpoint address"
        ) from None

    check(
        address.version == 4
        and str(address) == value
        and not address.is_unspecified
        and not address.is_loopback
        and not address.is_multicast
        and not address.is_link_local,
        "Unsupported endpoint address",
    )

    return address


def parse_scope(value):
    """Parse normalized IPv4 addresses, CIDRs and ranges.

    Hostnames and unsupported expressions are not guessed.
    The operational adapter must resolve or reject them.
    """

    check(valid_text(value), "Invalid target scope")

    try:
        if "-" in value:
            parts = value.split("-")

            check(
                len(parts) == 2,
                "Invalid target range",
            )

            start = ipaddress.IPv4Address(parts[0])
            end = ipaddress.IPv4Address(parts[1])

            check(
                int(start) <= int(end),
                "Invalid target range",
            )

            return int(start), int(end)

        if "/" in value:
            network = ipaddress.IPv4Network(
                value,
                strict=True,
            )

            return (
                int(network.network_address),
                int(network.broadcast_address),
            )

        address = ipaddress.IPv4Address(value)

        return int(address), int(address)

    except ValueError:
        raise ReconciliationError(
            "Unresolved or unsupported target scope"
        ) from None


def scope_contains(scopes, address):
    value = int(address)

    return any(
        start <= value <= end
        for start, end in scopes
    )


def index_records(records, fields, label):
    check(
        isinstance(records, list),
        f"Invalid {label} inventory",
    )

    indexed = {}

    for record in records:
        exact_fields(record, fields, label)

        check(
            valid_uuid(record["id"]),
            f"Invalid {label} identifier",
        )

        check(
            valid_text(record["name"]),
            f"Invalid {label} name",
        )

        check(
            record["id"] not in indexed,
            f"Duplicate {label} identifier",
        )

        indexed[record["id"]] = record

    return indexed


def validate_inventory(inventory, now, max_age):
    exact_fields(
        inventory,
        INVENTORY_FIELDS,
        "inventory",
    )

    check(
        type(inventory["schema_version"]) is int
        and inventory["schema_version"] == SCHEMA_VERSION,
        "Unsupported inventory schema",
    )

    check(
        inventory["complete"] is True
        and inventory["global_visibility"] is True,
        "Global inventory visibility required",
    )

    observed_at = inventory["observed_at"]

    check(
        valid_time(observed_at)
        and observed_at <= now
        and now - observed_at < max_age,
        "Greenbone inventory expired or invalid",
    )

    indexes = {}

    for key in (
        "scanners",
        "scan_configurations",
        "port_lists",
    ):
        indexes[key] = index_records(
            inventory[key],
            CATALOG_FIELDS,
            key,
        )

    targets = index_records(
        inventory["targets"],
        TARGET_FIELDS,
        "target",
    )

    tasks = index_records(
        inventory["tasks"],
        TASK_FIELDS,
        "task",
    )

    scopes = {}

    for target_id, target in targets.items():

        check(
            type(target["trashed"]) is bool,
            "Invalid target trash state",
        )

        check(
            isinstance(target["hosts"], list)
            and bool(target["hosts"]),
            "Invalid target hosts",
        )

        check(
            isinstance(target["excluded_hosts"], list),
            "Invalid excluded hosts",
        )

        check(
            isinstance(target["credential_ids"], list)
            and all(
                valid_uuid(value)
                for value in target["credential_ids"]
            ),
            "Invalid target credentials",
        )

        check(
            valid_uuid(target["port_list_id"]),
            "Invalid target port list",
        )

        check(
            valid_text(target["alive_test"]),
            "Invalid target alive test",
        )

        scopes[target_id] = {
            "included": [
                parse_scope(value)
                for value in target["hosts"]
            ],
            "excluded": [
                parse_scope(value)
                for value in target["excluded_hosts"]
            ],
        }

        if not target["trashed"]:
            check(
                target["port_list_id"]
                in indexes["port_lists"],
                "Target port list missing",
            )

    for task in tasks.values():

        check(
            type(task["trashed"]) is bool,
            "Invalid task trash state",
        )

        check(
            valid_text(task["status"]),
            "Invalid task status",
        )

        check(
            task["status"]
            in INACTIVE_TASK_STATES | ACTIVE_TASK_STATES,
            "Unknown task status",
        )

        for field in (
            "target_id",
            "scanner_id",
            "scan_configuration_id",
        ):
            check(
                valid_uuid(task[field]),
                f"Invalid task {field}",
            )

        check(
            task["schedule_id"] is None
            or valid_uuid(task["schedule_id"]),
            "Invalid task schedule",
        )

        if not task["trashed"]:

            check(
                task["target_id"] in targets
                and not targets[
                    task["target_id"]
                ]["trashed"],
                "Task target missing or trashed",
            )

            check(
                task["scanner_id"]
                in indexes["scanners"],
                "Task scanner missing",
            )

            check(
                task["scan_configuration_id"]
                in indexes["scan_configurations"],
                "Task scan configuration missing",
            )

    return {
        **indexes,
        "targets": targets,
        "tasks": tasks,
        "scopes": scopes,
    }


def validate_bindings(bindings):
    check(
        isinstance(bindings, list),
        "Resource bindings unavailable",
    )

    indexed = {}
    target_owners = set()
    task_owners = set()

    for binding in bindings:

        exact_fields(
            binding,
            BINDING_FIELDS,
            "resource binding",
        )

        endpoint_id = binding["endpoint_id"]
        target_id = binding["target_id"]
        task_id = binding["task_id"]

        check(
            valid_uuid(endpoint_id)
            and valid_uuid(target_id),
            "Invalid resource binding identifier",
        )

        check(
            task_id is None or valid_uuid(task_id),
            "Invalid bound task identifier",
        )

        check(
            valid_revision(binding["revision"])
            and valid_revision(
                binding["endpoint_revision"]
            ),
            "Invalid resource binding revision",
        )

        check(
            valid_digest(binding["profile_digest"]),
            "Invalid bound profile digest",
        )

        check(
            endpoint_id not in indexed,
            "Duplicate endpoint binding",
        )

        check(
            target_id not in target_owners,
            "Conflicting target ownership",
        )

        check(
            task_id is None
            or task_id not in task_owners,
            "Conflicting task ownership",
        )

        indexed[endpoint_id] = binding
        target_owners.add(target_id)

        if task_id is not None:
            task_owners.add(task_id)

    return indexed


def unique_resource(index, name, label):
    matches = [
        item["id"]
        for item in index.values()
        if item["name"] == name
    ]

    check(
        len(matches) == 1,
        f"Missing or ambiguous {label}",
    )

    return matches[0]


def resolve_resources(candidate, indexes):
    profile = candidate["profile"]

    check(
        candidate["profile_digest"] == digest(profile),
        "Candidate profile integrity failure",
    )

    check(
        profile["enabled"] is True
        and candidate["operating_system"]
        in profile["supported_operating_systems"],
        "Candidate profile unavailable",
    )

    check(
        profile["native_schedule_enabled"] is False
        and profile["authentication"]["enabled"] is False
        and profile["target"]["allow_excluded_hosts"] is False
        and profile["target"]["max_hosts_per_target"] == 1,
        "Unsupported assessment profile",
    )

    return {
        "scanner_id": unique_resource(
            indexes["scanners"],
            profile["scanner"]["name"],
            "scanner",
        ),
        "scan_configuration_id": unique_resource(
            indexes["scan_configurations"],
            profile["scan_configuration"]["name"],
            "scan configuration",
        ),
        "port_list_id": unique_resource(
            indexes["port_lists"],
            profile["target"]["port_list"],
            "port list",
        ),
        "alive_test": profile["target"]["alive_test"],
    }


def overlapping_targets(indexes, address):
    matches = []

    for target_id, target in indexes["targets"].items():

        if target["trashed"]:
            continue

        scope = indexes["scopes"][target_id]

        # Conservative: exclusions do not establish
        # independent ownership of an overlapping scope.
        if scope_contains(scope["included"], address):
            matches.append(target_id)

    return matches


def reconcile_candidate(candidate, indexes, bindings):
    endpoint_id = candidate["endpoint_id"]
    address = canonical_address(candidate["address"])

    result = {
        "endpoint_id": endpoint_id,
        "endpoint_revision": candidate["endpoint_revision"],
        "address": candidate["address"],
        "operating_system": candidate["operating_system"],
        "profile_id": candidate["profile_id"],
        "profile_digest": candidate["profile_digest"],
        "binding_revision": None,
        "target_id": None,
        "task_id": None,
        "resolved_resources": None,
        "target_action": "withhold",
        "task_action": "withhold",
        "status": "WITHHELD",
        "reason": None,
        "provisioning_authorized": False,
        "assessment_execution_authorized": False,
    }

    try:
        resources = resolve_resources(
            candidate,
            indexes,
        )

        result["resolved_resources"] = resources

        binding = bindings.get(endpoint_id)

        overlaps = overlapping_targets(
            indexes,
            address,
        )

        if binding is None:

            check(
                not overlaps,
                "Unmanaged or independently owned target overlaps endpoint",
            )

            result.update({
                "target_action": "create",
                "task_action": "create",
                "status": "CREATE_TARGET_AND_TASK",
            })

            return result

        result["binding_revision"] = binding["revision"]
        result["target_id"] = binding["target_id"]
        result["task_id"] = binding["task_id"]

        check(
            binding["endpoint_revision"]
            == candidate["endpoint_revision"],
            "Endpoint binding requires revalidation",
        )

        check(
            binding["profile_digest"]
            == candidate["profile_digest"],
            "Profile binding requires revalidation",
        )

        target = indexes["targets"].get(
            binding["target_id"]
        )

        check(
            target is not None
            and not target["trashed"],
            "Bound target missing or trashed",
        )

        check(
            target["hosts"] == [candidate["address"]]
            and target["excluded_hosts"] == [],
            "Bound target scope mismatch",
        )

        check(
            target["port_list_id"]
            == resources["port_list_id"]
            and target["alive_test"]
            == resources["alive_test"]
            and target["credential_ids"] == [],
            "Bound target configuration mismatch",
        )

        check(
            set(overlaps) == {target["id"]},
            "Independent target overlaps managed endpoint",
        )

        attached_tasks = [
            task
            for task in indexes["tasks"].values()
            if not task["trashed"]
            and task["target_id"] == target["id"]
        ]

        if binding["task_id"] is None:

            check(
                not attached_tasks,
                "Unbound task already references target",
            )

            result.update({
                "target_action": "reuse",
                "task_action": "create",
                "status": "CREATE_TASK",
            })

            return result

        task = indexes["tasks"].get(
            binding["task_id"]
        )

        check(
            task is not None
            and not task["trashed"],
            "Bound task missing or trashed",
        )

        check(
            task["target_id"] == target["id"]
            and task["scanner_id"]
            == resources["scanner_id"]
            and task["scan_configuration_id"]
            == resources["scan_configuration_id"],
            "Bound task configuration mismatch",
        )

        check(
            task["schedule_id"] is None,
            "Native task schedule detected",
        )

        check(
            len(attached_tasks) == 1
            and attached_tasks[0]["id"] == task["id"],
            "Independent task references managed target",
        )

        if task["status"] in ACTIVE_TASK_STATES:

            result.update({
                "target_action": "reuse",
                "task_action": "reuse",
                "status": "ASSESSMENT_ACTIVE",
                "reason": "Existing assessment is active",
            })

            return result

        result.update({
            "target_action": "reuse",
            "task_action": "reuse",
            "status": "REUSE_TARGET_AND_TASK",
        })

        return result

    except ReconciliationError as error:

        result["reason"] = str(error)

        return result


class GreenboneReconciler:

    def __init__(
        self,
        planner,
        *,
        max_inventory_age_seconds,
        clock=time.time,
    ):
        check(
            type(max_inventory_age_seconds) is int
            and max_inventory_age_seconds > 0,
            "Invalid inventory freshness limit",
        )

        self._planner = planner
        self._max_age = max_inventory_age_seconds
        self._clock = clock

    def reconcile(
        self,
        plan,
        observations,
        inventory,
        bindings,
    ):
        plan = copy.deepcopy(plan)
        observations = copy.deepcopy(observations)
        inventory = copy.deepcopy(inventory)
        bindings = copy.deepcopy(bindings)

        validation = self._planner.validate_plan(
            plan,
            observations,
        )

        check(
            validation["valid"] is True
            and validation["provisioning_authorized"] is False
            and validation[
                "assessment_execution_authorized"
            ] is False,
            "Invalid development assessment plan",
        )

        now = self._clock()

        check(
            valid_time(now),
            "Invalid reconciliation timestamp",
        )

        indexes = validate_inventory(
            inventory,
            now,
            self._max_age,
        )

        binding_index = validate_bindings(bindings)

        candidates = plan["candidates"]

        check(
            isinstance(candidates, list),
            "Invalid assessment candidates",
        )

        endpoint_ids = set()
        addresses = set()

        for candidate in candidates:

            endpoint_id = candidate["endpoint_id"]
            address = str(
                canonical_address(candidate["address"])
            )

            check(
                valid_uuid(endpoint_id)
                and endpoint_id not in endpoint_ids,
                "Duplicate or invalid candidate identity",
            )

            check(
                address not in addresses,
                "Duplicate candidate address",
            )

            check(
                valid_revision(
                    candidate["endpoint_revision"]
                ),
                "Invalid candidate revision",
            )

            check(
                candidate["assessment_eligible"] is True
                and candidate[
                    "assessment_execution_authorized"
                ] is False,
                "Invalid candidate authorization state",
            )

            endpoint_ids.add(endpoint_id)
            addresses.add(address)

        decisions = [
            reconcile_candidate(
                candidate,
                indexes,
                binding_index,
            )
            for candidate in candidates
        ]

        decisions.sort(
            key=lambda item: item["endpoint_id"]
        )

        counts = {}

        for decision in decisions:
            status = decision["status"]
            counts[status] = counts.get(status, 0) + 1

        active_tasks = [
            task["id"]
            for task in indexes["tasks"].values()
            if not task["trashed"]
            and task["status"] in ACTIVE_TASK_STATES
        ]

        active_tasks.sort()

        # Revalidate the upstream plan after reconciliation.
        self._planner.validate_plan(
            plan,
            observations,
        )

        finished_at = self._clock()

        valid_until = min(
            plan["valid_until"],
            inventory["observed_at"] + self._max_age,
        )

        check(
            valid_time(finished_at)
            and now <= finished_at
            and finished_at < valid_until,
            "Reconciliation evidence expired",
        )

        result = {
            "schema_version": SCHEMA_VERSION,
            "reconciliation_id": str(uuid4()),
            "created_at": now,
            "valid_until": valid_until,
            "organization": plan["organization"],
            "assessment_plan_id": plan["plan_id"],
            "assessment_plan_digest": plan["plan_digest"],
            "configuration_generation": plan[
                "configuration_generation"
            ],
            "configuration_revision": plan[
                "configuration_revision"
            ],
            "registry_digest": plan["registry_digest"],
            "inventory_digest": digest(inventory),
            "bindings_digest": digest(bindings),
            "candidate_count": len(candidates),
            "status_counts": counts,
            "active_task_ids": active_tasks,
            "active_task_count": len(active_tasks),
            "decisions": decisions,
            "resources_modified": False,
            "bindings_modified": False,
            "provisioning_authorized": False,
            "assessment_execution_authorized": False,
        }

        return {
            **result,
            "reconciliation_digest": digest(result),
        }
