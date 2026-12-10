"""Portable, read-only Greenbone permission evidence normalization."""

from collections import Counter
from uuid import UUID


class DiscoveryError(ValueError):
    pass


RESOURCE_COMMANDS = {
    "scanner": "get_scanners",
    "config": "get_configs",
    "port_list": "get_port_lists",
    "target": "get_targets",
    "task": "get_tasks",
    "schedule": "get_schedules",
    "credential": "get_credentials",
}


def require(condition, message):
    if not condition:
        raise DiscoveryError(message)


def identifier(value):
    require(
        type(value) is int and value > 0,
        "Invalid internal identifier",
    )
    return value


def canonical_uuid(value):
    require(isinstance(value, str), "Invalid UUID")
    try:
        parsed = UUID(value)
    except ValueError:
        raise DiscoveryError("Invalid UUID") from None

    require(
        str(parsed) == value and parsed.int != 0,
        "Noncanonical or zero UUID",
    )
    return value


def rows(snapshot, key):
    value = snapshot.get(key)
    require(
        isinstance(value, list)
        and all(isinstance(row, dict) for row in value),
        "Invalid collection: " + key,
    )
    return value


def index_entities(records):
    result = {}
    uuids = set()

    for row in records:
        key = identifier(row.get("id"))
        uid = canonical_uuid(row.get("uuid"))

        require(key not in result, "Duplicate internal ID")
        require(uid not in uuids, "Duplicate entity UUID")
        require(
            isinstance(row.get("name"), str)
            and bool(row["name"].strip()),
            "Invalid entity name",
        )

        result[key] = row
        uuids.add(uid)

    return result


def memberships(records, principal_id, field, entities, users):
    result = set()
    seen = set()

    for row in records:
        user = identifier(row.get("user"))
        entity = identifier(row.get(field))

        require(user in users, "Unknown membership user")
        require(entity in entities, "Unknown membership entity")

        pair = (user, entity)

        require(pair not in seen, "Duplicate membership")
        seen.add(pair)

        if user == principal_id:
            result.add(entity)

    return result


def normalize_permissions(snapshot, principal_name, policy):
    """Normalize explicit assignments without asserting effective access."""

    require(
        isinstance(snapshot, dict)
        and type(snapshot.get("schema_version")) is int
        and snapshot["schema_version"] == 1,
        "Unsupported evidence schema",
    )

    require(
        snapshot.get("read_only") == "on",
        "Read-only evidence required",
    )

    require(
        isinstance(principal_name, str)
        and bool(principal_name.strip()),
        "Principal name required",
    )

    require(
        policy.get("mode") == "dry_run"
        and policy.get("application", {}).get("enabled") is False,
        "Permission application must remain disabled",
    )

    users = index_entities(rows(snapshot, "users"))
    roles = index_entities(rows(snapshot, "roles"))
    groups = index_entities(rows(snapshot, "groups"))

    matches = [
        row for row in users.values()
        if row["name"] == principal_name
    ]

    require(len(matches) == 1, "Principal resolution failed")

    principal = matches[0]
    principal_id = principal["id"]

    role_ids = memberships(
        rows(snapshot, "role_memberships"),
        principal_id, "role", roles, users,
    )

    group_ids = memberships(
        rows(snapshot, "group_memberships"),
        principal_id, "group", groups, users,
    )

    subjects = {
        "user": {principal_id},
        "role": role_ids,
        "group": group_ids,
    }

    resources = {}
    resource_uuids = set()
    owners = set()
    ownerless_count = 0

    def add_resource(kind, row, location):
        nonlocal ownerless_count

        require(kind in RESOURCE_COMMANDS, "Unknown resource type")
        require(location in (0, 1), "Unknown resource location")

        internal_id = identifier(row.get("id"))
        uid = canonical_uuid(row.get("uuid"))

        key = (kind, internal_id, location)

        require(key not in resources, "Duplicate resource key")
        require(uid not in resource_uuids, "Duplicate resource UUID")

        owner = row.get("owner")

        if owner is None or (
            type(owner) is int and owner == 0
        ):
            owner_uuid = None
            ownerless_count += 1
        else:
            identifier(owner)
            require(owner in users, "Unresolved resource owner")
            owner_uuid = users[owner]["uuid"]
            owners.add(owner_uuid)

        resources[key] = {
            "resource_type": kind,
            "resource_uuid": uid,
            "owner_uuid": owner_uuid,
            "trashed": location == 1,
        }

        resource_uuids.add(uid)

    for row in rows(snapshot, "resources"):
        require(
            type(row.get("trashed")) is bool,
            "Invalid resource trash flag",
        )

        add_resource(
            row.get("resource_type"),
            row,
            int(row["trashed"]),
        )

    for row in rows(snapshot, "tasks"):
        hidden = row.get("hidden")

        require(
            type(hidden) is int and hidden in (0, 2),
            "Unsupported task visibility state",
        )

        add_resource("task", row, int(hidden == 2))

    commands = set()
    grants = []
    unresolved = []
    super_assignments = []
    relevant_count = 0
    seen_permissions = set()

    entity_tables = {
        "user": users,
        "role": roles,
        "group": groups,
    }

    for row in rows(snapshot, "permissions"):
        uid = canonical_uuid(row.get("uuid"))

        require(
            uid not in seen_permissions,
            "Duplicate permission UUID",
        )

        seen_permissions.add(uid)

        subject_type = row.get("subject_type")
        subject = row.get("subject")
        subject_location = row.get("subject_location")

        require(
            subject_type in subjects,
            "Unknown permission subject type",
        )

        require(
            type(subject_location) is int
            and subject_location == 0,
            "Unsupported permission subject location",
        )

        identifier(subject)

        require(
            subject in entity_tables[subject_type],
            "Unresolved permission subject",
        )

        if subject not in subjects[subject_type]:
            continue

        relevant_count += 1

        name = row.get("name")
        kind = row.get("resource_type")
        resource = row.get("resource")
        resource_uuid = row.get("resource_uuid")
        location = row.get("resource_location")

        require(
            isinstance(name, str) and bool(name.strip()),
            "Invalid permission name",
        )

        require(
            type(location) is int,
            "Invalid permission resource location",
        )

        if name.casefold() == "super":
            super_assignments.append(uid)
            continue

        if (
            kind in (None, "")
            and type(resource) is int
            and resource == 0
            and resource_uuid in (None, "")
            and location == 0
        ):
            commands.add(name)
            continue

        if kind in entity_tables and location == 0:
            entity = entity_tables[kind].get(resource)

            require(
                entity is not None
                and entity["uuid"] == resource_uuid,
                "Unresolved administrative resource grant",
            )

            grants.append({
                "permission": name,
                "resource_type": kind,
                "resource_uuid": resource_uuid,
                "subject_type": subject_type,
                "inventory_resource": False,
            })

            continue

        key = (kind, resource, location)

        if key not in resources:
            unresolved.append(uid)
            continue

        target = resources[key]

        if target["resource_uuid"] != resource_uuid:
            unresolved.append(uid)
            continue

        grants.append({
            "permission": name,
            "resource_type": kind,
            "resource_uuid": resource_uuid,
            "subject_type": subject_type,
            "inventory_resource": True,
        })

    desired = set(policy["inventory"]["allowed_commands"])
    approved = set(
        policy["inventory"]["ownership_scope"]["approved_owner_ids"]
    )

    for uid in approved:
        canonical_uuid(uid)

    additional = commands - desired

    additional_read = {
        name for name in additional
        if name.startswith("get_") or name == "help"
    }

    additional_other = additional - additional_read

    explicit_read_grants = {
        (grant["resource_type"], grant["resource_uuid"])
        for grant in grants
        if grant["inventory_resource"]
        and grant["permission"]
        == RESOURCE_COMMANDS[grant["resource_type"]]
    }

    unexpected_resource_grants = [
        grant for grant in grants
        if (
            grant["inventory_resource"]
            and grant["permission"]
            != RESOURCE_COMMANDS[grant["resource_type"]]
        ) or (
            not grant["inventory_resource"]
            and grant["permission"]
            != "get_" + grant["resource_type"] + "s"
        )
    ]

    uncovered = [
        value for value in resources.values()
        if (
            value["resource_type"],
            value["resource_uuid"],
        ) not in explicit_read_grants
    ]

    blockers = []

    if additional_other:
        blockers.append("additional_nonread_commands")

    if unexpected_resource_grants:
        blockers.append("unexpected_resource_grants")

    if super_assignments:
        blockers.append("unverified_super_assignments")

    if unresolved:
        blockers.append("unresolved_resource_grants")

    if owners - approved:
        blockers.append("unapproved_resource_owners")

    blockers.append("effective_access_not_verified")

    return {
        "schema_version": 1,
        "principal_id": principal["uuid"],
        "assigned_roles": sorted(
            roles[key]["name"] for key in role_ids
        ),
        "assigned_groups": sorted(
            groups[key]["name"] for key in group_ids
        ),
        "relevant_permission_count": relevant_count,
        "explicit_commands": sorted(commands),
        "desired_commands_not_explicitly_assigned": sorted(
            desired - commands
        ),
        "additional_read_command_names": sorted(additional_read),
        "additional_nonread_command_names": sorted(additional_other),
        "resource_grants": grants,
        "unexpected_resource_grants": unexpected_resource_grants,
        "unresolved_permission_ids": sorted(unresolved),
        "super_permission_ids": sorted(super_assignments),
        "resource_count": len(resources),
        "resource_counts": dict(Counter(
            value["resource_type"]
            for value in resources.values()
        )),
        "ownerless_resource_count": ownerless_count,
        "resource_owner_ids": sorted(owners),
        "unapproved_owner_ids": sorted(owners - approved),
        "resources_without_explicit_read_grants": uncovered,
        "blockers": blockers,
        "complete_effective_evidence": False,
        "effective_access_verified": False,
        "permission_application_authorized": False,
        "assessment_execution_authorized": False,
        "mutations_performed": False,
    }