"""Pure permission planning. No authentication or resource mutations."""

from uuid import UUID


class PermissionPolicyError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise PermissionPolicyError(message)


SUPPORTED_COMMANDS = frozenset({
    "authenticate",
    "get_version",
    "get_scanners",
    "get_configs",
    "get_port_lists",
    "get_targets",
    "get_tasks",
    "get_schedules",
    "get_feeds",
})


def fields(value, expected):
    require(
        isinstance(value, dict)
        and set(value) == set(expected),
        "Invalid permission policy fields",
    )


def uuid_value(value):
    require(isinstance(value, str), "Invalid identifier")
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError):
        raise PermissionPolicyError(
            "Invalid identifier"
        ) from None

    require(
        str(parsed) == value and parsed.int != 0,
        "Invalid canonical identifier",
    )
    return value


def unique_strings(values):
    require(
        isinstance(values, list)
        and all(
            isinstance(v, str) and bool(v.strip())
            for v in values
        ),
        "Invalid string collection",
    )
    require(
        len(set(values)) == len(values),
        "Duplicate collection entry",
    )
    return set(values)


def owner_ids(values):
    result = unique_strings(values)
    for value in result:
        uuid_value(value)
    return result


def validate_policy(policy):
    fields(
        policy,
        {"schema_version", "mode", "inventory", "application"},
    )

    require(
        type(policy["schema_version"]) is int
        and policy["schema_version"] == 1,
        "Unsupported policy version",
    )
    require(policy["mode"] == "dry_run", "Dry-run required")

    inventory = policy["inventory"]

    fields(inventory, {
        "credential_reference_source",
        "role_name",
        "allowed_commands",
        "ownership_scope",
        "require_independent_inventory",
        "require_effective_access_validation",
    })

    require(
        inventory["credential_reference_source"]
        == "deployment.greenbone.credentials.inventory",
        "Unsupported credential reference source",
    )

    require(
        isinstance(inventory["role_name"], str)
        and bool(inventory["role_name"].strip()),
        "Role name required",
    )

    commands = unique_strings(inventory["allowed_commands"])

    require(
        commands == SUPPORTED_COMMANDS,
        "Unsupported or incomplete command policy",
    )

    require(
        inventory["require_independent_inventory"] is True
        and inventory["require_effective_access_validation"] is True,
        "Inventory verification cannot be disabled",
    )

    scope = inventory["ownership_scope"]

    fields(scope, {
        "strategy",
        "approved_owner_ids",
        "automatic_owner_approval",
        "global_super_allowed",
    })

    require(
        scope["strategy"] == "explicit_owner_approval",
        "Unsupported ownership strategy",
    )

    owner_ids(scope["approved_owner_ids"])

    require(
        scope["automatic_owner_approval"] is False
        and scope["global_super_allowed"] is False,
        "Unsafe ownership policy",
    )

    application = policy["application"]

    fields(application, {
        "enabled",
        "require_explicit_approval",
        "automatic_permission_removal",
        "automatic_privilege_elevation",
    })

    require(
        application["enabled"] is False
        and application["require_explicit_approval"] is True
        and application["automatic_permission_removal"] is False
        and application["automatic_privilege_elevation"] is False,
        "Unsafe permission application policy",
    )

    return True


def plan_permissions(policy, observed):
    """Compare policy with normalized permission evidence.

    Evidence must be independently collected by a trusted
    deployment adapter. This function does not establish
    authenticity or effective Greenbone permissions.
    """
    validate_policy(policy)

    fields(observed, {
        "complete",
        "principal_id",
        "role_exists",
        "effective_commands",
        "owner_grants",
        "resource_owner_ids",
        "global_super",
    })

    require(
        observed["complete"] is True,
        "Incomplete permission evidence",
    )

    principal = uuid_value(observed["principal_id"])

    for key in ("role_exists", "global_super"):
        require(
            type(observed[key]) is bool,
            "Invalid permission evidence flag",
        )

    commands = unique_strings(observed["effective_commands"])
    grants = owner_ids(observed["owner_grants"])
    discovered = owner_ids(observed["resource_owner_ids"])

    desired = set(policy["inventory"]["allowed_commands"])
    approved = set(
        policy["inventory"]["ownership_scope"]["approved_owner_ids"]
    )

    missing_commands = desired - commands
    excessive_commands = commands - desired

    unapproved_owners = discovered - approved
    excessive_grants = grants - approved
    missing_grants = (discovered & approved) - grants

    blockers = []

    if not observed["role_exists"]:
        blockers.append("dedicated_role_missing")

    if missing_commands:
        blockers.append("required_commands_missing")

    if excessive_commands:
        blockers.append("excessive_commands_present")

    if unapproved_owners:
        blockers.append("resource_owners_not_approved")

    if excessive_grants:
        blockers.append("excessive_owner_grants")

    if missing_grants:
        blockers.append("approved_owner_grants_missing")

    if observed["global_super"]:
        blockers.append("global_super_present")

    return {
        "schema_version": 1,
        "mode": "dry_run",
        "principal_id": principal,
        "role_name": policy["inventory"]["role_name"],
        "missing_commands": sorted(missing_commands),
        "excessive_commands": sorted(excessive_commands),
        "unapproved_owner_ids": sorted(unapproved_owners),
        "missing_owner_grants": sorted(missing_grants),
        "excessive_owner_grants": sorted(excessive_grants),
        "blockers": blockers,
        "policy_matches_evidence": not blockers,
        "effective_access_verified": False,
        "permission_application_authorized": False,
        "assessment_execution_authorized": False,
        "mutations_performed": False,
    }