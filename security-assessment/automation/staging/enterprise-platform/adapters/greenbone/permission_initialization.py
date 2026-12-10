"""Generate non-executable Greenbone permission initialization proposals."""

import hashlib
import json

from uuid import UUID

from adapters.greenbone.permissions import validate_policy


class InitializationError(ValueError):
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
        raise InitializationError(message)


def digest(value):
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")

    return hashlib.sha256(raw).hexdigest()


def uuid_value(value):
    require(isinstance(value, str), "Invalid UUID")

    try:
        parsed = UUID(value)
    except ValueError:
        raise InitializationError("Invalid UUID") from None

    require(
        parsed.int != 0 and str(parsed) == value,
        "Invalid canonical UUID",
    )

    return value


def string_list(value):
    require(
        isinstance(value, list)
        and all(
            isinstance(item, str) and item.strip()
            for item in value
        ),
        "Invalid string collection",
    )

    require(
        len(value) == len(set(value)),
        "Duplicate collection entry",
    )

    return set(value)


def build_initialization_plan(report, policy):
    """Produce review proposals, never executable instructions."""

    validate_policy(policy)

    require(
        isinstance(report, dict)
        and type(report.get("schema_version")) is int
        and report["schema_version"] == 1,
        "Unsupported reconciliation report",
    )

    require(
        report.get("mode") == "dry_run",
        "Dry-run reconciliation required",
    )

    require(
        report.get("evidence_freshness_verified") is True,
        "Freshness validation required",
    )

    for field in (
        "permission_application_authorized",
        "assessment_execution_authorized",
        "mutations_performed",
    ):
        require(
            report.get(field) is False,
            "Unexpected authorization state",
        )

    principal = uuid_value(report.get("principal_id"))

    evidence_hash = report.get("evidence_sha256")

    require(
        isinstance(evidence_hash, str)
        and len(evidence_hash) == 64
        and all(c in "0123456789abcdef" for c in evidence_hash),
        "Invalid evidence digest",
    )

    desired_role = policy["inventory"]["role_name"]

    desired_commands = set(
        policy["inventory"]["allowed_commands"]
    )

    assigned_roles = string_list(
        report.get("assigned_roles")
    )

    assigned_groups = string_list(
        report.get("assigned_groups")
    )

    approved_owners = {
        uuid_value(value)
        for value in policy["inventory"]["ownership_scope"][
            "approved_owner_ids"
        ]
    }

    observed_owners = {
        uuid_value(value)
        for value in string_list(
            report.get("resource_owner_ids")
        )
    }

    explicit_commands = string_list(
        report.get("explicit_commands")
    )

    super_permissions = string_list(
        report.get("super_permission_ids")
    )

    unresolved_permissions = string_list(
        report.get("unresolved_permission_ids")
    )

    for value in super_permissions | unresolved_permissions:
        uuid_value(value)

    proposals = []
    blockers = {
        "effective_access_not_verified",
        "evidence_authenticity_not_verified",
        "administrative_approval_required",
        "role_definition_requires_verification",
    }

    if super_permissions:
        blockers.add("super_permissions_require_review")

    if unresolved_permissions:
        blockers.add("unresolved_permissions_require_review")

    if assigned_groups:
        blockers.add("inherited_group_access_requires_review")

    if observed_owners - approved_owners:
        blockers.add("unapproved_resource_owners")

    if desired_role not in assigned_roles:
        proposals.append({
            "operation": "resolve_or_create_dedicated_role",
            "role_name": desired_role,
        })

        proposals.append({
            "operation": "review_principal_role_assignment",
            "principal_id": principal,
            "role_name": desired_role,
        })

    # Reconcile the dedicated role's complete desired command set.
    # Existing inherited commands are not evidence that the
    # dedicated role itself has those commands.

    for command in sorted(desired_commands):
        if command == "get_version":
            proposals.append({
                "operation": "verify_protocol_operation",
                "command": command,
            })
            continue

        proposals.append({
            "operation": "ensure_role_command_permission",
            "role_name": desired_role,
            "command": command,
        })

    for role in sorted(assigned_roles - {desired_role}):
        proposals.append({
            "operation": "review_principal_role_removal",
            "principal_id": principal,
            "role_name": role,
        })

        blockers.add("legacy_role_migration_requires_approval")

    additional_commands = explicit_commands - desired_commands

    if additional_commands:
        blockers.add("excessive_commands_require_review")

    uncovered = report.get(
        "resources_without_explicit_read_grants"
    )

    require(
        isinstance(uncovered, list),
        "Invalid uncovered resource collection",
    )

    withheld = []
    seen = set()

    for resource in uncovered:
        require(
            isinstance(resource, dict)
            and set(resource) == {
                "resource_type",
                "resource_uuid",
                "owner_uuid",
                "trashed",
            },
            "Invalid resource evidence",
        )

        kind = resource["resource_type"]
        uid = uuid_value(resource["resource_uuid"])
        owner = resource["owner_uuid"]
        trashed = resource["trashed"]

        require(
            kind in RESOURCE_COMMANDS,
            "Unknown resource type",
        )

        require(
            type(trashed) is bool,
            "Invalid trash state",
        )

        require(uid not in seen, "Duplicate resource UUID")
        seen.add(uid)

        if owner is not None:
            uuid_value(owner)

            require(
                owner in observed_owners,
                "Unresolved resource owner",
            )

        reason = None

        if trashed:
            reason = "trash_access_requires_validation"

        elif owner is None:
            reason = "ownerless_resource_requires_validation"

        elif owner not in approved_owners:
            reason = "resource_owner_not_approved"

        elif RESOURCE_COMMANDS[kind] not in desired_commands:
            reason = "resource_command_not_in_policy"

        if reason:
            withheld.append({
                "resource_type": kind,
                "resource_uuid": uid,
                "reason": reason,
            })

            blockers.add(reason)
            continue

        proposals.append({
            "operation": "ensure_role_resource_read_permission",
            "role_name": desired_role,
            "command": RESOURCE_COMMANDS[kind],
            "resource_type": kind,
            "resource_uuid": uid,
            "owner_uuid": owner,
        })

    grants = report.get("resource_grants")

    require(
        isinstance(grants, list),
        "Invalid existing grant collection",
    )

    # Existing grants may disappear when legacy role membership
    # is removed. They must be reconciled before migration.

    for grant in grants:
        require(
            isinstance(grant, dict)
            and type(grant.get("inventory_resource")) is bool,
            "Invalid existing grant",
        )

        uid = uuid_value(grant.get("resource_uuid"))

        if grant["inventory_resource"]:
            kind = grant.get("resource_type")

            require(
                kind in RESOURCE_COMMANDS,
                "Unknown existing resource type",
            )

            proposals.append({
                "operation": "review_existing_inventory_grant",
                "resource_type": kind,
                "resource_uuid": uid,
                "permission": grant.get("permission"),
                "subject_type": grant.get("subject_type"),
            })

            blockers.add(
                "existing_inventory_grants_require_reconciliation"
            )

        else:
            proposals.append({
                "operation": "review_administrative_resource_grant",
                "resource_type": grant.get("resource_type"),
                "resource_uuid": uid,
                "permission": grant.get("permission"),
                "subject_type": grant.get("subject_type"),
            })

            blockers.add(
                "administrative_resource_grants_require_review"
            )

    proposals.sort(
        key=lambda item: json.dumps(item, sort_keys=True)
    )

    withheld.sort(
        key=lambda item: (
            item["resource_type"],
            item["resource_uuid"],
        )
    )

    result = {
        "schema_version": 1,
        "mode": "review_only",
        "principal_id": principal,
        "desired_role": desired_role,
        "source_evidence_sha256": evidence_hash,
        "source_report_sha256": digest(report),
        "policy_sha256": digest(policy),
        "proposals": proposals,
        "withheld_resources": withheld,
        "blockers": sorted(blockers),
        "additional_commands": sorted(additional_commands),
        "unapproved_owner_ids": sorted(
            observed_owners - approved_owners
        ),
        "approval_required": True,
        "executable": False,
        "permission_application_authorized": False,
        "assessment_execution_authorized": False,
        "mutations_performed": False,
    }

    result["plan_sha256"] = digest(result)

    return result