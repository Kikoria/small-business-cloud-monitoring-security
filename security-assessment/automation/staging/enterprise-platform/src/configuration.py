"""Portable enterprise configuration validation."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re

from pathlib import Path
from urllib.parse import urlsplit
from datetime import time
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


CONFIG_FILES = (
    "deployment.json",
    "organization.json",
    "enrollment-policy.json",
    "assessment-policy.json",
    "scan-profiles.json",
)


class ConfigurationError(ValueError):
    """Configuration is invalid or incomplete."""


def require(condition, message):
    if not condition:
        raise ConfigurationError(message)


def object_fields(value, fields, path):
    require(
        isinstance(value, dict),
        f"{path}: expected object",
    )

    expected = set(fields)
    actual = set(value)

    require(
        actual == expected,
        f"{path}: missing={sorted(expected - actual)}, "
        f"unknown={sorted(actual - expected)}",
    )

    return value


def boolean(value, path):
    require(type(value) is bool, f"{path}: expected boolean")
    return value


def integer(value, path, minimum=1):
    require(
        type(value) is int and value >= minimum,
        f"{path}: expected integer >= {minimum}",
    )
    return value


def string(value, path):
    require(
        isinstance(value, str) and bool(value.strip()),
        f"{path}: expected nonempty string",
    )
    return value


def choice(value, allowed, path):
    string(value, path)

    require(
        value in allowed,
        f"{path}: unsupported value",
    )

    return value


def unique_strings(value, path):
    require(
        isinstance(value, list) and len(value) > 0,
        f"{path}: expected nonempty list",
    )

    for item in value:
        string(item, path)

    require(
        len(value) == len(set(value)),
        f"{path}: duplicate values",
    )

    return set(value)


def strict_json_pairs(pairs):
    result = {}

    for key, value in pairs:
        require(
            key not in result,
            f"Duplicate JSON property: {key}",
        )

        result[key] = value

    return result


def reject_constant(value):
    raise ConfigurationError(
        f"Invalid JSON constant: {value}"
    )


def read_configuration(path):
    try:
        raw = path.read_bytes()

        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=strict_json_pairs,
            parse_constant=reject_constant,
        )

    except (OSError, UnicodeError, ValueError) as exc:
        raise ConfigurationError(
            f"Cannot load configuration: {path.name}"
        ) from exc

    require(
        isinstance(value, dict),
        f"{path.name}: expected object",
    )

    require(
        type(value.get("schema_version")) is int
        and value["schema_version"] == 1,
        f"{path.name}: unsupported schema version",
    )

    return value, hashlib.sha256(raw).hexdigest()


def validate_secret_reference(value, path):
    object_fields(value, ("provider", "reference"), path)

    string(value["provider"], f"{path}.provider")
    string(value["reference"], f"{path}.reference")


def validate_relative_path(value, path):
    string(value, path)

    normalized = value.replace("\\", "/")
    parts = normalized.split("/")

    require(
        not normalized.startswith("/")
        and ":" not in normalized
        and all(part not in ("", ".", "..") for part in parts),
        f"{path}: expected safe relative path",
    )


def validate_deployment(config, operational):
    object_fields(
        config,
        (
            "schema_version", "paths", "grafana",
            "greenbone", "runtime", "logging",
        ),
        "deployment",
    )

    paths = object_fields(
        config["paths"],
        ("state", "output", "logs", "audit"),
        "deployment.paths",
    )

    for key, value in paths.items():
        validate_relative_path(
            value, f"deployment.paths.{key}"
        )

    require(
        len(set(paths.values())) == len(paths),
        "Deployment paths must be distinct",
    )

    grafana = object_fields(
        config["grafana"],
        ("query_url", "authentication", "timeout_seconds"),
        "deployment.grafana",
    )

    url = grafana["query_url"]

    if url is None:
        require(
            not operational,
            "Grafana query URL is required for operation",
        )
    else:
        string(url, "grafana.query_url")

        parsed = urlsplit(url)

        require(
            parsed.scheme == "https"
            and bool(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
            and not parsed.fragment
            and not parsed.query,
            "Grafana query URL must be HTTPS without credentials",
        )

    validate_secret_reference(
        grafana["authentication"],
        "grafana.authentication",
    )

    integer(
        grafana["timeout_seconds"],
        "grafana.timeout_seconds",
    )

    greenbone = object_fields(
        config["greenbone"],
        ("connection", "credentials"),
        "deployment.greenbone",
    )

    connection = object_fields(
        greenbone["connection"],
        ("transport", "socket_path", "timeout_seconds"),
        "greenbone.connection",
    )

    choice(
        connection["transport"],
        ("unix_socket",),
        "greenbone.connection.transport",
    )

    require(
        string(
            connection["socket_path"],
            "greenbone.connection.socket_path",
        ).startswith("/"),
        "Greenbone socket path must be absolute",
    )

    integer(
        connection["timeout_seconds"],
        "greenbone.connection.timeout_seconds",
    )

    credentials = object_fields(
        greenbone["credentials"],
        ("inventory", "provisioning", "assessment", "reporting"),
        "greenbone.credentials",
    )

    for role, reference in credentials.items():
        validate_secret_reference(
            reference, f"greenbone.credentials.{role}"
        )

    runtime = object_fields(
        config["runtime"],
        ("adapter", "compose_project_directory", "tools_service"),
        "deployment.runtime",
    )

    choice(
        runtime["adapter"],
        ("docker_compose",),
        "runtime.adapter",
    )

    string(
        runtime["compose_project_directory"],
        "runtime.compose_project_directory",
    )

    string(runtime["tools_service"], "runtime.tools_service")

    logging = object_fields(
        config["logging"],
        ("level", "redact_secrets", "structured_output"),
        "deployment.logging",
    )

    choice(
        logging["level"],
        ("DEBUG", "INFO", "WARNING", "ERROR"),
        "logging.level",
    )

    require(
        logging["redact_secrets"] is True,
        "Secret redaction must remain enabled",
    )

    boolean(logging["structured_output"], "logging.structured_output")


def validate_organization(config):
    object_fields(
        config,
        ("schema_version", "organization", "inventory"),
        "organization",
    )

    organization = object_fields(
        config["organization"],
        ("customer_id", "environment"),
        "organization.identity",
    )

    for key, value in organization.items():
        string(value, f"organization.{key}")

    inventory = object_fields(
        config["inventory"],
        (
            "scope_labels", "identity_metric",
            "collection_timestamp_metric", "identity_labels",
        ),
        "organization.inventory",
    )

    labels = inventory["scope_labels"]

    require(
        isinstance(labels, dict) and bool(labels),
        "Inventory scope labels are required",
    )

    for key, value in labels.items():
        require(
            re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", key)
            is not None,
            "Invalid inventory scope label",
        )

        string(value, f"inventory.scope_labels.{key}")

    for key in ("customer_id", "environment"):
        require(
            labels.get(key) == organization[key],
            f"Inventory scope mismatch: {key}",
        )

    for key in ("identity_metric", "collection_timestamp_metric"):
        require(
            re.fullmatch(
                r"[a-zA-Z_:][a-zA-Z0-9_:]*",
                string(inventory[key], key),
            ) is not None,
            f"Invalid metric name: {key}",
        )

    require(
        inventory["identity_metric"]
        != inventory["collection_timestamp_metric"],
        "Identity and collection metrics must be distinct",
    )

    identity_labels = object_fields(
        inventory["identity_labels"],
        ("endpoint_id", "hostname", "address", "operating_system"),
        "inventory.identity_labels",
    )

    for key, value in identity_labels.items():
        require(
            re.fullmatch(
                r"[a-zA-Z_][a-zA-Z0-9_]*",
                string(value, key),
            ) is not None,
            f"Invalid identity label: {key}",
        )

    require(
        len(set(identity_labels.values())) == len(identity_labels),
        "Identity labels must be distinct",
    )

    require(
        not set(identity_labels.values()).intersection(labels),
        "Identity labels conflict with organization scope",
    )


def validate_enrollment(config):
    object_fields(
        config,
        (
            "schema_version", "discovery", "identity",
            "networks", "authorization", "freshness",
            "failure_handling",
        ),
        "enrollment",
    )

    discovery = object_fields(
        config["discovery"],
        ("enabled", "supported_operating_systems", "address_families"),
        "enrollment.discovery",
    )

    boolean(discovery["enabled"], "discovery.enabled")

    operating_systems = unique_strings(
        discovery["supported_operating_systems"],
        "discovery.supported_operating_systems",
    )

    for name in operating_systems:
        require(
            re.fullmatch(r"[a-z][a-z0-9_-]*", name) is not None,
            "Invalid operating system identifier",
        )

    families = unique_strings(
        discovery["address_families"],
        "discovery.address_families",
    )

    require(
        families <= {"ipv4"},
        "Unsupported address family",
    )

    identity = object_fields(
        config["identity"],
        (
            "require_stable_endpoint_id",
            "require_unique_endpoint_id",
            "require_unique_address_within_scope",
            "require_hostname",
            "require_operating_system",
            "address_change_action",
            "identity_conflict_action",
        ),
        "enrollment.identity",
    )

    for key, value in identity.items():
        if key.startswith("require_"):
            require(value is True, f"Identity safeguard required: {key}")

    choice(
        identity["address_change_action"],
        ("require_revalidation",),
        "identity.address_change_action",
    )

    choice(
        identity["identity_conflict_action"],
        ("quarantine",),
        "identity.identity_conflict_action",
    )

    networks = object_fields(
        config["networks"],
        ("approved",),
        "enrollment.networks",
    )

    approved = unique_strings(
        networks["approved"],
        "networks.approved",
    )

    for value in approved:
        try:
            network = ipaddress.ip_network(value, strict=True)
        except ValueError as exc:
            raise ConfigurationError(
                "Invalid approved network"
            ) from exc

        require(
            f"ipv{network.version}" in families,
            "Approved network uses unsupported address family",
        )

        require(
            network.prefixlen > 0,
            "Unrestricted network scope is prohibited",
        )

    authorization = object_fields(
        config["authorization"],
        (
            "mode", "automatic_approval_enabled",
            "default_scan_authorized",
            "require_approved_network",
            "explicit_denial_overrides_approval",
            "pending_exception_overrides_automatic_approval",
        ),
        "enrollment.authorization",
    )

    mode = choice(
        authorization["mode"],
        ("discovery_only", "manual", "automatic"),
        "authorization.mode",
    )

    automatic = boolean(
        authorization["automatic_approval_enabled"],
        "authorization.automatic_approval_enabled",
    )

    require(
        automatic == (mode == "automatic"),
        "Automatic approval mode mismatch",
    )

    require(
        authorization["default_scan_authorized"] is False,
        "Unvalidated endpoints cannot be authorized by default",
    )

    for key in (
        "require_approved_network",
        "explicit_denial_overrides_approval",
        "pending_exception_overrides_automatic_approval",
    ):
        require(
            authorization[key] is True,
            f"Authorization safeguard required: {key}",
        )

    freshness = object_fields(
        config["freshness"],
        (
            "max_sample_age_seconds",
            "max_collection_age_seconds",
            "max_enrollment_age_seconds",
        ),
        "enrollment.freshness",
    )

    for key, value in freshness.items():
        integer(value, f"freshness.{key}")

    require(
        freshness["max_sample_age_seconds"]
        <= freshness["max_collection_age_seconds"]
        <= freshness["max_enrollment_age_seconds"],
        "Inconsistent freshness thresholds",
    )

    failure = object_fields(
        config["failure_handling"],
        (
            "stale_endpoint", "conflicting_endpoint",
            "invalid_global_configuration", "unavailable_inventory",
        ),
        "enrollment.failure_handling",
    )

    expected = {
        "stale_endpoint": "withhold_endpoint",
        "conflicting_endpoint": "quarantine_endpoint",
        "invalid_global_configuration": "abort_workflow",
        "unavailable_inventory": "abort_workflow",
    }

    require(
        failure == expected,
        "Unsupported enrollment failure handling",
    )

    return operating_systems


def validate_assessment(config, enrollment):
    object_fields(
        config,
        (
            "schema_version", "execution", "provisioning",
            "scheduling", "concurrency", "inventory",
            "failure_handling", "profile_selection",
        ),
        "assessment",
    )

    execution = object_fields(
        config["execution"],
        (
            "enabled", "mode", "require_fresh_enrollment",
            "require_scan_authorization", "require_exact_target_scope",
            "require_valid_resource_binding", "require_audit_intent",
            "prevent_duplicate_submission", "retry_uncertain_submission",
        ),
        "assessment.execution",
    )

    enabled = boolean(execution["enabled"], "execution.enabled")

    mode = choice(
        execution["mode"],
        ("dry_run", "live"),
        "execution.mode",
    )

    require(
        enabled == (mode == "live"),
        "Execution mode and enablement disagree",
    )

    for key, value in execution.items():
        if key.startswith("require_") or key == "prevent_duplicate_submission":
            require(value is True, f"Execution safeguard required: {key}")

    require(
        execution["retry_uncertain_submission"] is False,
        "Uncertain submissions cannot be automatically retried",
    )

    provisioning = object_fields(
        config["provisioning"],
        (
            "enabled", "automatic_targets", "automatic_tasks",
            "automatic_deletion", "adopt_existing_resources",
            "require_managed_resource_ownership",
        ),
        "assessment.provisioning",
    )

    for key, value in provisioning.items():
        boolean(value, f"provisioning.{key}")

    require(
        provisioning["require_managed_resource_ownership"] is True,
        "Managed resource ownership is required",
    )

    require(
        provisioning["automatic_deletion"] is False,
        "Automatic resource deletion is unsupported",
    )

    if not provisioning["enabled"]:
        require(
            not provisioning["automatic_targets"]
            and not provisioning["automatic_tasks"]
            and not provisioning["adopt_existing_resources"],
            "Disabled provisioning cannot request mutations",
        )

    scheduling = object_fields(
        config["scheduling"],
        (
            "enabled", "provider", "timezone", "frequency",
            "start_time", "missed_occurrence_action",
            "require_fresh_enrollment_per_batch",
        ),
        "assessment.scheduling",
    )

    boolean(scheduling["enabled"], "scheduling.enabled")

    choice(
        scheduling["provider"],
        ("external",),
        "scheduling.provider",
    )

    timezone = string(scheduling["timezone"], "scheduling.timezone")

    try:
        ZoneInfo(timezone)
    except ZoneInfoNotFoundError as exc:
        raise ConfigurationError(
            "Time zone is invalid or IANA time zone data is unavailable"
        ) from exc

    choice(
        scheduling["frequency"],
        ("daily",),
        "scheduling.frequency",
    )

    start_time = string(
        scheduling["start_time"], "scheduling.start_time"
    )

    require(
        re.fullmatch(r"\d{2}:\d{2}", start_time) is not None,
        "Schedule time must use HH:MM",
    )

    try:
        time.fromisoformat(start_time)
    except ValueError as exc:
        raise ConfigurationError("Invalid schedule time") from exc

    choice(
        scheduling["missed_occurrence_action"],
        ("skip",),
        "scheduling.missed_occurrence_action",
    )

    require(
        scheduling["require_fresh_enrollment_per_batch"] is True,
        "Fresh enrollment per scheduled batch is required",
    )

    require(
        not scheduling["enabled"] or enabled,
        "Scheduling requires live execution to be enabled",
    )

    if enabled or provisioning["enabled"]:
        require(
            enrollment["discovery"]["enabled"] is True,
            "Active assessment workflow requires discovery",
        )

        require(
            enrollment["authorization"]["mode"] != "discovery_only",
            "Discovery-only policy cannot authorize active assessments",
        )

    concurrency = object_fields(
        config["concurrency"],
        (
            "max_active_assessments",
            "max_active_assessments_per_endpoint",
            "prevent_overlapping_target_scope",
        ),
        "assessment.concurrency",
    )

    total = integer(
        concurrency["max_active_assessments"],
        "concurrency.max_active_assessments",
    )

    per_endpoint = integer(
        concurrency["max_active_assessments_per_endpoint"],
        "concurrency.max_active_assessments_per_endpoint",
    )

    require(
        per_endpoint <= total,
        "Per-endpoint concurrency exceeds global limit",
    )

    require(
        concurrency["prevent_overlapping_target_scope"] is True,
        "Overlapping target scope protection is required",
    )

    inventory = object_fields(
        config["inventory"],
        (
            "require_global_visibility",
            "unmanaged_resource_action",
            "unknown_resource_ownership_action",
        ),
        "assessment.inventory",
    )

    require(
        inventory["require_global_visibility"] is True,
        "Global inventory visibility is required",
    )

    choice(
        inventory["unmanaged_resource_action"],
        ("evaluate_conflicts",),
        "inventory.unmanaged_resource_action",
    )

    choice(
        inventory["unknown_resource_ownership_action"],
        ("withhold_affected_assessment",),
        "inventory.unknown_resource_ownership_action",
    )

    failure = object_fields(
        config["failure_handling"],
        (
            "endpoint_failure", "uncertain_submission",
            "invalid_policy", "unavailable_audit",
            "untrusted_global_inventory",
        ),
        "assessment.failure_handling",
    )

    require(
        failure == {
            "endpoint_failure": "continue_independent_endpoints",
            "uncertain_submission": "withhold_affected_scope",
            "invalid_policy": "abort_workflow",
            "unavailable_audit": "abort_workflow",
            "untrusted_global_inventory": "abort_workflow",
        },
        "Unsupported assessment failure handling",
    )

    return object_fields(
        config["profile_selection"],
        ("default_profile", "operating_system_overrides"),
        "assessment.profile_selection",
    )


def validate_profiles(config, operating_systems, selection):
    object_fields(
        config,
        ("schema_version", "profiles"),
        "scan_profiles",
    )

    profiles = config["profiles"]

    require(
        isinstance(profiles, list) and bool(profiles),
        "At least one scan profile is required",
    )

    indexed = {}

    for profile in profiles:
        object_fields(
            profile,
            (
                "profile_id", "enabled", "description",
                "supported_operating_systems", "scanner",
                "scan_configuration", "target",
                "authentication", "native_schedule_enabled",
            ),
            "scan_profile",
        )

        profile_id = string(profile["profile_id"], "profile_id")

        require(
            profile_id not in indexed,
            "Duplicate scan profile identifier",
        )

        boolean(profile["enabled"], "profile.enabled")
        string(profile["description"], "profile.description")

        supported = unique_strings(
            profile["supported_operating_systems"],
            "profile.supported_operating_systems",
        )

        require(
            supported <= operating_systems,
            "Profile references unsupported operating systems",
        )

        for key in ("scanner", "scan_configuration"):
            resource = object_fields(
                profile[key],
                ("name", "resolution"),
                f"profile.{key}",
            )

            string(resource["name"], f"profile.{key}.name")

            choice(
                resource["resolution"],
                ("unique_inventory_match",),
                f"profile.{key}.resolution",
            )

        target = object_fields(
            profile["target"],
            (
                "port_list", "alive_test",
                "max_hosts_per_target", "allow_excluded_hosts",
            ),
            "profile.target",
        )

        string(target["port_list"], "target.port_list")
        string(target["alive_test"], "target.alive_test")

        integer(
            target["max_hosts_per_target"],
            "target.max_hosts_per_target",
        )

        boolean(
            target["allow_excluded_hosts"],
            "target.allow_excluded_hosts",
        )

        authentication = object_fields(
            profile["authentication"],
            ("enabled", "credential_reference"),
            "profile.authentication",
        )

        require(
            authentication["enabled"] is False
            and authentication["credential_reference"] is None,
            "Authenticated scanning is not implemented in this version",
        )

        require(
            profile["native_schedule_enabled"] is False,
            "Native scheduling conflicts with fresh enrollment workflow",
        )

        indexed[profile_id] = profile

    default = string(
        selection["default_profile"],
        "profile_selection.default_profile",
    )

    overrides = selection["operating_system_overrides"]

    require(
        isinstance(overrides, dict),
        "Operating system overrides must be an object",
    )

    require(
        set(overrides) <= operating_systems,
        "Profile override references unsupported operating system",
    )

    require(
        default in indexed and indexed[default]["enabled"],
        "Default scan profile is missing or disabled",
    )

    for os_name in operating_systems:
        selected = string(
            overrides.get(os_name, default),
            f"profile_selection.{os_name}",
        )

        require(
            selected in indexed,
            f"Unknown profile for {os_name}",
        )

        profile = indexed[selected]

        require(
            profile["enabled"]
            and os_name in profile["supported_operating_systems"],
            f"No applicable enabled profile for {os_name}",
        )


def validate_configuration(configs, operational=False):
    require(
        set(configs) in (set(CONFIG_FILES), set(CONFIG_FILES) | {"permission-policy.json"},
                         set(CONFIG_FILES) | {"permission-policy.json", "permission-execution-policy.json"},
                         set(CONFIG_FILES) | {"permission-policy.json", "permission-execution-policy.json", "permission-live-pilot-policy.json"}),
        "Configuration file set is incomplete",
    )

    for name, config in configs.items():
        require(
            isinstance(config, dict)
            and type(config.get("schema_version")) is int
            and config["schema_version"] == 1,
            f"{name}: invalid schema version",
        )

    if "permission-policy.json" in configs:
        from adapters.greenbone.permissions import validate_policy
        try:
            validate_policy(configs["permission-policy.json"])
        except ValueError as exc:
            raise ConfigurationError("Invalid permission policy") from exc

    if "permission-execution-policy.json" in configs:
        from permission_execution_policy import validate_execution_policy
        try:
            validate_execution_policy(configs["permission-execution-policy.json"], configs["permission-policy.json"])
        except ValueError as exc:
            raise ConfigurationError("Invalid permission execution policy") from exc

    if "permission-live-pilot-policy.json" in configs:
        from permission_live_pilot_policy import validate_policy
        try:
            validate_policy(configs["permission-live-pilot-policy.json"], configs["permission-execution-policy.json"])
        except ValueError as exc:
            raise ConfigurationError("Invalid live pilot policy") from exc

    validate_deployment(configs["deployment.json"], operational)
    validate_organization(configs["organization.json"])

    enrollment = configs["enrollment-policy.json"]
    operating_systems = validate_enrollment(enrollment)

    selection = validate_assessment(
        configs["assessment-policy.json"],
        enrollment,
    )

    validate_profiles(
        configs["scan-profiles.json"],
        operating_systems,
        selection,
    )


def load_configuration(directory, operational=False, *, include_permissions=False):
    directory = Path(directory)

    configs = {}
    hashes = {}

    names = CONFIG_FILES + (("permission-policy.json",) if include_permissions else ())
    if include_permissions and (directory / "permission-execution-policy.json").exists():
        names += ("permission-execution-policy.json",)
    if include_permissions and (directory / "permission-live-pilot-policy.json").exists():
        names += ("permission-live-pilot-policy.json",)
    for name in names:
        configs[name], hashes[name] = read_configuration(
            directory / name
        )

    validate_configuration(configs, operational)

    for name, expected in hashes.items():
        current = hashlib.sha256(
            (directory / name).read_bytes()
        ).hexdigest()

        require(
            current == expected,
            f"Configuration changed during validation: {name}",
        )

    revision = hashlib.sha256(
        json.dumps(
            hashes,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    return configs, hashes, revision


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--config-dir",
        required=True,
        type=Path,
    )

    parser.add_argument(
        "--operational",
        action="store_true",
    )

    parser.add_argument("--include-permissions", action="store_true")
    args = parser.parse_args()

    try:
        configs, hashes, revision = load_configuration(
            args.config_dir,
            operational=args.operational,
            include_permissions=args.include_permissions,
        )

    except (ConfigurationError, OSError, ValueError) as exc:
        print(f"FAIL: {exc}")
        return 1

    print("PASS: Configuration structure and semantics")
    print("PASS: Cross-configuration consistency")

    for name in configs:
        print(f"PASS: {name}")

    print(f"Configuration files: {len(configs)}")
    print(f"Configuration revision: {revision}")
    print(f"Operational field validation: {args.operational}")
    print("Configuration authorization verified: False")
    print("External services contacted: False")
    print("PASS: Shared configuration validation")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
