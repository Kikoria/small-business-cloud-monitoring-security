"""Read-only authorization validator for Greenbone assessments."""

import ipaddress
import json
import sys
import uuid

from pathlib import Path


ROOT = Path("/automation")

POLICY_FIELDS = frozenset({
    "schema_version",
    "execution_mode",
    "assessment_execution_enabled",
    "max_enrollment_age_seconds",
    "max_sample_age_seconds",
    "max_collection_age_seconds",
    "require_fresh_enrollment",
    "require_exact_target_hosts",
    "require_no_native_schedule",
    "assessments",
})

ASSESSMENT_FIELDS = frozenset({
    "enabled",
    "hostname",
    "ip",
    "os",
    "target_name",
    "target_id",
    "task_name",
    "task_id",
    "scan_config_name",
    "scan_config_id",
    "scanner_name",
    "scanner_id",
    "expected_hosts",
    "expected_excluded_hosts",
    "expected_max_hosts",
    "allowed_task_statuses",
})


class AssessmentValidationError(RuntimeError):
    """Assessment authorization could not be established."""


def require(condition, message):
    if not condition:
        raise AssessmentValidationError(message)


def reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        require(
            key not in result,
            f"Duplicate policy key: {key}",
        )
        result[key] = value

    return result


def reject_constant(value):
    raise AssessmentValidationError(
        f"Invalid JSON constant: {value}"
    )


def require_fields(value, expected, description):
    require(
        isinstance(value, dict),
        f"Expected object: {description}",
    )

    require(
        set(value) == expected,
        f"Unexpected fields: {description}",
    )


def validate_uuid(value, description):
    require(
        isinstance(value, str),
        f"Invalid UUID type: {description}",
    )

    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError) as error:
        raise AssessmentValidationError(
            f"Invalid UUID: {description}"
        ) from error

    require(
        str(parsed) == value and parsed.int != 0,
        f"Invalid canonical UUID: {description}",
    )


def validate_assessment(assessment):
    require_fields(
        assessment,
        ASSESSMENT_FIELDS,
        "assessment",
    )

    require(
        assessment["enabled"] is True,
        "Assessment must be explicitly enabled",
    )

    for field in (
        "hostname",
        "target_name",
        "task_name",
        "scan_config_name",
        "scanner_name",
    ):
        value = assessment[field]

        require(
            isinstance(value, str)
            and bool(value)
            and value == value.strip(),
            f"Invalid assessment field: {field}",
        )

    require(
        assessment["os"] in ("windows", "linux"),
        "Unsupported endpoint OS",
    )

    address = assessment["ip"]

    require(
        isinstance(address, str),
        "Invalid endpoint address type",
    )

    try:
        parsed_address = ipaddress.IPv4Address(address)
    except ValueError as error:
        raise AssessmentValidationError(
            "Invalid endpoint IPv4 address"
        ) from error

    require(
        str(parsed_address) == address,
        "Noncanonical endpoint address",
    )

    for field in (
        "target_id",
        "task_id",
        "scan_config_id",
        "scanner_id",
    ):
        validate_uuid(assessment[field], field)

    require(
        assessment["expected_hosts"] == [address],
        "Target must contain exactly the endpoint address",
    )

    require(
        assessment["expected_excluded_hosts"] == [],
        "Target exclusions are not permitted",
    )

    require(
        type(assessment["expected_max_hosts"]) is int
        and assessment["expected_max_hosts"] == 1,
        "Target host count must equal one",
    )

    require(
        assessment["allowed_task_statuses"] == ["Done"],
        "Unexpected allowed task statuses",
    )

    return assessment


def validate_policy(policy):
    require_fields(policy, POLICY_FIELDS, "policy")

    require(
        type(policy["schema_version"]) is int
        and policy["schema_version"] == 1,
        "Unsupported policy schema",
    )

    require(
        policy["execution_mode"] == "dry_run",
        "Only dry-run execution is supported",
    )

    require(
        policy["assessment_execution_enabled"] is False,
        "Live assessment execution is prohibited",
    )

    for field, expected in (
        ("max_enrollment_age_seconds", 3600),
        ("max_sample_age_seconds", 120),
        ("max_collection_age_seconds", 600),
    ):
        require(
            type(policy[field]) is int
            and policy[field] == expected,
            f"Unexpected freshness requirement: {field}",
        )

    for field in (
        "require_fresh_enrollment",
        "require_exact_target_hosts",
        "require_no_native_schedule",
    ):
        require(
            policy[field] is True,
            f"Required safeguard disabled: {field}",
        )

    assessments = policy["assessments"]

    require(
        isinstance(assessments, list)
        and len(assessments) == 1,
        "Exactly one assessment is supported",
    )

    validate_assessment(assessments[0])

    return policy


def load_policy(path):
    require(
        path.is_file() and not path.is_symlink(),
        "Assessment policy is missing or invalid",
    )

    with path.open(encoding="utf-8-sig") as handle:
        policy = json.load(
            handle,
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant,
        )

    return validate_policy(policy)


def validate_enrollment_evidence(root, expected_run_id, policy):
    """Validate assessment authorization from verified enrollment evidence."""

    import csv
    import io

    from collections import Counter

    from greenbone_run_reference import validate_run_reference

    from create_greenbone_targets import (
        normalize_name,
        evaluate_endpoint,
        validate_observation_freshness,
    )

    validate_policy(policy)

    assessment = policy["assessments"][0]

    require(
        isinstance(expected_run_id, str)
        and bool(expected_run_id.strip()),
        "An explicit enrollment run ID is required",
    )

    verified = validate_run_reference(root, expected_run_id)

    registry = json.loads(
        verified.registry_bytes.decode("utf-8-sig"),
        object_pairs_hook=reject_duplicate_keys,
        parse_constant=reject_constant,
    )

    enrollment = list(csv.DictReader(io.StringIO(
        verified.snapshot("enrollment.csv").decode("utf-8-sig"),
        newline="",
    )))

    reconciliation = list(csv.DictReader(io.StringIO(
        verified.snapshot("reconciliation.csv").decode("utf-8-sig"),
        newline="",
    )))

    reference_inventory = json.loads(
        verified.snapshot("greenbone-targets.json").decode("utf-8-sig"),
        object_pairs_hook=reject_duplicate_keys,
        parse_constant=reject_constant,
    )

    require(
        isinstance(reference_inventory, dict)
        and isinstance(reference_inventory.get("targets"), list),
        "Invalid reference target inventory",
    )

    require(
        bool(enrollment) and bool(reconciliation),
        "Verified endpoint evidence is empty",
    )

    validate_observation_freshness(enrollment)

    hostname = normalize_name(assessment["hostname"])
    address = assessment["ip"]

    observed = [
        item for item in enrollment
        if item["IP"].strip() == address
        or normalize_name(item["Hostname"]) == hostname
    ]

    require(
        len(observed) == 1,
        "Missing or conflicting endpoint observations",
    )

    observation = observed[0]

    require(
        normalize_name(observation["Hostname"]) == hostname
        and observation["IP"].strip() == address
        and observation["OS"].strip().lower() == assessment["os"],
        "Assessment policy and enrollment identity mismatch",
    )

    require(
        observation["ScanAuthorized"].strip().lower() == "true",
        "Endpoint observation is not scan authorized",
    )

    require(
        observation["NetworkApproved"].strip().lower() == "true",
        "Endpoint observation network is not approved",
    )

    endpoints = [
        item for item in reconciliation
        if item["IP"].strip() == address
        or normalize_name(item["Hostname"]) == hostname
    ]

    require(
        len(endpoints) == 1,
        "Missing or conflicting reconciliation evidence",
    )

    endpoint = endpoints[0]

    require(
        normalize_name(endpoint["Hostname"]) == hostname
        and endpoint["IP"].strip() == address
        and endpoint["OS"].strip().lower() == assessment["os"],
        "Assessment policy and reconciliation identity mismatch",
    )

    networks = [
        ipaddress.IPv4Network(network, strict=True)
        for network in registry["approved_networks"]
    ]

    require(bool(networks), "No approved networks configured")

    ip_counts = Counter(
        item["IP"].strip()
        for item in reconciliation
    )

    name_counts = Counter(
        normalize_name(item["Hostname"])
        for item in reconciliation
    )

    status, reason = evaluate_endpoint(
        endpoint,
        registry,
        enrollment,
        networks,
        ip_counts,
        name_counts,
    )

    require(
        status == "SKIPPED" and reason == "Existing target",
        f"Assessment endpoint authorization rejected: {status}: {reason}",
    )

    matching_targets = [
        target for target in reference_inventory["targets"]
        if target.get("target_id") == assessment["target_id"]
    ]

    require(
        len(matching_targets) == 1,
        "Expected reference target is missing or duplicated",
    )

    target = matching_targets[0]

    require(
        target.get("name") == assessment["target_name"],
        "Reference target name mismatch",
    )

    require(
        target.get("hosts") == assessment["expected_hosts"],
        "Reference target host scope mismatch",
    )

    print("Verified enrollment run:", verified.run_id)
    print("Verified manifest SHA256:", verified.manifest_sha256)
    print("Verified registry SHA256:", verified.registry_sha256)
    print("PASS: Endpoint observation identity")
    print("PASS: Endpoint network authorization")
    print("PASS: Registry scan authorization")
    print("PASS: Existing target reconciliation")
    print("PASS: Reference target identity and scope")
    print("PASS: Enrollment evidence authorization")

    return verified


def require_single_element(parent, path, description):
    elements = parent.findall(path)

    require(
        len(elements) == 1,
        f"Missing or duplicate {description}",
    )

    return elements[0]


def require_element_text(parent, path, description):
    element = require_single_element(
        parent,
        path,
        description,
    )

    require(
        element.text is not None
        and bool(element.text.strip()),
        f"Empty {description}",
    )

    return element.text.strip()


def validate_live_target_response(response, policy):
    """Validate the exact authorized live Greenbone target."""

    from greenbone_target_inventory import validate_response

    validate_policy(policy)

    assessment = policy["assessments"][0]

    root = validate_response(
        response,
        "Live assessment target",
    )

    require(
        root.tag == "get_targets_response",
        "Unexpected target response type",
    )

    target = require_single_element(
        root,
        "target",
        "live assessment target",
    )

    require(
        target.get("id") == assessment["target_id"],
        "Live target UUID mismatch",
    )

    require(
        require_element_text(
            target, "name", "target name"
        ) == assessment["target_name"],
        "Live target name mismatch",
    )

    hosts_text = require_element_text(
        target,
        "hosts",
        "target hosts",
    )

    hosts = [
        value.strip()
        for value in hosts_text.split(",")
    ]

    require(
        all(hosts),
        "Malformed live target host scope",
    )

    require(
        hosts == assessment["expected_hosts"],
        "Live target host scope mismatch",
    )

    excluded_element = require_single_element(
        target,
        "exclude_hosts",
        "target exclusions",
    )

    excluded_text = (excluded_element.text or "").strip()

    require(
        excluded_text == "",
        "Unexpected live target exclusions",
    )

    max_hosts = require_element_text(
        target,
        "max_hosts",
        "target maximum hosts",
    )

    require(
        max_hosts == str(assessment["expected_max_hosts"]),
        "Live target maximum hosts mismatch",
    )

    print("PASS: Live target UUID")
    print("PASS: Live target name")
    print("PASS: Exact live target host scope")
    print("PASS: No excluded hosts")
    print("PASS: Live target maximum hosts")
    print("PASS: Live target response validation")

    return target


def validate_live_task_response(response, policy):
    """Validate the exact authorized live Greenbone task."""

    from greenbone_target_inventory import validate_response

    validate_policy(policy)

    assessment = policy["assessments"][0]

    root = validate_response(
        response,
        "Live assessment task",
    )

    require(
        root.tag == "get_tasks_response",
        "Unexpected task response type",
    )

    task = require_single_element(
        root,
        "task",
        "live assessment task",
    )

    require(
        task.get("id") == assessment["task_id"],
        "Live task UUID mismatch",
    )

    require(
        require_element_text(
            task, "name", "task name"
        ) == assessment["task_name"],
        "Live task name mismatch",
    )

    target = require_single_element(
        task,
        "target",
        "task target",
    )

    require(
        target.get("id") == assessment["target_id"],
        "Live task target UUID mismatch",
    )

    require(
        require_element_text(
            target, "name", "task target name"
        ) == assessment["target_name"],
        "Live task target name mismatch",
    )

    config = require_single_element(
        task,
        "config",
        "task scan configuration",
    )

    require(
        config.get("id") == assessment["scan_config_id"],
        "Live task scan configuration UUID mismatch",
    )

    require(
        require_element_text(
            config, "name", "scan configuration name"
        ) == assessment["scan_config_name"],
        "Live task scan configuration name mismatch",
    )

    scanner = require_single_element(
        task,
        "scanner",
        "task scanner",
    )

    require(
        scanner.get("id") == assessment["scanner_id"],
        "Live task scanner UUID mismatch",
    )

    require(
        require_element_text(
            scanner, "name", "scanner name"
        ) == assessment["scanner_name"],
        "Live task scanner name mismatch",
    )

    schedule = require_single_element(
        task,
        "schedule",
        "task schedule",
    )

    require(
        schedule.get("id") == "",
        "Unexpected native Greenbone schedule",
    )

    schedule_name = require_single_element(
        schedule,
        "name",
        "schedule name",
    )

    require(
        not (schedule_name.text or "").strip(),
        "Unexpected native schedule name",
    )

    status = require_element_text(
        task,
        "status",
        "task status",
    )

    require(
        status in assessment["allowed_task_statuses"],
        f"Live task status not authorized: {status}",
    )

    print("PASS: Live task UUID")
    print("PASS: Live task name")
    print("PASS: Live task target binding")
    print("PASS: Live task scan configuration")
    print("PASS: Live task scanner")
    print("PASS: No native Greenbone schedule")
    print("PASS: Authorized live task status")
    print("PASS: Live task response validation")

    return task


def validate_visible_task_inventory(response, policy):
    """Validate visible task inventory and reject blocking states."""

    from greenbone_target_inventory import validate_response

    validate_policy(policy)

    assessment = policy["assessments"][0]

    root = validate_response(
        response,
        "Live task inventory",
    )

    require(
        root.tag == "get_tasks_response",
        "Unexpected task inventory response type",
    )

    records = root.findall("task")

    require(
        bool(records),
        "Visible task inventory is empty",
    )

    count_element = require_single_element(
        root,
        "task_count",
        "task inventory count",
    )

    counts = {
        "total": (count_element.text or "").strip(),
        "filtered": require_element_text(
            count_element,
            "filtered",
            "filtered task count",
        ),
        "page": require_element_text(
            count_element,
            "page",
            "task page count",
        ),
    }

    for name, value in counts.items():
        require(
            value == str(len(records)),
            f"Incomplete visible task inventory: {name} count",
        )

    tasks = []
    seen_ids = set()

    for item in records:

        task_id = item.get("id")

        validate_uuid(task_id, "live inventory task UUID")

        require(
            task_id not in seen_ids,
            "Duplicate live inventory task UUID",
        )

        seen_ids.add(task_id)

        name = require_element_text(
            item,
            "name",
            "inventory task name",
        )

        status = require_element_text(
            item,
            "status",
            "inventory task status",
        )

        target = require_single_element(
            item,
            "target",
            "inventory task target",
        )

        target_id = target.get("id")

        validate_uuid(
            target_id,
            "live inventory task target UUID",
        )

        tasks.append({
            "task_id": task_id,
            "name": name,
            "status": status,
            "target_id": target_id,
        })

    matching_tasks = [
        task for task in tasks
        if task["task_id"] == assessment["task_id"]
    ]

    require(
        len(matching_tasks) == 1,
        "Authorized inventory task missing or duplicated",
    )

    authorized_task = matching_tasks[0]

    require(
        authorized_task["name"] == assessment["task_name"],
        "Inventory task name mismatch",
    )

    require(
        authorized_task["target_id"] == assessment["target_id"],
        "Inventory task target mismatch",
    )

    require(
        authorized_task["status"]
        in assessment["allowed_task_statuses"],
        "Authorized inventory task status mismatch",
    )

    idle_statuses = {"Done", "New", "Stopped"}

    blocking_tasks = [
        task for task in tasks
        if task["status"] not in idle_statuses
    ]

    require(
        not blocking_tasks,
        f"Blocking visible task states: {len(blocking_tasks)}",
    )

    print("Visible tasks:", len(tasks))
    print("Visible blocking tasks:", len(blocking_tasks))
    print("PASS: Visible task count consistency")
    print("PASS: Authorized inventory task identity")
    print("PASS: Authorized inventory task target binding")
    print("PASS: Authorized inventory task status")
    print("PASS: Visible task concurrency validation")

    return tasks


def validate_live_inventory(gmp, verified, policy):
    """Validate live inventory against verified enrollment evidence."""

    from greenbone_target_inventory import (
        get_live_targets,
        verify_inventory_visibility,
    )

    validate_policy(policy)

    assessment = policy["assessments"][0]

    reference_inventory = json.loads(
        verified.snapshot(
            "greenbone-targets.json"
        ).decode("utf-8-sig"),
        object_pairs_hook=reject_duplicate_keys,
        parse_constant=reject_constant,
    )

    require(
        isinstance(reference_inventory, dict)
        and isinstance(reference_inventory.get("targets"), list),
        "Invalid verified reference inventory",
    )

    reference_targets = reference_inventory["targets"]

    require(
        bool(reference_targets),
        "Verified reference inventory is empty",
    )

    reference_matches = [
        target for target in reference_targets
        if target.get("target_id") == assessment["target_id"]
    ]

    require(
        len(reference_matches) == 1,
        "Authorized reference target missing or duplicated",
    )

    require(
        reference_matches[0].get("name")
        == assessment["target_name"],
        "Verified reference target name mismatch",
    )

    require(
        reference_matches[0].get("hosts")
        == assessment["expected_hosts"],
        "Verified reference target scope mismatch",
    )

    live_targets = get_live_targets(gmp)

    verify_inventory_visibility(
        live_targets,
        reference_targets,
    )

    matching_targets = [
        target for target in live_targets
        if target["target_id"] == assessment["target_id"]
    ]

    require(
        len(matching_targets) == 1,
        "Authorized inventory target missing or duplicated",
    )

    target = matching_targets[0]

    require(
        target["name"] == assessment["target_name"],
        "Inventory target name mismatch",
    )

    require(
        target["hosts"] == assessment["expected_hosts"],
        "Inventory target scope mismatch",
    )

    print("Visible targets:", len(live_targets))
    print("PASS: Verified reference target visibility")
    print("PASS: Authorized inventory target identity")
    print("PASS: Authorized inventory target scope")

    task_response = gmp.get_tasks(
        filter_string="rows=-1",
    )

    tasks = validate_visible_task_inventory(
        task_response,
        policy,
    )

    print("Global task visibility established: False")
    print("PASS: Live inventory validation")

    return {
        "visible_targets": len(live_targets),
        "visible_tasks": len(tasks),
        "visible_blocking_tasks": 0,
        "global_task_visibility": False,
    }


def load_assessment_credentials(stream):
    """Read provisioner credentials without logging their contents."""

    credentials = json.load(
        stream,
        object_pairs_hook=reject_duplicate_keys,
        parse_constant=reject_constant,
    )

    require(
        isinstance(credentials, dict),
        "Invalid assessment credential structure",
    )

    require(
        set(credentials) == {"username", "password"},
        "Unexpected assessment credential fields",
    )

    require(
        credentials["username"] == "greenbone-scan-provisioner",
        "Unexpected assessment authentication identity",
    )

    require(
        isinstance(credentials["password"], str)
        and bool(credentials["password"].strip()),
        "Invalid assessment credential password",
    )

    return credentials


def run_assessment_dry_run(root, policy, expected_run_id):
    """Evaluate assessment readiness without starting a scan."""

    import re

    from gvm.connections import UnixSocketConnection
    from gvm.protocols.gmp import Gmp

    from greenbone_target_inventory import validate_response

    validate_policy(policy)

    require(
        isinstance(expected_run_id, str)
        and re.fullmatch(
            r"[0-9]{8}-[0-9]{6}-[0-9]{3}",
            expected_run_id,
        ) is not None,
        "Invalid expected enrollment run ID",
    )

    require(
        policy["execution_mode"] == "dry_run",
        "Assessment dry-run mode required",
    )

    require(
        policy["assessment_execution_enabled"] is False,
        "Assessment execution must remain disabled",
    )

    assessment = policy["assessments"][0]

    print("\n===== INTEGRATED ASSESSMENT DRY RUN =====")
    print("Expected enrollment run:", expected_run_id)
    print("Assessment endpoint:", assessment["hostname"])
    print("Assessment address:", assessment["ip"])
    print("Assessment task:", assessment["task_name"])
    print("Execution mode: dry_run")
    print("Assessment execution enabled: False")

    print("\n=== Stage 1: Enrollment evidence authorization ===")

    verified = validate_enrollment_evidence(
        root,
        expected_run_id,
        policy,
    )

    print("\n=== Stage 2: Greenbone authentication ===")

    credentials = load_assessment_credentials(sys.stdin)

    try:
        connection = UnixSocketConnection(
            path="/run/gvmd/gvmd.sock",
            timeout=60,
        )

        with Gmp(connection=connection) as gmp:

            try:
                validate_response(
                    gmp.authenticate(
                        credentials["username"],
                        credentials["password"],
                    ),
                    "Greenbone authentication",
                )
            finally:
                credentials.clear()

            print("PASS: Greenbone authentication")

            print("\n=== Stage 3: Live inventory validation ===")

            inventory = validate_live_inventory(
                gmp,
                verified,
                policy,
            )

            print("\n=== Stage 4: Live target validation ===")

            target = validate_live_target_response(
                gmp.get_target(
                    target_id=assessment["target_id"],
                ),
                policy,
            )

            print("\n=== Stage 5: Live task validation ===")

            task = validate_live_task_response(
                gmp.get_task(
                    task_id=assessment["task_id"],
                ),
                policy,
            )

            print("\n=== Stage 6: Final enrollment revalidation ===")

            final_verified = validate_enrollment_evidence(
                root,
                expected_run_id,
                policy,
            )

            require(
                final_verified.run_id == verified.run_id,
                "Enrollment run changed during assessment validation",
            )

            require(
                final_verified.manifest_sha256
                == verified.manifest_sha256,
                "Enrollment manifest changed during validation",
            )

            require(
                final_verified.registry_sha256
                == verified.registry_sha256,
                "Endpoint registry changed during validation",
            )

            require(
                final_verified.publication_bytes
                == verified.publication_bytes,
                "Enrollment publication changed during validation",
            )

            print("PASS: Enrollment evidence remains consistent")

            print("\n===== ASSESSMENT DRY-RUN DECISION =====")
            print("Decision: VALIDATED_DRY_RUN")
            print("Enrollment run:", final_verified.run_id)
            print("Endpoint:", assessment["hostname"])
            print("Address:", assessment["ip"])
            print("Target UUID:", target.get("id"))
            print("Task UUID:", task.get("id"))
            print("Task status:", task.findtext("status"))
            print("Visible targets:", inventory["visible_targets"])
            print("Visible tasks:", inventory["visible_tasks"])
            print(
                "Visible blocking tasks:",
                inventory["visible_blocking_tasks"],
            )
            print("Global task visibility established: False")
            print("Assessment validation: PASSED")
            print("Assessment execution authorized: False")
            print("Assessment execution enabled: False")
            print("Greenbone resources modified: False")
            print("Assessments started: 0")
            print("PASS: Integrated assessment dry run")

    finally:
        credentials.clear()

    return 0


def main():
    require(
        len(sys.argv) in (2, 3),
        "Usage: invoke_greenbone_assessments.py "
        "<policy-path> [expected-enrollment-run-id]",
    )

    policy = load_policy(Path(sys.argv[1]))

    print("PASS: Assessment policy validation")
    print("Execution mode:", policy["execution_mode"])
    print(
        "Assessment execution enabled:",
        policy["assessment_execution_enabled"],
    )

    if len(sys.argv) == 2:
        print("Policy-only validation: True")
        print("Greenbone authentication performed: False")
        print("Assessments started: 0")
        return 0

    return run_assessment_dry_run(
        ROOT,
        policy,
        sys.argv[2],
    )



if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(
            f"ASSESSMENT BLOCKED: {error}",
            file=sys.stderr,
        )
        sys.exit(1)