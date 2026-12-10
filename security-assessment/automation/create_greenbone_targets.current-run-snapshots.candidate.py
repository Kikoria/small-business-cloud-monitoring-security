import csv
import ipaddress
import io
import json
import os
import sys

from collections import Counter
from pathlib import Path
from datetime import datetime, timezone


ROOT = Path("/automation")

REGISTRY_PATH = ROOT / "approved-endpoints.json"
ENROLLMENT_PATH = ROOT / "endpoint-enrollment-report.csv"
RECONCILIATION_PATH = (
    ROOT / "output" / "greenbone-reconciliation-report.csv"
)

MAX_AGE_MINUTES = 60

AUTHORIZED_STATUSES = {
    "APPROVED",
    "AUTO_APPROVED"
}


def normalize_name(value):
    return value.strip().casefold()


def validate_freshness(path):
    if not path.is_file():
        raise RuntimeError(f"Missing input: {path.name}")

    modified = datetime.fromtimestamp(
        path.stat().st_mtime,
        timezone.utc
    )

    age = (
        datetime.now(timezone.utc) - modified
    ).total_seconds() / 60

    if age < 0 or age > MAX_AGE_MINUTES:
        raise RuntimeError(
            f"STALE INVENTORY: {path.name}: "
            f"{age:.2f} minutes"
        )

    print(f"FRESH: {path.name}: {age:.2f} minutes")


def load_json(path):
    with path.open(encoding="utf-8-sig") as handle:
        return json.load(handle)


def load_csv(path):
    with path.open(
        encoding="utf-8-sig",
        newline=""
    ) as handle:
        return list(csv.DictReader(handle))


def evaluate_endpoint(
    endpoint,
    registry,
    enrollment,
    networks,
    ip_counts,
    name_counts
):
    hostname = endpoint["Hostname"].strip()
    ip = endpoint["IP"].strip()
    os_name = endpoint["OS"].strip().lower()

    if not hostname:
        return "REJECTED", "Missing hostname"

    try:
        address = ipaddress.IPv4Address(ip)
    except ValueError:
        return "REJECTED", "Invalid IPv4 address"

    if not any(
        address in network
        and address != network.network_address
        and address != network.broadcast_address
        for network in networks
    ):
        return "REJECTED", "Outside approved host range"

    if ip_counts[ip] != 1:
        return "REJECTED", "Duplicate endpoint IP"

    if name_counts[normalize_name(hostname)] != 1:
        return "REJECTED", "Duplicate endpoint hostname"

    for exception in registry["pending_exceptions"]:
        if (
            exception["ip"] == ip
            or normalize_name(exception["name"])
            == normalize_name(hostname)
        ):
            return "SKIPPED", "Pending approval exception"

    if endpoint["EnrollmentStatus"] not in AUTHORIZED_STATUSES:
        return "SKIPPED", "Enrollment not authorized"

    if os_name not in {"windows", "linux"}:
        return "REJECTED", "Unsupported OS"

    matches = [
        item for item in registry["approved_endpoints"]
        if item["ip"] == ip
        or normalize_name(item["name"])
        == normalize_name(hostname)
    ]

    if len(matches) != 1:
        return "REJECTED", "Missing or conflicting approval"

    approved = matches[0]

    if (
        approved["ip"] != ip
        or normalize_name(approved["name"])
        != normalize_name(hostname)
        or approved["os"].lower() != os_name
    ):
        return "REJECTED", "Registry identity mismatch"

    if approved.get("scan_authorized") is not True:
        return "REJECTED", "Scan authorization missing"

    observed = [
        item for item in enrollment
        if item["IP"] == ip
        or normalize_name(item["Hostname"])
        == normalize_name(hostname)
    ]

    if len(observed) != 1:
        return "REJECTED", "Missing or conflicting enrollment"

    observed = observed[0]

    if (
        observed["IP"] != ip
        or normalize_name(observed["Hostname"])
        != normalize_name(hostname)
        or observed["OS"].lower() != os_name
        or observed["EnrollmentStatus"]
        != endpoint["EnrollmentStatus"]
        or observed["ScanAuthorized"].lower() != "true"
    ):
        return "REJECTED", "Enrollment identity mismatch"

    status = endpoint["GreenboneStatus"]

    if status == "TARGET_EXISTS":
        return "SKIPPED", "Existing target"

    if status == "DUPLICATE_TARGETS":
        return "REJECTED", "Duplicate Greenbone targets"

    if status != "TARGET_MISSING":
        return "REJECTED", "Unexpected reconciliation status"

    return "CANDIDATE", "Eligible for live target validation"

def validate_observation_freshness(enrollment):
    import math
    from datetime import datetime, timezone

    max_sample_age_seconds = 120
    max_collection_age_seconds = 600

    current_epoch = datetime.now(timezone.utc).timestamp()

    if not enrollment:
        raise RuntimeError(
            "Endpoint observation inventory is empty"
        )

    print("\n===== OBSERVATION INTEGRITY =====")

    def validate_numeric(endpoint, field, description):
        hostname = endpoint.get("Hostname", "").strip()

        try:
            number = float(endpoint[field])
        except (KeyError, TypeError, ValueError, OverflowError) as error:
            raise RuntimeError(
                f"Missing or invalid {description} for {hostname}"
            ) from error

        if not math.isfinite(number):
            raise RuntimeError(
                f"Invalid {description} for {hostname}"
            )

        return number

    def validate_timestamp(endpoint, field, max_age, description):
        hostname = endpoint.get("Hostname", "").strip()

        timestamp = validate_numeric(
            endpoint,
            field,
            f"{description} timestamp"
        )

        if timestamp <= 0:
            raise RuntimeError(
                f"Invalid {description} timestamp for {hostname}"
            )

        age = current_epoch - timestamp

        if age < 0:
            raise RuntimeError(
                f"Future {description} timestamp for {hostname}"
            )

        if age > max_age:
            raise RuntimeError(
                f"Stale {description} for {hostname}: "
                f"{age:.2f} seconds"
            )

        return age

    for endpoint in enrollment:
        hostname = endpoint.get("Hostname", "").strip()

        identity_value = validate_numeric(
            endpoint,
            "IdentityValue",
            "endpoint identity value"
        )

        if identity_value != 1:
            raise RuntimeError(
                f"Invalid endpoint identity value for {hostname}: "
                f"{identity_value}"
            )

        sample_age = validate_timestamp(
            endpoint,
            "SampleTimestamp",
            max_sample_age_seconds,
            "endpoint sample"
        )

        collection_age = validate_timestamp(
            endpoint,
            "CollectionTimestamp",
            max_collection_age_seconds,
            "endpoint collection"
        )

        collection_sample_age = validate_timestamp(
            endpoint,
            "CollectionSampleTimestamp",
            max_sample_age_seconds,
            "collection sample"
        )

        print(
            f"VALID: {hostname} | "
            f"Identity: {identity_value:g} | "
            f"Sample: {sample_age:.2f} seconds | "
            f"Collection: {collection_age:.2f} seconds | "
            f"Collection sample: {collection_sample_age:.2f} seconds"
        )

    print("Identity value validation: PASSED")
    print("Sample freshness validation: PASSED")
    print("Collection freshness validation: PASSED")
    print("Collection sample freshness validation: PASSED")
    print("Observation freshness validation: PASSED")
    print("Observation integrity validation: PASSED")

def revalidate_creation_candidate(
    endpoint,
    gmp,
    verified,
    registry,
    enrollment,
    endpoints,
    reference_targets,
    networks,
    ip_counts,
    name_counts,
):
    from greenbone_target_inventory import (
        get_live_targets,
        verify_inventory_visibility,
        find_matching_targets,
    )

    print("\\n===== PRE-CREATION REVALIDATION =====")

    hostname = endpoint["Hostname"].strip()
    endpoint_ip = endpoint["IP"].strip()

    # The authorization evidence is deliberately not reloaded from disk.
    # Recheck that the verified run has not expired while this process runs.
    age = (
        datetime.now(timezone.utc) - verified.completed_at
    ).total_seconds()

    if age < 0 or age > 3600:
        raise RuntimeError(
            "Verified enrollment run expired before provisioning decision"
        )

    if not enrollment or not endpoints:
        raise RuntimeError("Verified pre-creation inventory is empty")

    validate_observation_freshness(enrollment)

    matches = [
        item for item in endpoints
        if item["IP"].strip() == endpoint_ip
        or normalize_name(item["Hostname"])
        == normalize_name(hostname)
    ]

    if len(matches) != 1:
        return "REJECTED", "Pre-creation identity conflict"

    current_endpoint = matches[0]

    if current_endpoint != endpoint:
        return "REJECTED", "Verified reconciliation candidate changed"

    status, reason = evaluate_endpoint(
        current_endpoint,
        registry,
        enrollment,
        networks,
        ip_counts,
        name_counts,
    )

    if status != "CANDIDATE":
        return "REJECTED", (
            f"Pre-creation authorization failed: {reason}"
        )

    print("Verified-run authorization revalidation: PASSED")

    # Live Greenbone state is intentionally refreshed immediately before
    # any future creation action; historical evidence remains the same run.
    live_targets = get_live_targets(gmp)

    verify_inventory_visibility(
        live_targets,
        reference_targets,
    )

    live_matches = find_matching_targets(
        live_targets,
        endpoint_ip,
    )

    reference_matches = find_matching_targets(
        reference_targets,
        endpoint_ip,
    )

    if len(live_matches) > 1 or len(reference_matches) > 1:
        return "REJECTED", "Pre-creation duplicate target coverage"

    if len(live_matches) == 1:
        return "SKIPPED", (
            f"Target appeared before creation: "
            f"{live_matches[0]['name']}"
        )

    if reference_matches:
        return "REJECTED", (
            "Reference target missing from live coverage"
        )

    validate_observation_freshness(enrollment)

    print("Pre-creation observation freshness: PASSED")
    print("Pre-creation live target coverage: PASSED")
    print("Pre-creation revalidation: PASSED")

    return "CANDIDATE", (
        "Pre-creation revalidation passed; read-only mode"
    )


def main():
    from gvm.connections import UnixSocketConnection
    from gvm.protocols.gmp import Gmp

    from greenbone_target_inventory import (
        validate_response,
        get_live_targets,
        verify_inventory_visibility,
        find_matching_targets
    )

    print("GREENBONE TARGET PROVISIONING")
    print("Mode: LIVE READ-ONLY DRY RUN")
    print("Evidence mode: VERIFIED SINGLE-RUN SNAPSHOTS")
    print()

    from greenbone_run_reference import validate_run_reference

    expected_run_id = os.environ.get(
        "EXPECTED_ENROLLMENT_RUN_ID",
        "",
    ).strip()

    if not expected_run_id:
        raise RuntimeError(
            "EXPECTED_ENROLLMENT_RUN_ID is required; "
            "refusing to select an implicit latest run"
        )

    print(f"Expected enrollment run: {expected_run_id}")

    # This is the only source of authorization and inventory evidence.
    # The validator checks publication, manifest, registry and every
    # allowlisted audit snapshot, then returns the exact verified bytes.
    verified = validate_run_reference(
        ROOT,
        expected_run_id,
    )

    registry = json.loads(verified.registry_bytes.decode("utf-8-sig"))

    enrollment_text = verified.snapshot("enrollment.csv").decode("utf-8-sig")
    enrollment = list(csv.DictReader(io.StringIO(enrollment_text, newline="")))

    reconciliation_text = verified.snapshot("reconciliation.csv").decode("utf-8-sig")
    endpoints = list(csv.DictReader(io.StringIO(reconciliation_text, newline="")))

    reference_inventory = json.loads(
        verified.snapshot("greenbone-targets.json").decode("utf-8-sig")
    )
    if not isinstance(reference_inventory, dict):
        raise RuntimeError("Verified Greenbone reference inventory is invalid")

    reference_targets = reference_inventory.get("targets")
    if not isinstance(reference_targets, list):
        raise RuntimeError(
            "Verified Greenbone reference inventory has no targets list"
        )

    print(f"Verified enrollment run: {verified.run_id}")
    print(f"Verified audit snapshots: {len(verified.audit_files)}")
    print(f"Verified manifest SHA256: {verified.manifest_sha256}")
    print(f"Verified registry SHA256: {verified.registry_sha256}")

    validate_observation_freshness(enrollment)

    if not enrollment or not endpoints:
        raise RuntimeError("Endpoint inventory is empty")

    networks = [
        ipaddress.IPv4Network(network, strict=True)
        for network in registry["approved_networks"]
    ]

    if not networks:
        raise RuntimeError("No approved networks configured")

    ip_counts = Counter(
        item["IP"].strip()
        for item in endpoints
    )

    name_counts = Counter(
        normalize_name(item["Hostname"])
        for item in endpoints
    )

    credentials = json.load(sys.stdin)

    if credentials.get("username") != "greenbone-scan-provisioner":
        raise RuntimeError("Unexpected provisioning account")

    connection = UnixSocketConnection(
        path="/run/gvmd/gvmd.sock"
    )

    summary = Counter()

    with Gmp(connection=connection) as gmp:

        validate_response(
            gmp.authenticate(
                credentials["username"],
                credentials["password"]
            ),
            "Authentication"
        )

        credentials.clear()

        print("Authentication: PASSED")

        live_targets = get_live_targets(gmp)

        verify_inventory_visibility(
            live_targets,
            reference_targets
        )

        print(f"Reference targets: {len(reference_targets)}")
        print(f"Live targets: {len(live_targets)}")
        print("Reference target visibility: PASSED")

        print("\n===== PROVISIONING DECISIONS =====")

        for endpoint in endpoints:

            status, reason = evaluate_endpoint(
                endpoint,
                registry,
                enrollment,
                networks,
                ip_counts,
                name_counts
            )

            if (
                status == "CANDIDATE"
                or (status == "SKIPPED"
                    and reason == "Existing target")
            ):
                endpoint_ip = endpoint["IP"].strip()

                live_matches = find_matching_targets(
                    live_targets,
                    endpoint_ip
                )

                reference_matches = find_matching_targets(
                    reference_targets,
                    endpoint_ip
                )

                if (
                    len(live_matches) > 1
                    or len(reference_matches) > 1
                ):
                    status = "REJECTED"
                    reason = "Duplicate target coverage"

                elif len(live_matches) == 1:

                    target = live_matches[0]

                    status = "SKIPPED"
                    reason = (
                        f"Live target exists: {target['name']}"
                    )

                elif reference_matches:
                    status = "REJECTED"
                    reason = "Reference target missing from live coverage"

                elif reason == "Existing target":
                    status = "REJECTED"
                    reason = "Reconciliation target missing from live inventory"

                else:
                    status = "CANDIDATE"
                    reason = "No matching target in checked inventories"

            if status == "CANDIDATE":
                status, reason = revalidate_creation_candidate(
                    endpoint,
                    gmp,
                    verified,
                    registry,
                    enrollment,
                    endpoints,
                    reference_targets,
                    networks,
                    ip_counts,
                    name_counts,
                )

            summary[status] += 1

            print(
                f"{endpoint['Hostname']} | "
                f"{endpoint['IP']} | "
                f"{status} | {reason}"
            )

    print("\n===== SUMMARY =====")
    print(f"Endpoints evaluated: {len(endpoints)}")
    print(f"Candidates: {summary['CANDIDATE']}")
    print(f"Skipped: {summary['SKIPPED']}")
    print(f"Rejected: {summary['REJECTED']}")
    print("Targets created: 0")
    print("Scans started: 0")

    if summary["REJECTED"]:
        return 1

    return 0



if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"PROVISIONING BLOCKED: {error}", file=sys.stderr)
        sys.exit(1)

