"""Portable endpoint identity and authorization evaluation.

This module performs no network requests, provisioning,
registry mutations or assessment execution.
"""

from collections import Counter
from datetime import datetime, timezone
from uuid import UUID

import ipaddress
import math

from configuration import validate_configuration


OBSERVATION_FIELDS = {
    "endpoint_id",
    "customer_id",
    "environment",
    "hostname",
    "address",
    "operating_system",
    "identity_value",
    "sample_timestamp",
    "collection_timestamp",
    "collection_sample_timestamp",
}

REGISTRY_FIELDS = {
    "endpoint_id",
    "customer_id",
    "environment",
    "approved_address",
    "operating_system",
    "identity_verified",
    "authorization",
}

AUTHORIZATION_STATES = {
    "approved",
    "pending",
    "denied",
    "revoked",
}


class IdentityError(ValueError):
    """Invalid identity evaluation input."""


def require(condition, message):
    if not condition:
        raise IdentityError(message)


def canonical_uuid(value):
    if not isinstance(value, str):
        return False

    try:
        parsed = UUID(value)
    except (ValueError, AttributeError):
        return False

    return (
        str(parsed) == value
        and parsed.version == 4
    )


def valid_string(value):
    return (
        isinstance(value, str)
        and bool(value.strip())
        and value == value.strip()
    )


def parse_address(value):
    if not valid_string(value):
        return None

    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None

    if str(address) != value:
        return None

    if (
        address.is_unspecified
        or address.is_loopback
        or address.is_multicast
        or address.is_link_local
    ):
        return None

    return address


def valid_timestamp(value):
    return (
        type(value) in (int, float)
        and math.isfinite(value)
        and value > 0
    )


def scope_matches(record, organization):
    return (
        record.get("customer_id")
        == organization["customer_id"]
        and record.get("environment")
        == organization["environment"]
    )


def validate_registry(registry, organization):
    require(
        isinstance(registry, list),
        "Registry must be a list",
    )

    indexed = {}

    for record in registry:
        require(
            isinstance(record, dict)
            and set(record) == REGISTRY_FIELDS,
            "Invalid registry record structure",
        )

        endpoint_id = record["endpoint_id"]

        require(
            canonical_uuid(endpoint_id),
            "Invalid registry endpoint identifier",
        )

        require(
            scope_matches(record, organization),
            "Registry organization scope mismatch",
        )

        require(
            endpoint_id not in indexed,
            "Duplicate registry endpoint identifier",
        )

        require(
            type(record["identity_verified"]) is bool,
            "Invalid identity verification state",
        )

        require(
            record["authorization"] in AUTHORIZATION_STATES,
            "Invalid registry authorization state",
        )

        require(
            valid_string(record["operating_system"]),
            "Invalid registry operating system",
        )

        require(
            parse_address(record["approved_address"])
            is not None,
            "Invalid registry address",
        )

        indexed[endpoint_id] = record

    return indexed


def result(record, status, eligible=False):
    return {
        "endpoint_id": record.get("endpoint_id"),
        "hostname": record.get("hostname"),
        "address": record.get("address"),
        "operating_system": record.get("operating_system"),
        "status": status,
        "assessment_eligible": eligible,
    }


def evaluate_observation(
    record,
    registry,
    organization,
    policy,
    networks,
    identity_counts,
    address_counts,
    now,
):
    if set(record) != OBSERVATION_FIELDS:
        return result(record, "INVALID_OBSERVATION")

    if not scope_matches(record, organization):
        return result(record, "SCOPE_MISMATCH")

    endpoint_id = record["endpoint_id"]

    if not canonical_uuid(endpoint_id):
        return result(record, "INVALID_ENDPOINT_ID")

    if identity_counts[endpoint_id] > 1:
        return result(record, "IDENTITY_CONFLICT")

    if not valid_string(record["hostname"]):
        return result(record, "INVALID_HOSTNAME")

    operating_system = record["operating_system"]

    if (
        not valid_string(operating_system)
        or operating_system not in policy["discovery"][
            "supported_operating_systems"
        ]
    ):
        return result(record, "UNSUPPORTED_OS")

    address = parse_address(record["address"])

    if address is None:
        return result(record, "INVALID_ADDRESS")

    if f"ipv{address.version}" not in policy["discovery"][
        "address_families"
    ]:
        return result(record, "UNSUPPORTED_ADDRESS_FAMILY")

    if address_counts[str(address)] > 1:
        return result(record, "ADDRESS_CONFLICT")

    approved_network = any(
        address.version == network.version
        and address in network
        and (
            network.version != 4
            or network.prefixlen >= 31
            or address not in (
                network.network_address,
                network.broadcast_address,
            )
        )
        for network in networks
    )

    if not approved_network:
        return result(record, "NETWORK_NOT_APPROVED")

    identity_value = record["identity_value"]

    if (
        type(identity_value) not in (int, float)
        or identity_value != 1
    ):
        return result(record, "INVALID_IDENTITY_VALUE")

    timestamps = (
        record["sample_timestamp"],
        record["collection_timestamp"],
        record["collection_sample_timestamp"],
    )

    if not all(valid_timestamp(value) for value in timestamps):
        return result(record, "INVALID_TIMESTAMP")

    if any(value > now for value in timestamps):
        return result(record, "FUTURE_TIMESTAMP")

    sample, collection, collection_sample = timestamps

    if collection > collection_sample:
        return result(record, "INVALID_TIMESTAMP_ORDER")

    freshness = policy["freshness"]

    if (
        now - sample > freshness["max_sample_age_seconds"]
        or now - collection_sample
        > freshness["max_sample_age_seconds"]
        or now - collection
        > freshness["max_collection_age_seconds"]
    ):
        return result(record, "STALE_OBSERVATION")

    existing = registry.get(endpoint_id)

    if existing is not None:
        authorization = existing["authorization"]

        if authorization == "denied":
            return result(record, "DENIED")

        if authorization == "revoked":
            return result(record, "REVOKED")

        if not existing["identity_verified"]:
            return result(
                record,
                "PENDING_IDENTITY_VERIFICATION",
            )

        if existing["operating_system"] != operating_system:
            return result(record, "OS_CHANGE_REVALIDATION")

        if existing["approved_address"] != str(address):
            return result(record, "ADDRESS_CHANGE_REVALIDATION")

    else:
        return result(
            record,
            "PENDING_IDENTITY_VERIFICATION",
        )

    mode = policy["authorization"]["mode"]

    if mode == "discovery_only":
        return result(record, "DISCOVERY_ONLY")

    if existing["authorization"] == "approved":
        return result(record, "ELIGIBLE", True)

    if existing["authorization"] == "pending":
        return result(record, "PENDING_APPROVAL")

    return result(record, "NOT_AUTHORIZED")


def evaluate_inventory(
    observations,
    registry,
    configs,
    evaluation_time=None,
):
    """Evaluate an inventory without changing operational state."""

    validate_configuration(configs)

    require(
        isinstance(observations, list),
        "Observations must be a list",
    )

    organization = configs["organization.json"]["organization"]

    policy = configs["enrollment-policy.json"]

    require(
        policy["discovery"]["enabled"] is True,
        "Endpoint discovery is disabled",
    )

    indexed = validate_registry(registry, organization)

    if evaluation_time is None:
        evaluation_time = datetime.now(
            timezone.utc
        ).timestamp()

    require(
        valid_timestamp(evaluation_time),
        "Invalid evaluation timestamp",
    )

    networks = [
        ipaddress.ip_network(value, strict=True)
        for value in policy["networks"]["approved"]
    ]

    scoped = [
        record
        for record in observations
        if isinstance(record, dict)
        and scope_matches(record, organization)
    ]

    identity_counts = Counter(
        record["endpoint_id"]
        for record in scoped
        if canonical_uuid(record.get("endpoint_id"))
    )

    address_counts = Counter(
        str(address)
        for record in scoped
        for address in [parse_address(record.get("address"))]
        if address is not None
    )

    decisions = []

    for record in observations:
        if not isinstance(record, dict):
            decisions.append(
                result({}, "INVALID_OBSERVATION")
            )
            continue

        decisions.append(
            evaluate_observation(
                record,
                indexed,
                organization,
                policy,
                networks,
                identity_counts,
                address_counts,
                evaluation_time,
            )
        )

    eligible = sum(
        decision["assessment_eligible"]
        for decision in decisions
    )

    return {
        "schema_version": 1,
        "evaluation_timestamp": evaluation_time,
        "observed_count": len(observations),
        "eligible_count": eligible,
        "withheld_count": len(observations) - eligible,
        "status_counts": dict(
            Counter(
                decision["status"]
                for decision in decisions
            )
        ),
        "decisions": decisions,
        "registry_modified": False,
        "assessment_execution_authorized": False,
    }
