"""Backend-independent endpoint authorization decisions.

This module does not persist decisions or authorize scans.
Authentication providers must be supplied by trusted
application infrastructure, never by an untrusted caller.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from math import isfinite
from uuid import UUID


class AuthorizationError(RuntimeError):
    """Authorization request rejected."""


def require(condition, message):
    if not condition:
        raise AuthorizationError(message)


def valid_text(value):
    return (
        isinstance(value, str)
        and bool(value.strip())
        and value == value.strip()
    )


def valid_uuid(value):
    try:
        return (
            isinstance(value, str)
            and str(UUID(value)) == value
        )
    except (ValueError, TypeError, AttributeError):
        return False


def valid_timestamp(value):
    return (
        type(value) in (int, float)
        and isfinite(value)
        and value > 0
    )


@dataclass(frozen=True)
class Principal:
    subject: str
    customer_id: str
    environment: str
    permissions: frozenset
    expires_at: float


@dataclass(frozen=True)
class IdentityEvidence:
    evidence_id: str
    endpoint_id: str
    customer_id: str
    environment: str
    address: str
    operating_system: str
    observed_at: float
    expires_at: float


class PrincipalProvider(ABC):

    @abstractmethod
    def authenticate(self, credential):
        """Return a verified Principal or reject."""
        raise NotImplementedError


class IdentityProvider(ABC):

    @abstractmethod
    def verify(self, evidence):
        """Return verified IdentityEvidence or reject."""
        raise NotImplementedError


@dataclass(frozen=True)
class AuthorizationPolicy:
    revision: str
    customer_id: str
    environment: str
    approved_networks: tuple
    supported_operating_systems: frozenset
    max_evidence_age_seconds: int
    automatic_approval_enabled: bool
    automatic_approval_exceptions: frozenset


PERMISSIONS = {
    "verify_identity": "endpoint.identity.verify",
    "approve": "endpoint.authorization.approve",
    "deny": "endpoint.authorization.deny",
    "revoke": "endpoint.authorization.revoke",
    "request_revalidation": "endpoint.identity.revalidate",
    "reopen": "endpoint.authorization.reopen",
    "automatic_approve": "endpoint.authorization.automatic",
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


class AuthorizationEngine:

    def __init__(
        self,
        principal_provider,
        identity_provider,
        policy,
        clock,
    ):
        require(
            isinstance(principal_provider, PrincipalProvider),
            "Invalid principal provider",
        )

        require(
            isinstance(identity_provider, IdentityProvider),
            "Invalid identity provider",
        )

        require(
            isinstance(policy, AuthorizationPolicy),
            "Invalid authorization policy",
        )

        require(
            callable(clock),
            "Invalid clock provider",
        )

        require(
            isinstance(policy.revision, str)
            and len(policy.revision) == 64
            and all(
                character in "0123456789abcdef"
                for character in policy.revision
            ),
            "Invalid policy revision",
        )

        require(
            valid_text(policy.customer_id)
            and valid_text(policy.environment),
            "Invalid policy scope",
        )

        require(
            type(policy.max_evidence_age_seconds) is int
            and policy.max_evidence_age_seconds > 0,
            "Invalid evidence freshness policy",
        )

        require(
            type(policy.automatic_approval_enabled) is bool,
            "Invalid automatic approval policy",
        )

        require(
            isinstance(policy.approved_networks, tuple)
            and bool(policy.approved_networks),
            "Approved networks required",
        )

        require(
            isinstance(
                policy.supported_operating_systems,
                frozenset,
            )
            and bool(policy.supported_operating_systems)
            and all(
                valid_text(value)
                and value == value.lower()
                for value in policy.supported_operating_systems
            ),
            "Invalid supported operating systems",
        )

        require(
            isinstance(
                policy.automatic_approval_exceptions,
                frozenset,
            )
            and all(
                valid_uuid(value)
                for value in policy.automatic_approval_exceptions
            ),
            "Invalid automatic approval exceptions",
        )

        try:
            networks = tuple(
                ip_network(value, strict=True)
                for value in policy.approved_networks
            )
        except (ValueError, TypeError) as exc:
            raise AuthorizationError(
                "Invalid approved network"
            ) from exc

        require(
            all(network.prefixlen > 0 for network in networks),
            "Unrestricted network prohibited",
        )

        self._principal_provider = principal_provider
        self._identity_provider = identity_provider
        self._policy = policy
        self._networks = networks
        self._clock = clock

    def _validate_record(self, record):
        require(
            isinstance(record, dict)
            and set(record) == REGISTRY_FIELDS | {"revision"},
            "Invalid endpoint record",
        )

        require(
            valid_uuid(record["endpoint_id"]),
            "Invalid endpoint identifier",
        )

        require(
            record["customer_id"] == self._policy.customer_id
            and record["environment"] == self._policy.environment,
            "Endpoint scope mismatch",
        )

        require(
            type(record["revision"]) is int
            and record["revision"] >= 1,
            "Invalid endpoint revision",
        )

        require(
            type(record["identity_verified"]) is bool,
            "Invalid identity verification state",
        )

        require(
            record["authorization"] in {
                "pending",
                "approved",
                "denied",
                "revoked",
            },
            "Invalid authorization state",
        )

        require(
            record["authorization"] != "approved"
            or record["identity_verified"],
            "Approved endpoint has unverified identity",
        )

        require(
            valid_text(record["operating_system"]),
            "Invalid operating system",
        )

        self._parse_address(record["approved_address"])

    @staticmethod
    def _parse_address(address):
        require(
            valid_text(address),
            "Invalid endpoint address",
        )

        try:
            parsed = ip_address(address)
        except ValueError as exc:
            raise AuthorizationError(
                "Invalid endpoint address"
            ) from exc

        require(
            str(parsed) == address
            and "%" not in address
            and not parsed.is_unspecified
            and not parsed.is_multicast
            and not parsed.is_loopback
            and not parsed.is_link_local
            and getattr(parsed, "ipv4_mapped", None) is None,
            "Invalid endpoint address",
        )

        return parsed

    def _validate_endpoint_policy(self, address, operating_system):
        parsed = self._parse_address(address)

        require(
            any(
                parsed.version == network.version
                and parsed in network
                for network in self._networks
            ),
            "Endpoint address outside approved networks",
        )

        require(
            operating_system
            in self._policy.supported_operating_systems,
            "Unsupported operating system",
        )

    def _authenticate(self, credential, operation, now):
        try:
            principal = self._principal_provider.authenticate(
                credential
            )
        except Exception:
            raise AuthorizationError(
                "Principal authentication failed"
            ) from None

        require(
            isinstance(principal, Principal),
            "Principal authentication failed",
        )

        require(
            valid_text(principal.subject),
            "Invalid principal subject",
        )

        require(
            principal.customer_id == self._policy.customer_id
            and principal.environment == self._policy.environment,
            "Principal scope mismatch",
        )

        require(
            valid_timestamp(principal.expires_at)
            and principal.expires_at > now,
            "Principal authentication expired",
        )

        require(
            isinstance(principal.permissions, frozenset)
            and PERMISSIONS[operation] in principal.permissions,
            "Required permission missing",
        )

        return principal

    def _verify_evidence(self, evidence, record, now):
        try:
            verified = self._identity_provider.verify(evidence)
        except Exception:
            raise AuthorizationError(
                "Identity evidence verification failed"
            ) from None

        require(
            isinstance(verified, IdentityEvidence),
            "Identity evidence verification failed",
        )

        require(
            valid_uuid(verified.evidence_id),
            "Invalid evidence identifier",
        )

        require(
            verified.endpoint_id == record["endpoint_id"],
            "Evidence endpoint mismatch",
        )

        require(
            verified.customer_id == record["customer_id"]
            and verified.environment == record["environment"],
            "Evidence scope mismatch",
        )

        require(
            verified.address == record["approved_address"],
            "Evidence address mismatch",
        )

        require(
            verified.operating_system == record["operating_system"],
            "Evidence operating system mismatch",
        )

        require(
            valid_timestamp(verified.observed_at)
            and valid_timestamp(verified.expires_at),
            "Invalid evidence timestamps",
        )

        require(
            verified.observed_at <= now
            and now < verified.expires_at,
            "Evidence expired or future dated",
        )

        require(
            now - verified.observed_at
            <= self._policy.max_evidence_age_seconds,
            "Identity evidence is stale",
        )

        self._validate_endpoint_policy(
            verified.address,
            verified.operating_system,
        )

        return verified

    def decide(
        self,
        record,
        operation,
        credential,
        reason,
        expected_revision,
        *,
        evidence=None,
        proposed_address=None,
        proposed_operating_system=None,
    ):
        require(
            isinstance(operation, str)
            and operation in PERMISSIONS,
            "Unsupported authorization operation",
        )

        require(
            valid_text(reason),
            "Authorization reason required",
        )

        self._validate_record(record)

        require(
            type(expected_revision) is int
            and expected_revision == record["revision"],
            "Endpoint revision conflict",
        )

        now = self._clock()

        require(
            valid_timestamp(now),
            "Invalid authorization clock",
        )

        principal = self._authenticate(
            credential,
            operation,
            now,
        )

        current = record["authorization"]
        verified = record["identity_verified"]

        updated = dict(record)
        evidence_id = None
        valid_until = principal.expires_at

        require(
            operation == "request_revalidation"
            or (
                proposed_address is None
                and proposed_operating_system is None
            ),
            "Identity changes require revalidation",
        )

        require(
            operation in {
                "verify_identity",
                "approve",
                "automatic_approve",
            }
            or evidence is None,
            "Unexpected identity evidence",
        )

        if operation == "verify_identity":

            require(
                current == "pending" and not verified,
                "Identity verification requires unverified pending state",
            )

            proof = self._verify_evidence(
                evidence,
                record,
                now,
            )

            evidence_id = proof.evidence_id
            valid_until = min(
                valid_until,
                proof.expires_at,
                proof.observed_at
                + self._policy.max_evidence_age_seconds,
            )

            updated["identity_verified"] = True

        elif operation in {"approve", "automatic_approve"}:

            require(
                current == "pending" and verified,
                "Approval requires verified pending identity",
            )

            if operation == "automatic_approve":

                require(
                    self._policy.automatic_approval_enabled,
                    "Automatic approval disabled",
                )

                require(
                    record["endpoint_id"]
                    not in self._policy.automatic_approval_exceptions,
                    "Endpoint excluded from automatic approval",
                )

            proof = self._verify_evidence(
                evidence,
                record,
                now,
            )

            evidence_id = proof.evidence_id
            valid_until = min(
                valid_until,
                proof.expires_at,
                proof.observed_at
                + self._policy.max_evidence_age_seconds,
            )

            updated["authorization"] = "approved"

        elif operation == "deny":

            require(
                current == "pending",
                "Denial requires pending state",
            )

            updated["authorization"] = "denied"
            updated["identity_verified"] = False

        elif operation == "revoke":

            require(
                current == "approved",
                "Revocation requires approved state",
            )

            updated["authorization"] = "revoked"
            updated["identity_verified"] = False

        elif operation == "request_revalidation":

            require(
                current in {"pending", "approved"},
                "Revalidation requires pending or approved state",
            )

            address = (
                record["approved_address"]
                if proposed_address is None
                else proposed_address
            )

            operating_system = (
                record["operating_system"]
                if proposed_operating_system is None
                else proposed_operating_system
            )

            self._validate_endpoint_policy(
                address,
                operating_system,
            )

            updated["approved_address"] = address
            updated["operating_system"] = operating_system
            updated["authorization"] = "pending"
            updated["identity_verified"] = False

        elif operation == "reopen":

            require(
                current in {"denied", "revoked"},
                "Reopening requires denied or revoked state",
            )

            updated["authorization"] = "pending"
            updated["identity_verified"] = False

        changed = updated != record

        if changed:
            updated["revision"] += 1

        self._validate_record(updated)

        return {
            "operation": operation,
            "actor": principal.subject,
            "reason": reason,
            "policy_revision": self._policy.revision,
            "expected_revision": expected_revision,
            "decided_at": now,
            "valid_until": valid_until,
            "evidence_id": evidence_id,
            "changed": changed,
            "previous_record": dict(record),
            "proposed_record": updated,
            "persisted": False,
            "assessment_execution_authorized": False,
        }
