"""Authorization decision regression tests.

All principals, credentials and evidence are synthetic.
No operational authentication provider is contacted.
"""

import copy
import sys
import unittest

from dataclasses import replace
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from authorization import (
    AuthorizationEngine,
    AuthorizationError,
    AuthorizationPolicy,
    IdentityEvidence,
    IdentityProvider,
    Principal,
    PrincipalProvider,
    PERMISSIONS,
)


NOW = 1800000000


class SyntheticPrincipalProvider(PrincipalProvider):

    def __init__(self, principal):
        self.principal = principal

    def authenticate(self, credential):
        if credential != "synthetic-credential":
            raise ValueError("Rejected credential")
        return self.principal


class SyntheticIdentityProvider(IdentityProvider):

    def __init__(self, evidence):
        self.evidence = evidence

    def verify(self, evidence):
        if evidence != "synthetic-evidence":
            raise ValueError("Rejected evidence")
        return self.evidence


class AuthorizationTests(unittest.TestCase):

    def setUp(self):
        self.scope = {
            "customer_id": "synthetic-company",
            "environment": "testing",
        }

        self.record = {
            "endpoint_id": str(uuid4()),
            **self.scope,
            "approved_address": "10.40.1.20",
            "operating_system": "windows",
            "identity_verified": False,
            "authorization": "pending",
            "revision": 1,
        }

        self.policy = AuthorizationPolicy(
            revision="a" * 64,
            **self.scope,
            approved_networks=("10.40.0.0/16",),
            supported_operating_systems=frozenset({
                "windows",
                "linux",
            }),
            max_evidence_age_seconds=120,
            automatic_approval_enabled=False,
            automatic_approval_exceptions=frozenset(),
        )

        self.principal = Principal(
            subject="synthetic-operator",
            **self.scope,
            permissions=frozenset(PERMISSIONS.values()),
            expires_at=NOW + 300,
        )

        self.proof = IdentityEvidence(
            evidence_id=str(uuid4()),
            endpoint_id=self.record["endpoint_id"],
            **self.scope,
            address=self.record["approved_address"],
            operating_system=self.record["operating_system"],
            observed_at=NOW - 10,
            expires_at=NOW + 60,
        )

    def engine(self):
        return AuthorizationEngine(
            SyntheticPrincipalProvider(self.principal),
            SyntheticIdentityProvider(self.proof),
            self.policy,
            lambda: NOW,
        )

    def decide(self, operation, **kwargs):
        options = {
            "record": self.record,
            "operation": operation,
            "credential": "synthetic-credential",
            "reason": "Synthetic authorization test",
            "expected_revision": self.record["revision"],
        }

        if operation in {
            "verify_identity",
            "approve",
            "automatic_approve",
        }:
            options["evidence"] = "synthetic-evidence"

        options.update(kwargs)

        return self.engine().decide(**options)

    def reject(self, operation, message, **kwargs):
        with self.assertRaisesRegex(
            AuthorizationError,
            message,
        ):
            self.decide(operation, **kwargs)

    def verified(self):
        self.record["identity_verified"] = True

    def approved(self):
        self.verified()
        self.record["authorization"] = "approved"

    def test_01_verify_windows(self):
        result = self.decide("verify_identity")
        self.assertTrue(
            result["proposed_record"]["identity_verified"]
        )
        self.assertEqual(
            result["proposed_record"]["authorization"],
            "pending",
        )

    def test_02_verify_linux(self):
        self.record["operating_system"] = "linux"
        self.proof = replace(
            self.proof,
            operating_system="linux",
        )
        result = self.decide("verify_identity")
        self.assertTrue(
            result["proposed_record"]["identity_verified"]
        )

    def test_03_manual_approval(self):
        self.verified()
        result = self.decide("approve")
        self.assertEqual(
            result["proposed_record"]["authorization"],
            "approved",
        )

    def test_04_unverified_approval_rejected(self):
        self.reject(
            "approve",
            "verified pending identity",
        )

    def test_05_denial(self):
        result = self.decide("deny")
        self.assertEqual(
            result["proposed_record"]["authorization"],
            "denied",
        )

    def test_06_revocation(self):
        self.approved()
        result = self.decide("revoke")
        self.assertEqual(
            result["proposed_record"]["authorization"],
            "revoked",
        )
        self.assertFalse(
            result["proposed_record"]["identity_verified"]
        )

    def test_07_address_revalidation(self):
        self.approved()
        result = self.decide(
            "request_revalidation",
            proposed_address="10.40.1.21",
        )
        current = result["proposed_record"]
        self.assertEqual(
            current["approved_address"],
            "10.40.1.21",
        )
        self.assertEqual(current["authorization"], "pending")
        self.assertFalse(current["identity_verified"])

    def test_08_os_revalidation(self):
        self.approved()
        result = self.decide(
            "request_revalidation",
            proposed_operating_system="linux",
        )
        current = result["proposed_record"]
        self.assertEqual(current["operating_system"], "linux")
        self.assertFalse(current["identity_verified"])

    def test_09_reopen_denied(self):
        self.record["authorization"] = "denied"
        result = self.decide("reopen")
        self.assertEqual(
            result["proposed_record"]["authorization"],
            "pending",
        )

    def test_10_reopen_revoked(self):
        self.record["authorization"] = "revoked"
        result = self.decide("reopen")
        self.assertEqual(
            result["proposed_record"]["authorization"],
            "pending",
        )

    def test_11_automatic_approval_disabled(self):
        self.verified()
        self.reject(
            "automatic_approve",
            "Automatic approval disabled",
        )

    def test_12_automatic_approval_enabled(self):
        self.verified()
        self.policy = replace(
            self.policy,
            automatic_approval_enabled=True,
        )
        result = self.decide("automatic_approve")
        self.assertEqual(
            result["proposed_record"]["authorization"],
            "approved",
        )

    def test_13_automatic_approval_exception(self):
        self.verified()
        self.policy = replace(
            self.policy,
            automatic_approval_enabled=True,
            automatic_approval_exceptions=frozenset({
                self.record["endpoint_id"],
            }),
        )
        self.reject(
            "automatic_approve",
            "excluded from automatic approval",
        )

    def test_14_automatic_approval_unverified(self):
        self.policy = replace(
            self.policy,
            automatic_approval_enabled=True,
        )
        self.reject(
            "automatic_approve",
            "verified pending identity",
        )

    def test_15_invalid_credential(self):
        self.reject(
            "verify_identity",
            "Principal authentication failed",
            credential="invalid",
        )

    def test_16_missing_permission(self):
        self.principal = replace(
            self.principal,
            permissions=frozenset(),
        )
        self.reject(
            "verify_identity",
            "Required permission missing",
        )

    def test_17_expired_principal(self):
        self.principal = replace(
            self.principal,
            expires_at=NOW,
        )
        self.reject(
            "verify_identity",
            "Principal authentication expired",
        )

    def test_18_principal_scope_mismatch(self):
        self.principal = replace(
            self.principal,
            customer_id="different-company",
        )
        self.reject(
            "verify_identity",
            "Principal scope mismatch",
        )

    def test_19_invalid_evidence(self):
        self.reject(
            "verify_identity",
            "Identity evidence verification failed",
            evidence="invalid",
        )

    def test_20_evidence_endpoint_mismatch(self):
        self.proof = replace(
            self.proof,
            endpoint_id=str(uuid4()),
        )
        self.reject(
            "verify_identity",
            "Evidence endpoint mismatch",
        )

    def test_21_evidence_scope_mismatch(self):
        self.proof = replace(
            self.proof,
            environment="production",
        )
        self.reject(
            "verify_identity",
            "Evidence scope mismatch",
        )

    def test_22_evidence_address_mismatch(self):
        self.proof = replace(
            self.proof,
            address="10.40.1.99",
        )
        self.reject(
            "verify_identity",
            "Evidence address mismatch",
        )

    def test_23_evidence_os_mismatch(self):
        self.proof = replace(
            self.proof,
            operating_system="linux",
        )
        self.reject(
            "verify_identity",
            "Evidence operating system mismatch",
        )

    def test_24_stale_evidence(self):
        self.proof = replace(
            self.proof,
            observed_at=NOW - 121,
        )
        self.reject(
            "verify_identity",
            "Identity evidence is stale",
        )

    def test_25_expired_evidence(self):
        self.proof = replace(
            self.proof,
            expires_at=NOW,
        )
        self.reject(
            "verify_identity",
            "Evidence expired or future dated",
        )

    def test_26_future_evidence(self):
        self.proof = replace(
            self.proof,
            observed_at=NOW + 1,
        )
        self.reject(
            "verify_identity",
            "Evidence expired or future dated",
        )

    def test_27_unauthorized_network(self):
        self.record["approved_address"] = "10.50.1.20"
        self.proof = replace(
            self.proof,
            address="10.50.1.20",
        )
        self.reject(
            "verify_identity",
            "outside approved networks",
        )

    def test_28_unsupported_os(self):
        self.record["operating_system"] = "unsupported"
        self.proof = replace(
            self.proof,
            operating_system="unsupported",
        )
        self.reject(
            "verify_identity",
            "Unsupported operating system",
        )

    def test_29_stale_revision(self):
        self.reject(
            "verify_identity",
            "Endpoint revision conflict",
            expected_revision=2,
        )

    def test_30_boolean_revision(self):
        self.reject(
            "verify_identity",
            "Endpoint revision conflict",
            expected_revision=True,
        )

    def test_31_denial_overrides_automatic_approval(self):
        self.record["authorization"] = "denied"
        self.verified()
        self.policy = replace(
            self.policy,
            automatic_approval_enabled=True,
        )
        self.reject(
            "automatic_approve",
            "verified pending identity",
        )

    def test_32_revoked_endpoint_cannot_be_approved(self):
        self.record["authorization"] = "revoked"
        self.verified()
        self.reject(
            "approve",
            "verified pending identity",
        )

    def test_33_unauthorized_address_change(self):
        self.approved()
        self.reject(
            "request_revalidation",
            "outside approved networks",
            proposed_address="10.50.1.20",
        )

    def test_34_address_change_without_revalidation(self):
        self.verified()
        self.reject(
            "approve",
            "Identity changes require revalidation",
            proposed_address="10.40.1.30",
        )

    def test_35_missing_reason(self):
        self.reject(
            "verify_identity",
            "Authorization reason required",
            reason="",
        )

    def test_36_record_not_modified(self):
        previous = copy.deepcopy(self.record)
        self.decide("verify_identity")
        self.assertEqual(previous, self.record)

    def test_37_decision_attribution(self):
        result = self.decide("verify_identity")
        self.assertEqual(
            result["actor"],
            self.principal.subject,
        )
        self.assertEqual(
            result["policy_revision"],
            self.policy.revision,
        )
        self.assertEqual(
            result["evidence_id"],
            self.proof.evidence_id,
        )
        self.assertEqual(
            result["valid_until"],
            self.proof.expires_at,
        )

    def test_38_no_execution_authorization(self):
        self.verified()
        result = self.decide("approve")
        self.assertFalse(
            result["assessment_execution_authorized"]
        )
        self.assertFalse(result["persisted"])

    def test_39_alternative_organization(self):
        self.record["customer_id"] = "another-company"
        self.policy = replace(
            self.policy,
            customer_id="another-company",
        )
        self.principal = replace(
            self.principal,
            customer_id="another-company",
        )
        self.proof = replace(
            self.proof,
            customer_id="another-company",
        )
        result = self.decide("verify_identity")
        self.assertTrue(
            result["proposed_record"]["identity_verified"]
        )

    def test_40_additional_operating_system(self):
        self.record["operating_system"] = "freebsd"
        self.proof = replace(
            self.proof,
            operating_system="freebsd",
        )
        self.policy = replace(
            self.policy,
            supported_operating_systems=frozenset({
                "windows",
                "linux",
                "freebsd",
            }),
        )
        result = self.decide("verify_identity")
        self.assertTrue(
            result["proposed_record"]["identity_verified"]
        )

    def test_41_endpoint_scope_mismatch(self):
        self.record["environment"] = "production"
        self.reject(
            "verify_identity",
            "Endpoint scope mismatch",
        )

    def test_42_idempotent_revalidation(self):
        result = self.decide("request_revalidation")
        self.assertFalse(result["changed"])
        self.assertEqual(
            result["proposed_record"]["revision"],
            1,
        )

    def test_43_revision_increment(self):
        result = self.decide("verify_identity")
        self.assertEqual(
            result["proposed_record"]["revision"],
            2,
        )

    def test_44_unrestricted_network_rejected(self):
        self.policy = replace(
            self.policy,
            approved_networks=("0.0.0.0/0",),
        )
        self.reject(
            "verify_identity",
            "Unrestricted network prohibited",
        )

    def test_45_revoke_after_network_removed(self):
        self.approved()
        self.policy = replace(
            self.policy,
            approved_networks=("10.60.0.0/16",),
        )
        result = self.decide("revoke")
        self.assertEqual(
            result["proposed_record"]["authorization"],
            "revoked",
        )

    def test_46_approval_requires_fresh_evidence(self):
        self.verified()
        self.reject(
            "approve",
            "Identity evidence verification failed",
            evidence=None,
        )

    def test_47_permission_separation(self):
        self.verified()
        self.principal = replace(
            self.principal,
            permissions=frozenset({
                "endpoint.identity.verify",
            }),
        )
        self.reject(
            "approve",
            "Required permission missing",
        )

    def test_48_automatic_permission_separation(self):
        self.verified()
        self.policy = replace(
            self.policy,
            automatic_approval_enabled=True,
        )
        self.principal = replace(
            self.principal,
            permissions=frozenset({
                "endpoint.authorization.approve",
            }),
        )
        self.reject(
            "automatic_approve",
            "Required permission missing",
        )

    def test_49_mixed_os_authorization_100_endpoints(self):
        for index in range(1, 101):
            with self.subTest(endpoint=index):
                self.record["endpoint_id"] = str(uuid4())
                self.record["approved_address"] = (
                    f"10.40.1.{index}"
                )
                self.record["operating_system"] = (
                    "windows" if index % 2 else "linux"
                )
                self.record["identity_verified"] = False
                self.record["authorization"] = "pending"
                self.record["revision"] = 1

                self.proof = replace(
                    self.proof,
                    evidence_id=str(uuid4()),
                    endpoint_id=self.record["endpoint_id"],
                    address=self.record["approved_address"],
                    operating_system=self.record[
                        "operating_system"
                    ],
                )

                verified = self.decide("verify_identity")
                self.record = verified["proposed_record"]

                approved = self.decide("approve")

                self.assertEqual(
                    approved["proposed_record"]["authorization"],
                    "approved",
                )
                self.assertFalse(
                    approved["assessment_execution_authorized"]
                )

    def test_50_invalid_policy_revision(self):
        self.policy = replace(
            self.policy,
            revision="invalid",
        )
        self.reject(
            "verify_identity",
            "Invalid policy revision",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
