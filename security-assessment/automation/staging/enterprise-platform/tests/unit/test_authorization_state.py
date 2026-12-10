"""Transactional authorization regression tests."""

import copy
import sqlite3
import sys
import tempfile
import unittest

from dataclasses import replace
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(0, str(ROOT / "src"))

from configuration import load_configuration

from authorization import (
    AuthorizationError,
    Principal,
    IdentityEvidence,
    PERMISSIONS,
)

from authorization_state import AuthorizationStateStore

from state import (
    SQLiteStateStore,
    StateError,
    RevisionConflict,
)

from test_authorization import (
    SyntheticPrincipalProvider,
    SyntheticIdentityProvider,
)

NOW = 1800000000


class AuthorizationStateTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.baseline, _, _ = load_configuration(
            ROOT / "config"
        )

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.path = Path(self.temp.name) / "state.sqlite3"

        self.configs = copy.deepcopy(self.baseline)

        self.configs["enrollment-policy.json"][
            "networks"
        ]["approved"] = ["10.40.0.0/16"]

        self.scope = self.configs[
            "organization.json"
        ]["organization"]

        self.record = {
            "endpoint_id": str(uuid4()),
            **self.scope,
            "approved_address": "10.40.1.20",
            "operating_system": "windows",
            "identity_verified": False,
            "authorization": "pending",
        }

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

        self.principals = SyntheticPrincipalProvider(
            self.principal
        )

        self.identities = SyntheticIdentityProvider(
            self.proof
        )

        self.now = NOW

        self.store = self.open_store(create=True)
        self.addCleanup(self.store.close)

        self.policy_revision = (
            self.store.record_configuration(self.configs)
        )

        self.store.register_endpoint(
            self.record,
            "synthetic-operator",
            "Synthetic registration",
        )

    def open_store(self, create=False):
        return AuthorizationStateStore(
            self.path,
            self.scope,
            principal_provider=self.principals,
            identity_provider=self.identities,
            create=create,
            clock=lambda: self.now,
        )

    def transition(self, operation, **kwargs):
        current = self.store.get_endpoint(
            self.record["endpoint_id"]
        )

        options = {
            "endpoint_id": self.record["endpoint_id"],
            "operation": operation,
            "credential": "synthetic-credential",
            "reason": "Synthetic authorization test",
            "expected_revision": current["revision"],
            "policy_revision": self.policy_revision,
        }

        if operation in {
            "verify_identity",
            "approve",
            "automatic_approve",
        }:
            options["evidence"] = "synthetic-evidence"

        options.update(kwargs)

        return self.store.authorize(**options)

    def verify(self):
        return self.transition("verify_identity")

    def fresh_evidence(self):
        self.proof = replace(
            self.proof,
            evidence_id=str(uuid4()),
        )

        self.identities.evidence = self.proof

    def approve(self):
        self.verify()
        self.fresh_evidence()
        return self.transition("approve")

    def current(self):
        return self.store.get_endpoint(
            self.record["endpoint_id"]
        )

    def decisions(self):
        return self.store.list_decisions(
            self.record["endpoint_id"]
        )

    def test_01_persist_verification(self):
        result = self.verify()

        self.assertTrue(result["persisted"])
        self.assertTrue(self.current()["identity_verified"])
        self.assertEqual(self.current()["revision"], 2)

    def test_02_persist_approval(self):
        result = self.approve()

        self.assertTrue(result["persisted"])
        self.assertEqual(
            self.current()["authorization"],
            "approved",
        )

        self.assertFalse(
            result["assessment_execution_authorized"]
        )

        self.assertFalse(
            result["operational_policy_authorized"]
        )

    def test_03_persist_denial(self):
        self.transition("deny")

        self.assertEqual(
            self.current()["authorization"],
            "denied",
        )

    def test_04_persist_revocation(self):
        self.approve()
        self.transition("revoke")

        self.assertEqual(
            self.current()["authorization"],
            "revoked",
        )

        self.assertFalse(
            self.current()["identity_verified"]
        )

    def test_05_address_revalidation(self):
        self.approve()

        self.transition(
            "request_revalidation",
            proposed_address="10.40.1.21",
        )

        current = self.current()

        self.assertEqual(
            current["approved_address"],
            "10.40.1.21",
        )

        self.assertEqual(
            current["authorization"],
            "pending",
        )

        self.assertFalse(current["identity_verified"])

    def test_06_reopen_denied_endpoint(self):
        self.transition("deny")
        self.transition("reopen")

        self.assertEqual(
            self.current()["authorization"],
            "pending",
        )

    def test_07_invalid_credential_no_mutation(self):
        previous = self.current()

        with self.assertRaises(AuthorizationError):
            self.transition(
                "verify_identity",
                credential="invalid",
            )

        self.assertEqual(self.current(), previous)
        self.assertEqual(self.decisions(), [])

    def test_08_stale_revision_no_mutation(self):
        self.verify()
        previous = self.current()

        with self.assertRaises(RevisionConflict):
            self.transition(
                "deny",
                expected_revision=1,
            )

        self.assertEqual(self.current(), previous)

    def test_09_evidence_replay_rejected(self):
        self.verify()

        with self.assertRaisesRegex(
            StateError,
            "already consumed",
        ):
            self.transition("approve")

        self.assertEqual(
            self.current()["authorization"],
            "pending",
        )

        self.assertEqual(len(self.decisions()), 1)

    def test_10_unknown_policy_rejected(self):
        previous = self.current()

        with self.assertRaises(StateError):
            self.transition(
                "verify_identity",
                policy_revision="0" * 64,
            )

        self.assertEqual(self.current(), previous)

    def test_11_automatic_approval_disabled(self):
        self.verify()
        self.fresh_evidence()

        with self.assertRaisesRegex(
            StateError,
            "integration disabled",
        ):
            self.transition("automatic_approve")

    def test_12_audit_and_decision_binding(self):
        self.verify()

        events = self.store.list_events(
            self.record["endpoint_id"]
        )

        decisions = self.decisions()

        self.assertEqual(len(events), 2)
        self.assertEqual(len(decisions), 1)

        self.assertEqual(
            decisions[0]["endpoint_revision"],
            events[1]["endpoint_revision"],
        )

        self.assertEqual(
            decisions[0]["policy_revision"],
            self.policy_revision,
        )

        self.assertEqual(
            decisions[0]["evidence_id"],
            self.proof.evidence_id,
        )

    def test_13_audit_failure_rolls_back(self):
        previous = self.current()

        self.store.db.execute("""
            CREATE TRIGGER reject_audit
            BEFORE INSERT ON authorization_events
            BEGIN
                SELECT RAISE(ABORT, 'synthetic failure');
            END
        """)

        with self.assertRaises(sqlite3.IntegrityError):
            self.verify()

        self.assertEqual(self.current(), previous)
        self.assertEqual(self.decisions(), [])

    def test_14_decision_failure_rolls_back(self):
        previous = self.current()

        self.store.db.execute("""
            CREATE TRIGGER reject_decision
            BEFORE INSERT ON authorization_decisions
            BEGIN
                SELECT RAISE(ABORT, 'synthetic failure');
            END
        """)

        with self.assertRaises(sqlite3.IntegrityError):
            self.verify()

        self.assertEqual(self.current(), previous)
        self.assertEqual(self.decisions(), [])

        self.assertEqual(
            len(self.store.list_events(
                self.record["endpoint_id"]
            )),
            1,
        )

    def test_15_rollback_does_not_consume_evidence(self):
        self.store.db.execute("""
            CREATE TRIGGER reject_decision
            BEFORE INSERT ON authorization_decisions
            BEGIN
                SELECT RAISE(ABORT, 'synthetic failure');
            END
        """)

        with self.assertRaises(sqlite3.IntegrityError):
            self.verify()

        self.store.db.execute(
            "DROP TRIGGER reject_decision"
        )

        self.assertTrue(self.verify()["persisted"])

    def test_16_expiration_before_commit(self):
        previous = self.current()

        times = iter([NOW, NOW, NOW + 61])

        self.store._clock = lambda: next(times)

        with self.assertRaisesRegex(
            StateError,
            "expired before commit",
        ):
            self.verify()

        self.assertEqual(self.current(), previous)
        self.assertEqual(self.decisions(), [])

    def test_17_persistence_after_reopen(self):
        self.approve()

        previous = self.current()
        decisions = self.decisions()

        self.store.close()

        with self.open_store() as reopened:

            self.assertEqual(
                reopened.get_endpoint(
                    self.record["endpoint_id"]
                ),
                previous,
            )

            self.assertEqual(
                reopened.list_decisions(
                    self.record["endpoint_id"]
                ),
                decisions,
            )

    def test_18_legacy_database_not_migrated(self):
        legacy = Path(self.temp.name) / "legacy.sqlite3"

        with SQLiteStateStore(
            legacy,
            self.scope,
            create=True,
        ):
            pass

        with self.assertRaisesRegex(
            StateError,
            "Unsupported authorization schema",
        ):
            AuthorizationStateStore(
                legacy,
                self.scope,
                principal_provider=self.principals,
                identity_provider=self.identities,
            )

    def test_19_idempotent_revalidation(self):
        result = self.transition(
            "request_revalidation"
        )

        self.assertFalse(result["persisted"])
        self.assertEqual(self.current()["revision"], 1)
        self.assertEqual(self.decisions(), [])

    def test_20_verified_address_conflict(self):
        self.verify()

        second = dict(self.record)
        second["endpoint_id"] = str(uuid4())

        self.store.register_endpoint(
            second,
            "synthetic-operator",
            "Conflicting registration",
        )

        self.identities.evidence = replace(
            self.proof,
            endpoint_id=second["endpoint_id"],
            evidence_id=str(uuid4()),
        )

        with self.assertRaisesRegex(
            StateError,
            "address conflict",
        ):
            self.transition(
                "verify_identity",
                endpoint_id=second["endpoint_id"],
                expected_revision=1,
            )

        current = self.store.get_endpoint(
            second["endpoint_id"]
        )

        self.assertFalse(current["identity_verified"])

    def test_21_independent_connection_conflict(self):
        with self.open_store() as second:

            self.verify()

            with self.assertRaises(RevisionConflict):
                second.authorize(
                    self.record["endpoint_id"],
                    "deny",
                    "synthetic-credential",
                    "Stale update",
                    1,
                    self.policy_revision,
                )

    def test_22_tampered_policy_rejected(self):
        previous = self.current()

        self.store.db.execute(
            """
            UPDATE configuration_revisions
            SET document = '{}'
            WHERE revision = ?
            """,
            (self.policy_revision,),
        )

        with self.assertRaisesRegex(
            StateError,
            "integrity failure",
        ):
            self.verify()

        self.assertEqual(self.current(), previous)

    def test_23_mixed_os_100_endpoints(self):
        for index in range(1, 101):

            record = {
                "endpoint_id": str(uuid4()),
                **self.scope,
                "approved_address": f"10.40.2.{index}",
                "operating_system": (
                    "windows" if index % 2 else "linux"
                ),
                "identity_verified": False,
                "authorization": "pending",
            }

            self.store.register_endpoint(
                record,
                "synthetic-operator",
                "Mixed inventory registration",
            )

            self.identities.evidence = replace(
                self.proof,
                endpoint_id=record["endpoint_id"],
                evidence_id=str(uuid4()),
                address=record["approved_address"],
                operating_system=record["operating_system"],
            )

            self.store.authorize(
                record["endpoint_id"],
                "verify_identity",
                "synthetic-credential",
                "Synthetic verification",
                1,
                self.policy_revision,
                evidence="synthetic-evidence",
            )

            self.identities.evidence = replace(
                self.identities.evidence,
                evidence_id=str(uuid4()),
            )

            result = self.store.authorize(
                record["endpoint_id"],
                "approve",
                "synthetic-credential",
                "Synthetic approval",
                2,
                self.policy_revision,
                evidence="synthetic-evidence",
            )

            self.assertTrue(result["persisted"])

            self.assertFalse(
                result["assessment_execution_authorized"]
            )

        registry = self.store.list_registry()

        approved = [
            record for record in registry
            if record["authorization"] == "approved"
        ]

        self.assertEqual(len(approved), 100)

        self.assertEqual(
            sum(
                record["operating_system"] == "windows"
                for record in approved
            ),
            50,
        )

        self.assertEqual(
            sum(
                record["operating_system"] == "linux"
                for record in approved
            ),
            50,
        )

    def test_24_missing_permission_no_mutation(self):
        previous = self.current()

        self.principals.principal = replace(
            self.principal,
            permissions=frozenset(),
        )

        with self.assertRaisesRegex(
            AuthorizationError,
            "Required permission missing",
        ):
            self.verify()

        self.assertEqual(self.current(), previous)

    def test_25_wrong_evidence_scope_no_mutation(self):
        previous = self.current()

        self.identities.evidence = replace(
            self.proof,
            customer_id="another-company",
        )

        with self.assertRaisesRegex(
            AuthorizationError,
            "Evidence scope mismatch",
        ):
            self.verify()

        self.assertEqual(self.current(), previous)


if __name__ == "__main__":
    unittest.main(verbosity=2)
