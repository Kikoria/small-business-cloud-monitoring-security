"""Configuration authority regression tests.

All authentication and configuration approvals are synthetic.
"""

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
    Principal,
    IdentityEvidence,
    PERMISSIONS,
)

from authorization_state import AuthorizationStateStore

from configuration_authority import (
    ConfigurationAuthorityStore,
    APPROVE_PERMISSION,
    ACTIVATE_PERMISSION,
    ROLLBACK_PERMISSION,
)

from state import StateError, RevisionConflict

from test_authorization import (
    SyntheticPrincipalProvider,
    SyntheticIdentityProvider,
)


NOW = 1800000000


class ConfigurationAuthorityTests(unittest.TestCase):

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
            "operating_system": "linux",
            "identity_verified": False,
            "authorization": "pending",
        }

        self.approver = Principal(
            subject="synthetic-policy-approver",
            **self.scope,
            permissions=frozenset({
                APPROVE_PERMISSION,
            }),
            expires_at=NOW + 300,
        )

        self.activator = Principal(
            subject="synthetic-policy-activator",
            **self.scope,
            permissions=frozenset({
                ACTIVATE_PERMISSION,
                ROLLBACK_PERMISSION,
            }),
            expires_at=NOW + 300,
        )

        self.operator = Principal(
            subject="synthetic-endpoint-operator",
            **self.scope,
            permissions=frozenset(
                PERMISSIONS.values()
            ),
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
            self.approver
        )

        self.identities = SyntheticIdentityProvider(
            self.proof
        )

        self.now = NOW

        self.store = self.open_store(create=True)
        self.addCleanup(self.store.close)

        self.revision = self.store.record_configuration(
            self.configs
        )

        self.store.register_endpoint(
            self.record,
            "synthetic-registration",
            "Synthetic endpoint registration",
        )

    def open_store(self, create=False):
        return ConfigurationAuthorityStore(
            self.path,
            self.scope,
            principal_provider=self.principals,
            identity_provider=self.identities,
            create=create,
            clock=lambda: self.now,
        )

    def approve(self, revision=None):
        self.principals.principal = self.approver

        return self.store.approve_configuration(
            revision or self.revision,
            "synthetic-credential",
            "Synthetic configuration approval",
        )

    def activate(
        self,
        approval,
        generation=0,
        rollback=False,
    ):
        self.principals.principal = self.activator

        return self.store.activate_configuration(
            approval["revision"],
            approval["approval_id"],
            "synthetic-credential",
            "Synthetic configuration activation",
            generation,
            rollback=rollback,
        )

    def initial_activation(self):
        return self.activate(self.approve())

    def alternative_revision(self):
        configs = copy.deepcopy(self.configs)

        configs["assessment-policy.json"][
            "scheduling"
        ]["start_time"] = "03:00"

        return self.store.record_configuration(configs)

    def verify(self, generation=1):
        self.principals.principal = self.operator

        return self.store.authorize_active(
            self.record["endpoint_id"],
            "verify_identity",
            "synthetic-credential",
            "Synthetic identity verification",
            1,
            generation,
            evidence="synthetic-evidence",
        )

    def test_01_no_initial_active_configuration(self):
        with self.assertRaisesRegex(
            StateError,
            "No active configuration",
        ):
            self.store.get_active_configuration()

    def test_02_registration_does_not_activate(self):
        with self.assertRaises(StateError):
            self.store.get_active_configuration()

    def test_03_approval_does_not_activate(self):
        self.approve()

        with self.assertRaises(StateError):
            self.store.get_active_configuration()

    def test_04_initial_activation(self):
        result = self.initial_activation()

        self.assertEqual(result["generation"], 1)
        self.assertEqual(
            result["revision"],
            self.revision,
        )

    def test_05_active_snapshot(self):
        self.initial_activation()

        active = self.store.get_active_configuration()

        self.assertEqual(
            active["configuration"],
            self.configs,
        )

    def test_06_invalid_approval_credential(self):
        with self.assertRaisesRegex(
            StateError,
            "authentication failed",
        ):
            self.store.approve_configuration(
                self.revision,
                "invalid",
                "Synthetic test",
            )

    def test_07_approval_permission_required(self):
        self.principals.principal = self.activator

        with self.assertRaisesRegex(
            StateError,
            "permission missing",
        ):
            self.store.approve_configuration(
                self.revision,
                "synthetic-credential",
                "Synthetic test",
            )

    def test_08_activation_permission_required(self):
        approval = self.approve()

        with self.assertRaisesRegex(
            StateError,
            "permission missing",
        ):
            self.store.activate_configuration(
                self.revision,
                approval["approval_id"],
                "synthetic-credential",
                "Synthetic test",
                0,
            )

    def test_09_separation_of_duties(self):
        approval = self.approve()

        self.principals.principal = replace(
            self.approver,
            permissions=frozenset({
                ACTIVATE_PERMISSION,
            }),
        )

        with self.assertRaisesRegex(
            StateError,
            "separation of duties",
        ):
            self.store.activate_configuration(
                self.revision,
                approval["approval_id"],
                "synthetic-credential",
                "Synthetic test",
                0,
            )

    def test_10_unknown_approval(self):
        self.principals.principal = self.activator

        with self.assertRaisesRegex(
            StateError,
            "Matching configuration approval",
        ):
            self.store.activate_configuration(
                self.revision,
                str(uuid4()),
                "synthetic-credential",
                "Synthetic test",
                0,
            )

    def test_11_approval_revision_mismatch(self):
        approval = self.approve()
        revision = self.alternative_revision()

        self.principals.principal = self.activator

        with self.assertRaisesRegex(
            StateError,
            "Matching configuration approval",
        ):
            self.store.activate_configuration(
                revision,
                approval["approval_id"],
                "synthetic-credential",
                "Synthetic test",
                0,
            )

    def test_12_stale_generation(self):
        self.initial_activation()

        revision = self.alternative_revision()

        with self.assertRaises(RevisionConflict):
            self.activate(
                self.approve(revision),
                generation=0,
            )

    def test_13_configuration_update(self):
        self.initial_activation()

        revision = self.alternative_revision()

        result = self.activate(
            self.approve(revision),
            generation=1,
        )

        self.assertEqual(result["generation"], 2)
        self.assertEqual(
            result["previous_revision"],
            self.revision,
        )

    def test_14_history_retained(self):
        self.initial_activation()

        revision = self.alternative_revision()

        self.activate(
            self.approve(revision),
            generation=1,
        )

        history = (
            self.store.list_configuration_activations()
        )

        self.assertEqual(len(history), 2)
        self.assertEqual(
            history[0]["revision"],
            self.revision,
        )

    def test_15_explicit_rollback(self):
        self.initial_activation()

        revision = self.alternative_revision()

        self.activate(
            self.approve(revision),
            generation=1,
        )

        result = self.activate(
            self.approve(self.revision),
            generation=2,
            rollback=True,
        )

        self.assertEqual(result["generation"], 3)
        self.assertEqual(result["operation"], "rollback")
        self.assertEqual(result["revision"], self.revision)

    def test_16_implicit_rollback_rejected(self):
        self.initial_activation()

        revision = self.alternative_revision()

        self.activate(
            self.approve(revision),
            generation=1,
        )

        with self.assertRaisesRegex(
            StateError,
            "explicit rollback",
        ):
            self.activate(
                self.approve(self.revision),
                generation=2,
            )

    def test_17_consumed_approval_rejected(self):
        approval = self.approve()
        self.activate(approval)

        with self.assertRaisesRegex(
            StateError,
            "already consumed",
        ):
            self.activate(
                approval,
                generation=1,
            )

    def test_18_expired_principal(self):
        self.approver = replace(
            self.approver,
            expires_at=NOW,
        )

        with self.assertRaisesRegex(
            StateError,
            "principal expired",
        ):
            self.approve()

    def test_19_principal_scope_mismatch(self):
        self.approver = replace(
            self.approver,
            customer_id="another-organization",
        )

        with self.assertRaisesRegex(
            StateError,
            "scope mismatch",
        ):
            self.approve()

    def test_20_activation_failure_rollback(self):
        approval = self.approve()

        self.store.db.execute("""
            CREATE TRIGGER reject_active_pointer
            BEFORE UPDATE ON active_configuration
            BEGIN
                SELECT RAISE(ABORT, 'synthetic failure');
            END
        """)

        with self.assertRaises(sqlite3.IntegrityError):
            self.activate(approval)

        self.assertEqual(
            self.store.list_configuration_activations(),
            [],
        )

        with self.assertRaises(StateError):
            self.store.get_active_configuration()

        self.store.db.execute(
            "DROP TRIGGER reject_active_pointer"
        )

        self.assertEqual(
            self.activate(approval)["generation"],
            1,
        )

    def test_21_expiration_before_activation_commit(self):
        approval = self.approve()

        times = iter([NOW, NOW + 301])
        self.store._clock = lambda: next(times)

        with self.assertRaisesRegex(
            StateError,
            "expired before commit",
        ):
            self.activate(approval)

        self.assertEqual(
            self.store.list_configuration_activations(),
            [],
        )

    def test_22_active_pointer_tampering(self):
        self.initial_activation()

        revision = self.alternative_revision()

        self.store.db.execute(
            """
            UPDATE active_configuration
            SET revision = ?
            WHERE singleton = 1
            """,
            (revision,),
        )

        with self.assertRaisesRegex(
            StateError,
            "history mismatch",
        ):
            self.store.get_active_configuration()

    def test_23_active_snapshot_tampering(self):
        self.initial_activation()

        self.store.db.execute(
            """
            UPDATE configuration_revisions
            SET document = '{}'
            WHERE revision = ?
            """,
            (self.revision,),
        )

        with self.assertRaises(StateError):
            self.store.get_active_configuration()

    def test_24_authorization_without_active_policy(self):
        with self.assertRaisesRegex(
            StateError,
            "No active configuration",
        ):
            self.verify()

    def test_25_authorization_with_active_policy(self):
        self.initial_activation()

        result = self.verify()

        self.assertTrue(result["persisted"])
        self.assertEqual(
            result["configuration_generation"],
            1,
        )

        self.assertEqual(
            result["configuration_revision"],
            self.revision,
        )

    def test_26_stale_authorization_generation(self):
        self.initial_activation()

        revision = self.alternative_revision()

        self.activate(
            self.approve(revision),
            generation=1,
        )

        with self.assertRaises(RevisionConflict):
            self.verify(generation=1)

    def test_27_caller_selected_policy_rejected(self):
        self.initial_activation()

        with self.assertRaisesRegex(
            StateError,
            "Use authorize_active",
        ):
            self.store.authorize(
                self.record["endpoint_id"],
                "verify_identity",
                "synthetic-credential",
                "Synthetic test",
                1,
                self.revision,
                evidence="synthetic-evidence",
            )

    def test_28_parent_historical_policy_rejected(self):
        self.initial_activation()

        revision = self.alternative_revision()

        self.activate(
            self.approve(revision),
            generation=1,
        )

        self.principals.principal = self.operator

        with self.assertRaisesRegex(
            StateError,
            "not active",
        ):
            AuthorizationStateStore.authorize(
                self.store,
                self.record["endpoint_id"],
                "verify_identity",
                "synthetic-credential",
                "Synthetic test",
                1,
                self.revision,
                evidence="synthetic-evidence",
            )

    def test_29_persistence_after_reopen(self):
        self.initial_activation()

        previous = self.store.get_active_configuration()

        self.store.close()

        with self.open_store() as reopened:
            self.assertEqual(
                reopened.get_active_configuration(),
                previous,
            )

    def test_30_independent_connection_conflict(self):
        approval = self.approve()

        with self.open_store() as second:

            self.activate(approval)

            with self.assertRaises(RevisionConflict):
                second.activate_configuration(
                    self.revision,
                    approval["approval_id"],
                    "synthetic-credential",
                    "Synthetic test",
                    0,
                )

    def test_31_legacy_schema_rejected(self):
        legacy = Path(self.temp.name) / "legacy.sqlite3"

        with AuthorizationStateStore(
            legacy,
            self.scope,
            principal_provider=self.principals,
            identity_provider=self.identities,
            create=True,
        ):
            pass

        with self.assertRaisesRegex(
            StateError,
            "Unsupported configuration authority schema",
        ):
            ConfigurationAuthorityStore(
                legacy,
                self.scope,
                principal_provider=self.principals,
                identity_provider=self.identities,
            )

    def test_32_no_execution_authorization(self):
        result = self.initial_activation()

        self.assertFalse(
            result["assessment_execution_authorized"]
        )

        self.assertFalse(
            result["operational_policy_authorized"]
        )

    def test_33_outer_authorization_rollback(self):
        self.initial_activation()

        previous = self.store.get_endpoint(
            self.record["endpoint_id"]
        )

        times = iter([
            NOW,
            NOW,
            NOW,
            NOW + 61,
        ])

        self.store._clock = lambda: next(times)

        with self.assertRaisesRegex(
            StateError,
            "expired before outer commit",
        ):
            self.verify()

        self.assertEqual(
            self.store.get_endpoint(
                self.record["endpoint_id"]
            ),
            previous,
        )

        self.assertEqual(
            self.store.list_decisions(
                self.record["endpoint_id"]
            ),
            [],
        )

    def test_34_boolean_generation_rejected(self):
        approval = self.approve()

        with self.assertRaisesRegex(
            StateError,
            "Invalid expected configuration generation",
        ):
            self.activate(
                approval,
                generation=False,
            )

    def test_35_rollback_permission_required(self):
        self.initial_activation()

        revision = self.alternative_revision()

        self.activate(
            self.approve(revision),
            generation=1,
        )

        self.activator = replace(
            self.activator,
            permissions=frozenset({
                ACTIVATE_PERMISSION,
            }),
        )

        with self.assertRaisesRegex(
            StateError,
            "permission missing",
        ):
            self.activate(
                self.approve(self.revision),
                generation=2,
                rollback=True,
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
