"""Integrated multi-endpoint workflow regression tests."""

import copy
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

from configuration_authority import (
    ConfigurationAuthorityStore,
    APPROVE_PERMISSION,
    ACTIVATE_PERMISSION,
    ROLLBACK_PERMISSION,
)

from assessment_planner import (
    AssessmentPlanner,
    PlanningError,
)

from state import (
    StateError,
    RevisionConflict,
    digest,
)

from test_authorization import (
    SyntheticPrincipalProvider,
    SyntheticIdentityProvider,
)


NOW = 1800000000


class AssessmentPlannerTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.baseline, _, _ = load_configuration(
            ROOT / "config"
        )

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.configs = copy.deepcopy(self.baseline)

        self.configs["enrollment-policy.json"][
            "networks"
        ]["approved"] = ["10.50.0.0/16"]

        self.scope = self.configs[
            "organization.json"
        ]["organization"]

        self.now = NOW

        self.approver = Principal(
            subject="synthetic-policy-approver",
            **self.scope,
            permissions=frozenset({
                APPROVE_PERMISSION,
            }),
            expires_at=NOW + 600,
        )

        self.activator = Principal(
            subject="synthetic-policy-activator",
            **self.scope,
            permissions=frozenset({
                ACTIVATE_PERMISSION,
                ROLLBACK_PERMISSION,
            }),
            expires_at=NOW + 600,
        )

        self.operator = Principal(
            subject="synthetic-endpoint-operator",
            **self.scope,
            permissions=frozenset(
                PERMISSIONS.values()
            ),
            expires_at=NOW + 600,
        )

        self.principals = SyntheticPrincipalProvider(
            self.approver
        )

        initial_evidence = IdentityEvidence(
            evidence_id=str(uuid4()),
            endpoint_id=str(uuid4()),
            **self.scope,
            address="10.50.1.1",
            operating_system="windows",
            observed_at=NOW - 5,
            expires_at=NOW + 60,
        )

        self.identities = SyntheticIdentityProvider(
            initial_evidence
        )

        self.store = ConfigurationAuthorityStore(
            Path(self.temp.name) / "state.sqlite3",
            self.scope,
            principal_provider=self.principals,
            identity_provider=self.identities,
            create=True,
            clock=lambda: self.now,
        )

        self.addCleanup(self.store.close)

        self.generation = 0

        self.planner = AssessmentPlanner(
            self.store,
            clock=lambda: self.now,
        )

    def activate(self, configs=None, rollback=False):
        configs = (
            self.configs
            if configs is None
            else configs
        )

        revision = self.store.record_configuration(
            configs
        )

        self.principals.principal = self.approver

        approval = self.store.approve_configuration(
            revision,
            "synthetic-credential",
            "Synthetic configuration approval",
        )

        self.principals.principal = self.activator

        active = self.store.activate_configuration(
            revision,
            approval["approval_id"],
            "synthetic-credential",
            "Synthetic configuration activation",
            self.generation,
            rollback=rollback,
        )

        self.generation = active["generation"]

        return active

    def observation(
        self,
        index=1,
        operating_system="windows",
        endpoint_id=None,
    ):
        return {
            "endpoint_id": endpoint_id or str(uuid4()),
            **self.scope,
            "hostname": f"synthetic-endpoint-{index}",
            "address": f"10.50.1.{index}",
            "operating_system": operating_system,
            "identity_value": 1,
            "sample_timestamp": NOW - 5,
            "collection_timestamp": NOW - 10,
            "collection_sample_timestamp": NOW - 5,
        }

    def register(self, observation):
        record = {
            "endpoint_id": observation["endpoint_id"],
            **self.scope,
            "approved_address": observation["address"],
            "operating_system": observation[
                "operating_system"
            ],
            "identity_verified": False,
            "authorization": "pending",
        }

        self.store.register_endpoint(
            record,
            "synthetic-registration",
            "Synthetic endpoint registration",
        )

    def transition(
        self,
        observation,
        operation,
        **kwargs,
    ):
        endpoint_id = observation["endpoint_id"]

        current = self.store.get_endpoint(
            endpoint_id
        )

        self.principals.principal = self.operator

        self.identities.evidence = IdentityEvidence(
            evidence_id=str(uuid4()),
            endpoint_id=endpoint_id,
            **self.scope,
            address=observation["address"],
            operating_system=observation[
                "operating_system"
            ],
            observed_at=self.now - 5,
            expires_at=self.now + 60,
        )

        options = {}

        if operation in {
            "verify_identity",
            "approve",
        }:
            options["evidence"] = "synthetic-evidence"

        options.update(kwargs)

        return self.store.authorize_active(
            endpoint_id,
            operation,
            "synthetic-credential",
            "Synthetic endpoint authorization",
            current["revision"],
            self.generation,
            **options,
        )

    def approved(
        self,
        index=1,
        operating_system="windows",
    ):
        observation = self.observation(
            index,
            operating_system,
        )

        self.register(observation)

        self.transition(
            observation,
            "verify_identity",
        )

        self.transition(
            observation,
            "approve",
        )

        return observation

    def build(self, observations):
        return self.planner.build_plan(
            observations,
            self.generation,
        )

    def test_01_no_active_configuration(self):
        with self.assertRaises(StateError):
            self.planner.build_plan([], 1)

    def test_02_empty_inventory(self):
        self.activate()

        plan = self.build([])

        self.assertEqual(plan["observed_count"], 0)
        self.assertEqual(plan["eligible_count"], 0)

    def test_03_unavailable_inventory(self):
        self.activate()

        with self.assertRaises(PlanningError):
            self.build(None)

    def test_04_windows_candidate(self):
        self.activate()

        plan = self.build([self.approved()])

        self.assertEqual(plan["eligible_count"], 1)

    def test_05_linux_candidate(self):
        self.activate()

        observation = self.approved(1, "linux")

        plan = self.build([observation])

        self.assertEqual(plan["eligible_count"], 1)

    def test_06_mixed_os_100_endpoints(self):
        self.activate()

        observations = [
            self.approved(
                index,
                "windows" if index % 2 else "linux",
            )
            for index in range(1, 101)
        ]

        plan = self.build(observations)

        self.assertEqual(plan["eligible_count"], 100)
        self.assertEqual(plan["withheld_count"], 0)

        self.assertEqual(
            sum(
                item["operating_system"] == "windows"
                for item in plan["candidates"]
            ),
            50,
        )

        self.assertEqual(
            sum(
                item["operating_system"] == "linux"
                for item in plan["candidates"]
            ),
            50,
        )

        self.assertTrue(
            self.planner.validate_plan(
                plan,
                observations,
            )["valid"]
        )

    def test_07_unknown_endpoint(self):
        self.activate()

        plan = self.build([self.observation()])

        self.assertEqual(plan["eligible_count"], 0)
        self.assertEqual(plan["withheld_count"], 1)

    def test_08_pending_endpoint(self):
        self.activate()

        observation = self.observation()
        self.register(observation)

        plan = self.build([observation])

        self.assertEqual(plan["eligible_count"], 0)

    def test_09_verified_pending_endpoint(self):
        self.activate()

        observation = self.observation()
        self.register(observation)

        self.transition(
            observation,
            "verify_identity",
        )

        plan = self.build([observation])

        self.assertEqual(plan["eligible_count"], 0)

    def test_10_denied_endpoint(self):
        self.activate()

        observation = self.observation()
        self.register(observation)

        self.transition(observation, "deny")

        plan = self.build([observation])

        self.assertEqual(plan["eligible_count"], 0)

    def test_11_revoked_endpoint(self):
        self.activate()

        observation = self.approved()

        self.transition(observation, "revoke")

        plan = self.build([observation])

        self.assertEqual(plan["eligible_count"], 0)

    def test_12_stale_endpoint(self):
        self.activate()

        observation = self.approved()

        observation["sample_timestamp"] = NOW - 1000

        plan = self.build([observation])

        self.assertEqual(plan["eligible_count"], 0)

    def test_13_duplicate_identity(self):
        self.activate()

        observation = self.approved()

        duplicate = dict(observation)

        plan = self.build([
            observation,
            duplicate,
        ])

        self.assertEqual(plan["eligible_count"], 0)
        self.assertEqual(plan["withheld_count"], 2)

    def test_14_duplicate_address(self):
        self.activate()

        first = self.approved(1)
        second = self.approved(2, "linux")

        second["address"] = first["address"]

        plan = self.build([first, second])

        self.assertEqual(plan["eligible_count"], 0)

    def test_15_changed_address(self):
        self.activate()

        observation = self.approved()

        observation["address"] = "10.50.2.10"

        plan = self.build([observation])

        self.assertEqual(plan["eligible_count"], 0)

    def test_16_changed_operating_system(self):
        self.activate()

        observation = self.approved()

        observation["operating_system"] = "linux"

        plan = self.build([observation])

        self.assertEqual(plan["eligible_count"], 0)

    def test_17_hostname_change(self):
        self.activate()

        observation = self.approved()

        observation["hostname"] = "renamed-endpoint"

        plan = self.build([observation])

        self.assertEqual(plan["eligible_count"], 1)

    def test_18_removed_network(self):
        self.activate()

        observation = self.approved()

        configs = copy.deepcopy(self.configs)

        configs["enrollment-policy.json"][
            "networks"
        ]["approved"] = ["10.60.0.0/16"]

        self.activate(configs)

        plan = self.build([observation])

        self.assertEqual(plan["eligible_count"], 0)

    def test_19_removed_operating_system(self):
        self.activate()

        observation = self.approved(1, "linux")

        configs = copy.deepcopy(self.configs)

        configs["enrollment-policy.json"][
            "discovery"
        ]["supported_operating_systems"] = [
            "windows"
        ]

        for profile in configs[
            "scan-profiles.json"
        ]["profiles"]:
            profile["supported_operating_systems"] = [
                "windows"
            ]

        self.activate(configs)

        plan = self.build([observation])

        self.assertEqual(plan["eligible_count"], 0)

    def test_20_additional_operating_system(self):
        configs = copy.deepcopy(self.configs)

        configs["enrollment-policy.json"][
            "discovery"
        ]["supported_operating_systems"].append(
            "freebsd"
        )

        for profile in configs[
            "scan-profiles.json"
        ]["profiles"]:
            profile[
                "supported_operating_systems"
            ].append("freebsd")

        self.activate(configs)

        observation = self.approved(
            1,
            "freebsd",
        )

        plan = self.build([observation])

        self.assertEqual(plan["eligible_count"], 1)

    def test_21_profile_override(self):
        configs = copy.deepcopy(self.configs)

        profile = copy.deepcopy(
            configs["scan-profiles.json"][
                "profiles"
            ][0]
        )

        profile["profile_id"] = "alternate-profile"
        profile["supported_operating_systems"] = [
            "linux"
        ]

        configs["scan-profiles.json"][
            "profiles"
        ].append(profile)

        configs["assessment-policy.json"][
            "profile_selection"
        ]["operating_system_overrides"] = {
            "linux": "alternate-profile",
        }

        self.activate(configs)

        observation = self.approved(1, "linux")

        plan = self.build([observation])

        self.assertEqual(
            plan["candidates"][0]["profile_id"],
            "alternate-profile",
        )

    def test_22_fault_isolation(self):
        self.activate()

        first = self.approved(1)
        second = self.approved(2, "linux")

        second["sample_timestamp"] = NOW - 1000

        plan = self.build([first, second])

        self.assertEqual(plan["eligible_count"], 1)
        self.assertEqual(plan["withheld_count"], 1)

    def test_23_stale_generation(self):
        self.activate()

        with self.assertRaises(RevisionConflict):
            self.planner.build_plan([], 2)

    def test_24_plan_validation(self):
        self.activate()

        observations = [self.approved()]

        plan = self.build(observations)

        result = self.planner.validate_plan(
            plan,
            observations,
        )

        self.assertTrue(result["valid"])

    def test_25_policy_change_invalidates_plan(self):
        self.activate()

        observations = [self.approved()]
        plan = self.build(observations)

        configs = copy.deepcopy(self.configs)

        configs["assessment-policy.json"][
            "scheduling"
        ]["start_time"] = "03:00"

        self.activate(configs)

        with self.assertRaises(RevisionConflict):
            self.planner.validate_plan(
                plan,
                observations,
            )

    def test_26_revocation_invalidates_plan(self):
        self.activate()

        observation = self.approved()
        observations = [observation]

        plan = self.build(observations)

        self.transition(observation, "revoke")

        with self.assertRaises(RevisionConflict):
            self.planner.validate_plan(
                plan,
                observations,
            )

    def test_27_registry_addition_invalidates_plan(self):
        self.activate()

        observations = [self.approved()]
        plan = self.build(observations)

        self.register(self.observation(2, "linux"))

        with self.assertRaises(RevisionConflict):
            self.planner.validate_plan(
                plan,
                observations,
            )

    def test_28_expired_plan(self):
        self.activate()

        observations = [self.approved()]
        plan = self.build(observations)

        self.now = plan["valid_until"]

        with self.assertRaisesRegex(
            StateError,
            "plan expired",
        ):
            self.planner.validate_plan(
                plan,
                observations,
            )

    def test_29_inventory_change_invalidates_plan(self):
        self.activate()

        observations = [self.approved()]
        plan = self.build(observations)

        observations[0]["hostname"] = "changed"

        with self.assertRaisesRegex(
            StateError,
            "Inventory snapshot mismatch",
        ):
            self.planner.validate_plan(
                plan,
                observations,
            )

    def test_30_plan_tampering(self):
        self.activate()

        observations = [self.approved()]
        plan = self.build(observations)

        plan["eligible_count"] = 100

        with self.assertRaisesRegex(
            StateError,
            "integrity failure",
        ):
            self.planner.validate_plan(
                plan,
                observations,
            )

    def test_31_rehashed_candidate_tampering(self):
        self.activate()

        observations = [self.approved()]
        plan = self.build(observations)

        plan["candidates"][0]["address"] = (
            "10.50.9.99"
        )

        plan.pop("plan_digest")
        plan["plan_digest"] = digest(plan)

        with self.assertRaisesRegex(
            StateError,
            "eligibility changed",
        ):
            self.planner.validate_plan(
                plan,
                observations,
            )

    def test_32_no_registry_mutation(self):
        self.activate()

        observations = [self.approved()]

        previous = self.store.list_registry()

        self.build(observations)
        self.build(observations)

        self.assertEqual(
            self.store.list_registry(),
            previous,
        )

    def test_33_no_execution_authorization(self):
        self.activate()

        plan = self.build([self.approved()])

        self.assertFalse(
            plan["provisioning_authorized"]
        )

        self.assertFalse(
            plan["assessment_execution_authorized"]
        )

        self.assertFalse(
            plan["operational_policy_authorized"]
        )

    def test_34_discovery_only_policy(self):
        self.activate()

        observation = self.approved()

        configs = copy.deepcopy(self.configs)

        configs["enrollment-policy.json"][
            "authorization"
        ]["mode"] = "discovery_only"

        self.activate(configs)

        plan = self.build([observation])

        self.assertEqual(plan["eligible_count"], 0)

    def test_35_scope_mismatch(self):
        self.activate()

        observation = self.approved()

        observation["customer_id"] = (
            "different-organization"
        )

        plan = self.build([observation])

        self.assertEqual(plan["eligible_count"], 0)

    def test_36_malformed_endpoint_isolated(self):
        self.activate()

        observations = [
            self.approved(),
            {"invalid": "observation"},
        ]

        plan = self.build(observations)

        self.assertEqual(plan["eligible_count"], 1)
        self.assertEqual(plan["withheld_count"], 1)

    def test_37_policy_rollback_invalidates_plan(self):
        self.activate()

        observations = [self.approved()]
        plan = self.build(observations)

        configs = copy.deepcopy(self.configs)

        configs["assessment-policy.json"][
            "scheduling"
        ]["start_time"] = "03:00"

        self.activate(configs)

        self.activate(
            self.configs,
            rollback=True,
        )

        with self.assertRaises(RevisionConflict):
            self.planner.validate_plan(
                plan,
                observations,
            )

    def test_38_endpoint_revision_binding(self):
        self.activate()

        observation = self.approved()

        plan = self.build([observation])

        current = self.store.get_endpoint(
            observation["endpoint_id"]
        )

        self.assertEqual(
            plan["candidates"][0]["endpoint_revision"],
            current["revision"],
        )

    def test_39_profile_digest_binding(self):
        self.activate()

        plan = self.build([self.approved()])

        candidate = plan["candidates"][0]

        self.assertEqual(
            candidate["profile_digest"],
            digest(candidate["profile"]),
        )

    def test_40_rehashed_authorization_rejected(self):
        self.activate()

        observations = [self.approved()]
        plan = self.build(observations)

        plan["assessment_execution_authorized"] = True

        plan.pop("plan_digest")
        plan["plan_digest"] = digest(plan)

        with self.assertRaisesRegex(
            StateError,
            "Unexpected operational authorization",
        ):
            self.planner.validate_plan(
                plan,
                observations,
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
