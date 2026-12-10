"""Synthetic reconciliation tests using the real planner."""

import copy
import sys
import unittest

from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from greenbone_reconciliation import (
    GreenboneReconciler,
    ReconciliationError,
)

from state import StateError, RevisionConflict, digest

import test_assessment_planner as planner_tests


NOW = planner_tests.NOW


class ReconciliationTests(unittest.TestCase):

    def setUp(self):

        self.fixture = (
            planner_tests.AssessmentPlannerTests(
                "test_24_plan_validation"
            )
        )

        self.addCleanup(
            self.fixture.doCleanups
        )

        self.fixture.setUp()
        self.fixture.activate()

        self.observations = [
            self.fixture.approved(1, "windows"),
            self.fixture.approved(2, "linux"),
        ]

        self.plan = self.fixture.build(
            self.observations
        )

        self.profile = self.plan["candidates"][0][
            "profile"
        ]

        self.scanner_id = str(uuid4())
        self.config_id = str(uuid4())
        self.port_list_id = str(uuid4())

        self.inventory = {
            "schema_version": 1,
            "observed_at": NOW - 5,
            "complete": True,
            "global_visibility": True,
            "scanners": [{
                "id": self.scanner_id,
                "name": self.profile["scanner"]["name"],
            }],
            "scan_configurations": [{
                "id": self.config_id,
                "name": self.profile[
                    "scan_configuration"
                ]["name"],
            }],
            "port_lists": [{
                "id": self.port_list_id,
                "name": self.profile["target"]["port_list"],
            }],
            "targets": [],
            "tasks": [],
        }

        self.bindings = []

        self.reconciler = GreenboneReconciler(
            self.fixture.planner,
            max_inventory_age_seconds=60,
            clock=lambda: self.fixture.now,
        )

    def reconcile(self):
        return self.reconciler.reconcile(
            self.plan,
            self.observations,
            self.inventory,
            self.bindings,
        )

    def candidate(self, index=0):
        return self.plan["candidates"][index]

    def decision(self, index=0):
        endpoint_id = self.candidate(index)[
            "endpoint_id"
        ]

        return next(
            item
            for item in self.reconcile()["decisions"]
            if item["endpoint_id"] == endpoint_id
        )

    def target(self, index=0, hosts=None):
        candidate = self.candidate(index)

        target = {
            "id": str(uuid4()),
            "name": "synthetic-target-" + str(uuid4()),
            "hosts": (
                [candidate["address"]]
                if hosts is None
                else hosts
            ),
            "excluded_hosts": [],
            "port_list_id": self.port_list_id,
            "alive_test": self.profile[
                "target"
            ]["alive_test"],
            "credential_ids": [],
            "trashed": False,
        }

        self.inventory["targets"].append(target)

        return target

    def task(self, target):
        task = {
            "id": str(uuid4()),
            "name": "synthetic-task-" + str(uuid4()),
            "target_id": target["id"],
            "scanner_id": self.scanner_id,
            "scan_configuration_id": self.config_id,
            "schedule_id": None,
            "status": "done",
            "trashed": False,
        }

        self.inventory["tasks"].append(task)

        return task

    def bind(self, index=0, with_task=True):
        candidate = self.candidate(index)
        target = self.target(index)

        task = (
            self.task(target)
            if with_task
            else None
        )

        binding = {
            "endpoint_id": candidate["endpoint_id"],
            "endpoint_revision": candidate[
                "endpoint_revision"
            ],
            "profile_digest": candidate["profile_digest"],
            "target_id": target["id"],
            "task_id": task["id"] if task else None,
            "revision": 1,
        }

        self.bindings.append(binding)

        return target, task, binding

    def test_01_missing_resources(self):
        result = self.reconcile()

        self.assertEqual(
            result["status_counts"],
            {"CREATE_TARGET_AND_TASK": 2},
        )

    def test_02_mixed_os_reuse(self):
        self.bind(0)
        self.bind(1)

        self.assertEqual(
            self.reconcile()["status_counts"],
            {"REUSE_TARGET_AND_TASK": 2},
        )

    def test_03_create_missing_task(self):
        self.bind(with_task=False)

        self.assertEqual(
            self.decision()["status"],
            "CREATE_TASK",
        )

    def test_04_unmanaged_target_conflict(self):
        self.target()

        self.assertEqual(
            self.decision()["status"],
            "WITHHELD",
        )

    def test_05_independent_endpoint_continues(self):
        self.target(0)

        self.assertEqual(
            self.decision(1)["status"],
            "CREATE_TARGET_AND_TASK",
        )

    def test_06_cidr_overlap(self):
        self.target(
            hosts=["10.50.0.0/16"]
        )

        self.assertEqual(
            self.reconcile()["status_counts"],
            {"WITHHELD": 2},
        )

    def test_07_range_overlap(self):
        self.target(
            hosts=["10.50.1.1-10.50.1.10"]
        )

        self.assertEqual(
            self.reconcile()["status_counts"],
            {"WITHHELD": 2},
        )

    def test_08_unrelated_target(self):
        self.target(
            hosts=["10.60.1.10"]
        )

        self.assertEqual(
            self.reconcile()["status_counts"],
            {"CREATE_TARGET_AND_TASK": 2},
        )

    def test_09_unresolved_target_scope(self):
        self.target(
            hosts=["unresolved.example"]
        )

        with self.assertRaisesRegex(
            ReconciliationError,
            "Unresolved",
        ):
            self.reconcile()

    def test_10_missing_scanner(self):
        self.inventory["scanners"] = []

        self.assertEqual(
            self.decision()["status"],
            "WITHHELD",
        )

    def test_11_ambiguous_scanner(self):
        duplicate = dict(
            self.inventory["scanners"][0]
        )

        duplicate["id"] = str(uuid4())

        self.inventory["scanners"].append(
            duplicate
        )

        self.assertIn(
            "ambiguous scanner",
            self.decision()["reason"],
        )

    def test_12_missing_scan_configuration(self):
        self.inventory["scan_configurations"] = []

        self.assertEqual(
            self.decision()["status"],
            "WITHHELD",
        )

    def test_13_missing_port_list(self):
        self.inventory["port_lists"] = []

        self.assertEqual(
            self.decision()["status"],
            "WITHHELD",
        )

    def test_14_bound_target_missing(self):
        self.bind(with_task=False)
        self.inventory["targets"] = []

        self.assertIn(
            "Bound target missing",
            self.decision()["reason"],
        )

    def test_15_bound_target_trashed(self):
        target, _, _ = self.bind(
            with_task=False
        )

        target["trashed"] = True

        self.assertEqual(
            self.decision()["status"],
            "WITHHELD",
        )

    def test_16_bound_target_scope_changed(self):
        target, _, _ = self.bind()

        target["hosts"] = ["10.50.9.9"]

        self.assertIn(
            "scope mismatch",
            self.decision()["reason"],
        )

    def test_17_excluded_hosts(self):
        target, _, _ = self.bind()

        target["excluded_hosts"] = [
            self.candidate()["address"]
        ]

        self.assertEqual(
            self.decision()["status"],
            "WITHHELD",
        )

    def test_18_unexpected_credentials(self):
        target, _, _ = self.bind()

        target["credential_ids"] = [
            str(uuid4())
        ]

        self.assertEqual(
            self.decision()["status"],
            "WITHHELD",
        )

    def test_19_alive_test_mismatch(self):
        target, _, _ = self.bind()

        target["alive_test"] = "Different alive test"

        self.assertEqual(
            self.decision()["status"],
            "WITHHELD",
        )

    def test_20_port_list_mismatch(self):
        target, _, _ = self.bind()

        alternate = str(uuid4())

        self.inventory["port_lists"].append({
            "id": alternate,
            "name": "Alternate port list",
        })

        target["port_list_id"] = alternate

        self.assertEqual(
            self.decision()["status"],
            "WITHHELD",
        )

    def test_21_bound_task_missing(self):
        self.bind()

        self.inventory["tasks"] = []

        self.assertIn(
            "Bound task missing",
            self.decision()["reason"],
        )

    def test_22_native_schedule(self):
        _, task, _ = self.bind()

        task["schedule_id"] = str(uuid4())

        self.assertIn(
            "Native task schedule",
            self.decision()["reason"],
        )

    def test_23_active_assessment(self):
        _, task, _ = self.bind()

        task["status"] = "running"

        result = self.reconcile()

        self.assertEqual(
            result["active_task_count"],
            1,
        )

        self.assertEqual(
            self.decision()["status"],
            "ASSESSMENT_ACTIVE",
        )

    def test_24_requested_assessment(self):
        _, task, _ = self.bind()

        task["status"] = "requested"

        self.assertEqual(
            self.decision()["status"],
            "ASSESSMENT_ACTIVE",
        )

    def test_25_unknown_task_state(self):
        _, task, _ = self.bind()

        task["status"] = "unknown-state"

        with self.assertRaisesRegex(
            ReconciliationError,
            "Unknown task status",
        ):
            self.reconcile()

    def test_26_unbound_existing_task(self):
        target, _, _ = self.bind(
            with_task=False
        )

        self.task(target)

        self.assertIn(
            "Unbound task",
            self.decision()["reason"],
        )

    def test_27_independent_task_conflict(self):
        target, _, _ = self.bind()

        self.task(target)

        self.assertIn(
            "Independent task",
            self.decision()["reason"],
        )

    def test_28_independent_target_conflict(self):
        self.bind()
        self.target()

        self.assertIn(
            "Independent target",
            self.decision()["reason"],
        )

    def test_29_stale_binding_revision(self):
        _, _, binding = self.bind()

        binding["endpoint_revision"] += 1

        self.assertIn(
            "requires revalidation",
            self.decision()["reason"],
        )

    def test_30_profile_binding_changed(self):
        _, _, binding = self.bind()

        binding["profile_digest"] = "a" * 64

        self.assertIn(
            "Profile binding requires revalidation",
            self.decision()["reason"],
        )

    def test_31_duplicate_target_ownership(self):
        _, _, first = self.bind(0)
        _, _, second = self.bind(1)

        second["target_id"] = first["target_id"]

        with self.assertRaisesRegex(
            ReconciliationError,
            "Conflicting target ownership",
        ):
            self.reconcile()

    def test_32_duplicate_task_ownership(self):
        _, _, first = self.bind(0)
        _, _, second = self.bind(1)

        second["task_id"] = first["task_id"]

        with self.assertRaisesRegex(
            ReconciliationError,
            "Conflicting task ownership",
        ):
            self.reconcile()

    def test_33_duplicate_endpoint_binding(self):
        _, _, binding = self.bind()

        self.bindings.append(
            copy.deepcopy(binding)
        )

        with self.assertRaisesRegex(
            ReconciliationError,
            "Duplicate endpoint binding",
        ):
            self.reconcile()

    def test_34_incomplete_inventory(self):
        self.inventory["complete"] = False

        with self.assertRaisesRegex(
            ReconciliationError,
            "Global inventory visibility",
        ):
            self.reconcile()

    def test_35_unverified_global_visibility(self):
        self.inventory["global_visibility"] = False

        with self.assertRaises(ReconciliationError):
            self.reconcile()

    def test_36_stale_inventory(self):
        self.inventory["observed_at"] = NOW - 60

        with self.assertRaisesRegex(
            ReconciliationError,
            "inventory expired",
        ):
            self.reconcile()

    def test_37_future_inventory(self):
        self.inventory["observed_at"] = NOW + 1

        with self.assertRaises(ReconciliationError):
            self.reconcile()

    def test_38_duplicate_resource_id(self):
        self.inventory["scanners"].append(
            copy.deepcopy(
                self.inventory["scanners"][0]
            )
        )

        with self.assertRaisesRegex(
            ReconciliationError,
            "Duplicate",
        ):
            self.reconcile()

    def test_39_invalid_task_reference(self):
        _, task, _ = self.bind()

        task["target_id"] = str(uuid4())

        with self.assertRaisesRegex(
            ReconciliationError,
            "Task target missing",
        ):
            self.reconcile()

    def test_40_policy_change_invalidates_plan(self):
        configs = copy.deepcopy(
            self.fixture.configs
        )

        configs["assessment-policy.json"][
            "scheduling"
        ]["start_time"] = "03:00"

        self.fixture.activate(configs)

        with self.assertRaises(RevisionConflict):
            self.reconcile()

    def test_41_revocation_invalidates_plan(self):
        self.fixture.transition(
            self.observations[0],
            "revoke",
        )

        with self.assertRaises(RevisionConflict):
            self.reconcile()

    def test_42_manipulated_plan(self):
        self.plan["candidates"][0]["address"] = (
            "10.50.9.9"
        )

        with self.assertRaises(StateError):
            self.reconcile()

    def test_43_no_input_mutation(self):
        self.bind()

        before = copy.deepcopy((
            self.plan,
            self.observations,
            self.inventory,
            self.bindings,
        ))

        self.reconcile()

        self.assertEqual(
            before,
            (
                self.plan,
                self.observations,
                self.inventory,
                self.bindings,
            ),
        )

    def test_44_no_operational_authorization(self):
        result = self.reconcile()

        for field in (
            "resources_modified",
            "bindings_modified",
            "provisioning_authorized",
            "assessment_execution_authorized",
        ):
            self.assertIs(result[field], False)

    def test_45_reconciliation_digest(self):
        result = self.reconcile()

        supplied = result.pop(
            "reconciliation_digest"
        )

        self.assertEqual(
            supplied,
            digest(result),
        )

    def test_46_inventory_digest_binding(self):
        result = self.reconcile()

        self.assertEqual(
            result["inventory_digest"],
            digest(self.inventory),
        )

    def test_47_binding_digest(self):
        self.bind()

        result = self.reconcile()

        self.assertEqual(
            result["bindings_digest"],
            digest(self.bindings),
        )

    def test_48_inventory_freshness_bound(self):
        result = self.reconcile()

        self.assertEqual(
            result["valid_until"],
            NOW + 55,
        )

    def test_49_trash_not_adopted(self):
        target = self.target()

        target["trashed"] = True

        self.assertEqual(
            self.decision()["status"],
            "CREATE_TARGET_AND_TASK",
        )

    def test_50_mixed_inventory_100_endpoints(self):

        for index in range(3, 101):

            self.observations.append(
                self.fixture.approved(
                    index,
                    "windows" if index % 2 else "linux",
                )
            )

        self.plan = self.fixture.build(
            self.observations
        )

        for index in range(50):
            self.bind(index)

        result = self.reconcile()

        self.assertEqual(
            result["candidate_count"],
            100,
        )

        self.assertEqual(
            result["status_counts"],
            {
                "REUSE_TARGET_AND_TASK": 50,
                "CREATE_TARGET_AND_TASK": 50,
            },
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
