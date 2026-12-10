"""Integration tests using the existing planner fixture and temporary stores."""
import sys
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'src'))
import test_greenbone_reconciliation as fixtures
import test_assessment_planner as planner_tests
from provisioning_state import ProvisioningStore
from provisioning_coordinator import ProvisioningCoordinator
from adapters.greenbone.simulated import SimulatedGreenbone
from state import StateError


class CoordinatorTests(unittest.TestCase):
    def setUp(self):
        planner_tests.AssessmentPlannerTests.setUpClass()
        self.f = fixtures.ReconciliationTests('test_01_missing_resources')
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.p = self.f.fixture
        self.j = ProvisioningStore(Path(self.p.temp.name) / 'provisioning.sqlite3', self.p.scope, create=True, clock=lambda: self.p.now)
        self.addCleanup(self.j.close)
        self.a = SimulatedGreenbone(self.f.inventory, lambda: self.p.now)
        self.c = ProvisioningCoordinator(self.p.planner, self.f.reconciler, self.j, self.a, clock=lambda: self.p.now, max_inventory_age_seconds=60)

    def enable(self):
        self.p.configs['assessment-policy.json']['provisioning'].update(enabled=True, automatic_targets=True, automatic_tasks=True)
        self.p.activate()

    def run_batch(self, provider=None):
        return self.c.run(provider or (lambda: self.f.observations), self.p.generation)

    def test_disabled(self):
        self.run_batch()
        self.assertEqual(self.a.calls, [])

    def test_mixed_and_repeat(self):
        self.enable()
        result = self.run_batch()
        self.assertFalse(result['provisioning_authorized'])
        self.assertEqual(len(self.a.calls), 4)
        self.assertEqual(len(self.j.bindings()), 2)
        self.assertTrue(all(b['task_id'] for b in self.j.bindings()))
        self.run_batch()
        self.assertEqual(len(self.a.calls), 4)

    def test_lost_response(self):
        self.enable()
        self.a.failure = 'lost'
        self.run_batch()
        self.assertEqual(len(self.a.calls), 3)
        self.assertEqual(len(self.j.unresolved_operations()), 1)
        self.run_batch()
        self.assertEqual(len(self.a.calls), 3)

    def test_mismatch(self):
        self.enable()
        self.a.failure = 'mismatch'
        self.run_batch()
        self.assertEqual(len(self.j.bindings()), 1)
        self.assertEqual(len(self.j.unresolved_operations()), 1)

    def test_global_visibility(self):
        self.enable()
        self.a._inventory['global_visibility'] = False
        with self.assertRaises(StateError):
            self.run_batch()
        self.assertEqual(self.a.calls, [])

    def test_revocation_after_target(self):
        self.enable()
        revoked = set()
        def provider():
            if self.a.calls and not revoked:
                # Identify the endpoint using the persistent target binding.
                binding = self.j.bindings()[0]
                observation = next(o for o in self.f.observations if o['endpoint_id'] == binding['endpoint_id'])
                self.p.transition(observation, 'revoke')
                revoked.add(binding['endpoint_id'])
            return self.f.observations
        self.run_batch(provider)
        self.assertEqual(len(self.a.calls), 3)
        self.assertEqual(sum(b['task_id'] is None for b in self.j.bindings()), 1)

    def test_unmanaged_overlap(self):
        self.enable()
        target = self.f.target()
        self.a._inventory['targets'].append(target)
        self.run_batch()
        self.assertEqual(len(self.a.calls), 2)

    def test_many_endpoints(self):
        self.enable()
        self.f.observations.extend(self.p.approved(i, 'linux' if i % 2 else 'windows') for i in range(3, 101))
        self.run_batch()
        self.assertEqual(len(self.j.bindings()), 100)
        self.assertEqual(len(self.a.calls), 200)
        self.run_batch()
        self.assertEqual(len(self.a.calls), 200)
