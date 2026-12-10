import unittest
from pathlib import Path
import test_provisioning_coordinator as fixtures
from assessment_execution_state import ExecutionStore
from assessment_execution import AssessmentExecutionCoordinator
from adapters.greenbone.simulated_assessment import SimulatedAssessment
from state import StateError

class IntegratedExecutionTests(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.CoordinatorTests('test_mixed_and_repeat')
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.p = self.f.p
        self.f.enable()
        self.f.run_batch()
        self.j = ExecutionStore(Path(self.p.temp.name)/'execution.db',self.p.scope,create=True,clock=lambda:self.p.now)
        self.addCleanup(self.j.close)
        self.a = SimulatedAssessment(self.f.a)
        self.c = AssessmentExecutionCoordinator(self.p.planner,self.f.f.reconciler,self.f.j,self.j,self.a,clock=lambda:self.p.now,max_inventory_age_seconds=60)

    def enable(self,limit=2):
        policy = self.p.configs['assessment-policy.json']
        policy['execution'].update(enabled=True,mode='live')
        policy['scheduling'].update(enabled=True,timezone='UTC',start_time='00:00')
        policy['concurrency']['max_active_assessments']=limit
        self.p.activate()

    def run_batch(self,provider=None):
        return self.c.run(provider or (lambda:self.f.f.observations),self.p.generation,'synthetic-batch')

    def test_disabled(self):
        self.run_batch(); self.assertEqual(self.a.calls,[])

    def test_mixed_and_duplicate(self):
        self.enable(); self.assertFalse(self.run_batch()['assessment_execution_authorized'])
        self.assertEqual(len(self.a.calls),2)
        for report in self.a.reports: self.a.complete(report)
        self.run_batch(); self.assertEqual(len(self.a.calls),2)
        self.assertEqual(self.j.db.execute("SELECT count(*) FROM executions WHERE state='COMPLETED'").fetchone()[0],2)

    def test_capacity_and_completion(self):
        self.enable(1); self.run_batch(); self.assertEqual(len(self.a.calls),1)
        self.a.complete(next(iter(self.a.reports)))
        self.run_batch(); self.assertEqual(len(self.a.calls),2)

    def test_lost_response(self):
        self.enable(1); self.a.failure='lost'; self.run_batch(); self.run_batch()
        self.assertEqual(len(self.a.calls),1)
        self.assertEqual(self.j.db.execute("SELECT count(*) FROM executions WHERE state='SUBMISSION_UNCERTAIN'").fetchone()[0],1)

    def test_mismatch(self):
        self.enable(1); self.a.failure='mismatch'; self.run_batch()
        self.assertEqual(self.j.db.execute("SELECT count(*) FROM executions WHERE state='SUBMISSION_UNCERTAIN'").fetchone()[0],1)

    def test_external_capacity(self):
        self.enable(1); self.f.a._inventory['tasks'][0]['status']='running'
        self.run_batch(); self.assertEqual(self.a.calls,[])

    def test_global_visibility(self):
        self.enable(); self.f.a._inventory['global_visibility']=False
        with self.assertRaises(StateError): self.run_batch()
        self.assertEqual(self.a.calls,[])

    def test_revocation_before_submission(self):
        self.enable(); calls=0
        def provider():
            nonlocal calls
            calls+=1
            if calls==3:
                row=self.j.db.execute('SELECT endpoint FROM executions').fetchone()
                observation=next(o for o in self.f.f.observations if o['endpoint_id']==row[0])
                self.p.transition(observation,'revoke')
            return self.f.f.observations
        self.run_batch(provider)
        self.assertEqual(len(self.a.calls),1)
        self.assertEqual(self.j.db.execute("SELECT count(*) FROM executions WHERE state='ABORTED_BEFORE_SUBMISSION'").fetchone()[0],1)
