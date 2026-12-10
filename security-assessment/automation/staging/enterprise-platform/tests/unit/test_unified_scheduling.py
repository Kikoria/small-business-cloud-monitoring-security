"""Isolated Stage 4.4 integration tests; no operational data or connections."""
import copy
import json
import sqlite3
import subprocess
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import test_assessment_execution as existing
import test_assessment_planner as planner_tests
from endpoint_identity_synthetic_fixture import synthetic_configs
from assessment_execution_state import ExecutionStore
from adapters.greenbone.simulated_assessment import SimulatedAssessment
from state import StateError, RevisionConflict
from unified_scheduling import UnifiedScheduler, PREFIX


class UnifiedSchedulingTests(unittest.TestCase):
    def setUp(self):
        self.f = existing.IntegratedExecutionTests('test_mixed_and_duplicate')
        self.addCleanup(self.f.doCleanups)
        with patch.object(planner_tests.AssessmentPlannerTests,'baseline',synthetic_configs(),create=True), patch.object(planner_tests,'load_configuration',return_value=(synthetic_configs(),{},None)):
            self.f.setUp()
        self.p,self.j,self.a = self.f.p,self.f.j,self.f.a
        self.c = UnifiedScheduler(self.p.planner,self.f.f.f.reconciler,self.f.f.j,self.j,self.a,
                                  clock=lambda:self.p.now,max_inventory_age_seconds=60)
        self.rows = self.f.f.f.observations
        self.calls = 0

    def enable(self,limit=2): self.f.enable(limit)
    def provider(self):
        self.calls+=1
        return copy.deepcopy(self.rows)
    def tick(self,provider=None): return self.c.run_tick(provider or self.provider,self.p.generation)
    def states(self): return [r[0] for r in self.j.db.execute('SELECT state FROM executions ORDER BY rowid')]
    def reserve(self,index=0,*,foreign=False,started=False):
        plan,result=self.c.snapshot(self.provider,self.p.generation)
        d=result['decisions'][index]
        req=dict(endpoint_id=d['endpoint_id'],address=d['address'],task_id=d['task_id'],target_id=d['target_id'],
                 occurrence_id=self.c.occurrence(plan)['occurrence_id'],configuration_revision=plan['configuration_revision'],
                 endpoint_revision=d['endpoint_revision'],binding_revision=d['binding_revision'],
                 valid_until=result['valid_until'],enrollment_id='foreign' if foreign else PREFIX+str(uuid4()))
        i=self.j.reserve(req,plan['concurrency_policy'])
        if started:self.j.transition(i,'SUBMISSION_STARTED')
        return i

    def test_disabled(self):
        result=self.tick();self.assertIsNone(result['occurrence']);self.assertEqual(self.a.calls,[]);self.assertGreater(self.calls,0)
    def test_daily_due_and_two_os(self):
        self.enable();r=self.tick();self.assertEqual(len(self.a.calls),2);self.assertFalse(r['assessment_execution_authorized']);self.assertGreaterEqual(self.calls,5)
        self.assertEqual(set(self.states()),{'SUBMITTED'})
        self.assertEqual({x['status'] for x in r['outcomes']},{'SUBMITTED'})
    def test_before_due(self):
        self.enable(); self.p.configs['assessment-policy.json']['scheduling']['start_time']='23:59';self.p.activate()
        self.assertIsNone(self.tick()['occurrence']);self.assertEqual(self.a.calls,[])
    def test_completion_duplicate(self):
        self.enable();self.tick()
        for report in self.a.reports:self.a.complete(report)
        self.tick();self.assertEqual(len(self.a.calls),2);self.assertEqual(self.states(),['COMPLETED','COMPLETED'])
    def test_capacity_and_release(self):
        self.enable(1);self.tick();self.assertEqual(len(self.a.calls),1)
        self.a.complete(next(iter(self.a.reports)));self.tick();self.assertEqual(len(self.a.calls),2)
    def test_uncertain_isolation(self):
        self.enable();self.a.failure='lost';self.tick();self.assertEqual(len(self.a.calls),2)
        self.assertIn('SUBMISSION_UNCERTAIN',self.states());self.tick();self.assertEqual(len(self.a.calls),2)
    def test_uncertain_readback_mismatch(self):
        self.enable();self.a.failure='mismatch';self.tick();self.assertIn('SUBMISSION_UNCERTAIN',self.states());self.assertEqual(len(self.a.calls),2)
    def test_pre_submission_recovery(self):
        self.enable();i=self.reserve();result=self.tick();self.assertEqual(self.j.get(i)['state'],'ABORTED_BEFORE_SUBMISSION');self.assertEqual(len(self.a.calls),2)
        self.assertEqual(result['recovered'],[dict(execution_id=i,state='ABORTED_BEFORE_SUBMISSION')])
    def test_started_recovery(self):
        self.enable();i=self.reserve(started=True);r=self.tick();self.assertEqual(self.j.get(i)['state'],'SUBMISSION_UNCERTAIN');self.assertEqual(len(self.a.calls),1)
        self.assertEqual(r['recovered'],[dict(execution_id=i,state='SUBMISSION_UNCERTAIN')]);self.tick();self.assertEqual(len(self.a.calls),1)
    def test_recovery_across_reopened_journal(self):
        self.enable();i=self.reserve(started=True)
        path=Path(self.j.db.execute('PRAGMA database_list').fetchone()[2])
        other=ExecutionStore(path,self.p.scope,clock=lambda:self.p.now);self.addCleanup(other.close)
        self.c.journal=other;self.tick();self.assertEqual(other.get(i)['state'],'SUBMISSION_UNCERTAIN');self.assertEqual(len(self.a.calls),1)
    def test_foreign_claim_stops(self):
        self.enable();i=self.reserve(foreign=True,started=True)
        with self.assertRaisesRegex(StateError,'foreign claims'):self.tick()
        self.assertEqual(self.j.get(i)['state'],'SUBMISSION_STARTED');self.assertEqual(self.a.calls,[])
    def test_concurrent_gate(self):
        self.enable()
        with self.c._gate():
            with self.assertRaisesRegex(StateError,'lock unavailable'):self.tick()
        self.assertEqual(self.a.calls,[]);self.tick();self.assertEqual(len(self.a.calls),2)
    def test_cross_process_gate(self):
        self.enable();path=self.j.db.execute('PRAGMA database_list').fetchone()[2]+'.scheduler-lock.sqlite3'
        with self.c._gate():
            child=subprocess.run([sys.executable,'-c',"import sqlite3,sys; c=sqlite3.connect(sys.argv[1],timeout=0); c.execute('BEGIN IMMEDIATE')",path],capture_output=True,text=True,timeout=10)
            self.assertNotEqual(child.returncode,0);self.assertIn('locked',child.stderr)
        self.tick();self.assertEqual(len(self.a.calls),2)
    def test_revocation_before_submission(self):
        self.enable()
        def provider():
            self.calls+=1
            if self.calls==3:
                endpoint=self.j.db.execute('SELECT endpoint FROM executions').fetchone()[0]
                self.p.transition(next(o for o in self.rows if o['endpoint_id']==endpoint),'revoke')
            return copy.deepcopy(self.rows)
        self.tick(provider);self.assertEqual(len(self.a.calls),1);self.assertIn('ABORTED_BEFORE_SUBMISSION',self.states())
    def test_global_failure_stops(self):
        self.enable();self.f.f.a._inventory['global_visibility']=False
        with self.assertRaises(StateError):self.tick()
        self.assertEqual(self.a.calls,[])
    def test_global_failure_after_reservation(self):
        self.enable()
        def provider():
            self.calls+=1
            if self.calls==3:raise StateError('inventory unavailable')
            return copy.deepcopy(self.rows)
        with self.assertRaisesRegex(StateError,'inventory unavailable'):self.tick(provider)
        self.assertEqual(self.states(),['ABORTED_BEFORE_SUBMISSION']);self.assertEqual(self.a.calls,[])
    def test_external_capacity(self):
        self.enable(1);self.f.f.a._inventory['tasks'][0]['status']='running';self.tick();self.assertEqual(self.a.calls,[])
    def test_inherited_unlocked_entry_rejected(self):
        with self.assertRaisesRegex(StateError,'serialized'):self.c.run(self.provider,self.p.generation,'bypass')
    def test_non_simulation_rejected(self):
        with self.assertRaisesRegex(StateError,'Simulation adapter'):UnifiedScheduler(self.p.planner,self.f.f.f.reconciler,self.f.f.j,self.j,object(),clock=lambda:self.p.now,max_inventory_age_seconds=60)
    def test_actual_grafana_adapter_simulated_transport(self):
        self.enable();calls=[]
        def transport(url,expr,at,credential,timeout):
            calls.append(expr);stamp=expr.startswith('timestamp(');name=expr.removeprefix('timestamp(').split('{')[0]
            result=[]
            for o in self.rows:
                labels=dict(self.p.scope,endpoint_id=o['endpoint_id'],hostname=o['hostname'],ip=o['address'],os=o['operating_system'],__name__=name)
                v=o['sample_timestamp'] if stamp else o['collection_timestamp'] if name.endswith('timestamp_seconds') else 1
                result.append(dict(metric=labels,value=[at,str(v)]))
            return dict(status='success',data=dict(resultType='vector',result=result))
        r=self.c.run_grafana(SimpleNamespace(resolve=lambda _:None),self.p.generation,query_url='https://example.invalid/api/v1/query',transport=transport)
        self.assertEqual(len(self.a.calls),2);self.assertGreaterEqual(len(calls),20);self.assertTrue(r['simulation_only'])
    def test_abrupt_process_exit_releases_gate_and_preserves_claim(self):
        self.enable()
        i=self.reserve()
        path=self.j.db.execute('PRAGMA database_list').fetchone()[2]
        gate=path+'.scheduler-lock.sqlite3'
        with self.c._gate(): pass
        child=subprocess.run([sys.executable,'-c',
            "import sqlite3,sys,os,json; from assessment_execution_state import ExecutionStore; "
            "gate=sqlite3.connect(sys.argv[2],timeout=0); gate.execute('BEGIN IMMEDIATE'); "
            "s=ExecutionStore(sys.argv[1],json.loads(sys.argv[4]),clock=lambda:float(sys.argv[5])); "
            "s.transition(sys.argv[3],'SUBMISSION_STARTED'); os._exit(77)",
            path,gate,i,json.dumps(self.p.scope),str(self.p.now)],capture_output=True,text=True,timeout=10)
        self.assertEqual(child.returncode,77,child.stderr)
        self.assertEqual(self.j.get(i)['state'],'SUBMISSION_STARTED')
        self.tick();self.assertEqual(self.j.get(i)['state'],'SUBMISSION_UNCERTAIN');self.assertEqual(len(self.a.calls),1)
    def test_uncertain_next_day_not_retried(self):
        self.enable();i=self.reserve(started=True);self.tick()
        for report in self.a.reports:self.a.complete(report)
        self.p.now+=86400
        for row in self.rows:
            for key in ('sample_timestamp','collection_timestamp','collection_sample_timestamp'):row[key]+=86400
        result=self.tick();self.assertEqual(self.j.get(i)['state'],'SUBMISSION_UNCERTAIN')
        self.assertEqual(len(self.a.calls),2);self.assertIn('UNRESOLVED_EXECUTION',[o['status'] for o in result['outcomes']])
    def test_wrong_generation(self):
        self.enable()
        with self.assertRaises(RevisionConflict):self.c.run_tick(self.provider,self.p.generation+1)
        self.assertEqual(self.a.calls,[])

if __name__=='__main__':unittest.main()
