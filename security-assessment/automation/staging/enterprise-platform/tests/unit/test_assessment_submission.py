"""Offline integration tests: real journal, scheduling and resource verifier."""
import copy
import tempfile
import unittest
from pathlib import Path
from xml.etree.ElementTree import Element, SubElement
from assessment_submission import AssessmentSubmission, parse_start_response
from assessment_execution_state import ExecutionStore, ExecutionError
from state import StateError, digest
from adapters.greenbone.inventory import InventoryError
import test_resource_verification as fixture
import test_greenbone_inventory_adapter as f


class SubmissionTests(unittest.TestCase):
    def setUp(self):
        self.x = fixture.ResourceVerificationTests()
        self.x.setUp(); self.addCleanup(self.x.doCleanups)
        self.x.bind(); self.t = self.x.t
        self.execution = dict(enabled=True, mode='live')
        self.schedule = dict(enabled=True, frequency='daily', provider='external', missed_occurrence_action='skip', require_fresh_enrollment_per_batch=True,timezone='UTC',start_time='00:00')
        self.concurrency = dict(max_active_assessments=2,max_active_assessments_per_endpoint=1,prevent_overlapping_target_scope=True)
        original = self.t.planner.build_plan
        def plan(obs,gen):
            return dict(original(obs,gen),execution_policy=copy.deepcopy(self.execution),scheduling_policy=copy.deepcopy(self.schedule),concurrency_policy=copy.deepcopy(self.concurrency))
        self.t.planner.build_plan = plan
        self.batch = dict(organization=self.t.scope,enrollment_id='fixture-enrollment',observed_at=self.t.now,valid_until=self.t.now+60,observations=self.t.provider())
        d=tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup)
        self.j = ExecutionStore(Path(d.name)/'execution.db',self.t.scope,create=True,clock=self.t.clock); self.addCleanup(self.j.close)
        self.c = AssessmentSubmission(self.t.planner,self.t.journal,self.j,self.t.f.client,self.t.evidence,clock=self.t.clock)
        self.t.f.client.start_task = self.start
        self.calls=[]; self.auth=[]; self.failure=None
    def enroll(self): return copy.deepcopy(self.batch)
    def authorize(self,scope,envelope):
        self.assertEqual(scope,self.t.scope); self.auth.append(copy.deepcopy(envelope)); return digest(envelope)
    def start(self,task_id):
        self.assertEqual(self.j.db.execute("SELECT state FROM executions WHERE task=?",(task_id,)).fetchone()[0],'SUBMISSION_STARTED')
        self.calls.append(task_id)
        if self.failure=='lost': raise OSError('lost response')
        root=Element('start_task_response',status='202' if self.failure!='rejected' else '400')
        SubElement(root,'report_id').text='0' if self.failure=='bad_id' else f.uid()
        return root
    def submit(self,auth=None): return self.c.submit(self.enroll,1,self.t.endpoint,authorize=self.authorize if auth is None else auth)
    def state(self): return [x[0] for x in self.j.db.execute('SELECT state FROM executions')]
    def test_success(self):
        r=self.submit(); self.assertEqual(r['status'],'SUBMITTED'); self.assertEqual(self.calls,[self.x.task]); self.assertEqual(self.state(),['SUBMITTED']); self.assertEqual(self.j.get(r['execution_id'])['report'],r['report_id']); self.assertEqual(self.auth[0],self.auth[1])
    def test_preview(self):
        r=self.c.preview(self.enroll,1,self.t.endpoint); self.assertFalse(r['assessment_execution_authorized']); self.assertEqual(r['authorization_digest'],digest(r['envelope'])); self.assertEqual(self.state(),[]); self.assertEqual(self.calls,[])
    def test_duplicate(self):
        self.submit()
        with self.assertRaises(ExecutionError): self.submit()
        self.assertEqual(len(self.calls),1)
    def test_disabled(self):
        self.execution['enabled']=False
        with self.assertRaises(StateError): self.submit()
        self.assertEqual(self.state(),[])
    def test_dry_run(self):
        self.execution['mode']='dry_run'
        with self.assertRaises(StateError): self.submit()
        self.assertEqual(self.calls,[])
    def test_schedule_disabled(self):
        self.schedule['enabled']=False
        self.assertEqual(self.c.run_batch(self.enroll,1,authorize=self.authorize)['status'],'NOT_DUE'); self.assertEqual(self.calls,[])
    def test_stale(self):
        self.batch['observed_at']-=60
        with self.assertRaises(StateError): self.submit()
    def test_wrong_scope(self):
        self.batch['organization']={'customer_id':'other','environment':'test'}
        with self.assertRaises(StateError): self.submit()
    def test_denied(self):
        with self.assertRaises(StateError): self.submit(lambda s,r:False)
        self.assertEqual(self.state(),[])
    def test_revoked(self):
        def auth(s,r): return False if self.auth else self.authorize(s,r)
        with self.assertRaises(StateError): self.submit(auth)
        self.assertEqual(self.state(),['ABORTED_BEFORE_SUBMISSION']); self.assertEqual(self.calls,[])
    def test_config_change(self):
        def auth(s,r):
            if self.auth: self.t.planner.revision='b'*64
            return self.authorize(s,r)
        with self.assertRaises(StateError): self.submit(auth)
        self.assertEqual(self.state(),['ABORTED_BEFORE_SUBMISSION'])
    def test_changed_enrollment(self):
        def auth(s,r):
            if self.auth: self.batch['enrollment_id']='other'
            return self.authorize(s,r)
        with self.assertRaises(StateError): self.submit(auth)
        self.assertEqual(self.calls,[])
    def test_active(self):
        self.x.change_task('status','running')
        with self.assertRaises(StateError): self.submit()
        self.assertEqual(self.calls,[])
    def test_external_capacity(self):
        self.concurrency['max_active_assessments']=1
        other=next(r for r in self.t.f.evidence['tasks'] if r['id']!=self.x.task); other['status']='running'
        next(n for n in self.t.f.responses['get_tasks',False].findall('task') if n.get('id')==other['id']).find('status').text='Running'
        with self.assertRaises(StateError): self.submit()
        self.assertEqual(self.calls,[])
    def test_incomplete_inventory(self):
        self.t.f.evidence['tasks'].append(dict(self.t.f.evidence['tasks'][0],id=f.uid(),trashed=True,status='new'))
        with self.assertRaises(InventoryError): self.submit()
        self.assertEqual(self.calls,[])
    def test_lost(self):
        self.failure='lost'; self.assertEqual(self.submit()['status'],'SUBMISSION_UNCERTAIN'); self.assertEqual(self.state(),['SUBMISSION_UNCERTAIN'])
        with self.assertRaises(StateError): self.submit()
        self.assertEqual(len(self.calls),1)
    def test_rejected(self):
        self.failure='rejected'; self.assertEqual(self.submit()['status'],'SUBMISSION_UNCERTAIN')
    def test_bad_report_id(self):
        self.failure='bad_id'; self.assertEqual(self.submit()['status'],'SUBMISSION_UNCERTAIN')
    def test_expired_after_authorization(self):
        def auth(s,r):
            if self.auth: self.t.now+=60
            return self.authorize(s,r)
        with self.assertRaises(StateError): self.submit(auth)
        self.assertEqual(self.calls,[]); self.assertEqual(self.state(),['ABORTED_BEFORE_SUBMISSION'])
    def test_batch(self):
        self.assertEqual(self.c.run_batch(self.enroll,1,authorize=self.authorize)['outcomes'][0]['status'],'SUBMITTED')
        self.assertEqual(self.c.run_batch(self.enroll,1,authorize=self.authorize)['outcomes'][0]['status'],'ALREADY_RESERVED'); self.assertEqual(len(self.calls),1)
    def test_batch_uncertain(self):
        self.failure='lost'; self.assertEqual(self.c.run_batch(self.enroll,1,authorize=self.authorize)['status'],'SUBMISSION_UNCERTAIN')
    def test_parser(self):
        rid=f.uid(); self.assertEqual(parse_start_response(f'<start_task_response status="202"><report_id>{rid}</report_id></start_task_response>'),rid)
        for raw in ('<start_task_response status="202"><report_id>0</report_id></start_task_response>','<!DOCTYPE x><x/>','<start_task_response status="202"/>','<bad/>','<'):
            with self.subTest(raw=raw),self.assertRaises(StateError): parse_start_response(raw)
    def test_no_authorizer(self):
        with self.assertRaises(StateError): self.c.submit(self.enroll,1,self.t.endpoint,authorize=None)
        self.assertEqual(self.calls,[])
    def test_future_schedule(self):
        from datetime import datetime, timezone, timedelta
        self.schedule['start_time']=(datetime.fromtimestamp(self.t.now,timezone.utc)+timedelta(minutes=1)).strftime('%H:%M')
        self.assertEqual(self.c.run_batch(self.enroll,1,authorize=self.authorize)['status'],'NOT_DUE')
    def test_existing_uncertainty_batch(self):
        self.failure='lost'; self.submit()
        self.assertEqual(self.c.run_batch(self.enroll,1,authorize=self.authorize)['status'],'UNRESOLVED_EXECUTION')
        self.assertEqual(len(self.calls),1)
    def test_mixed_batch(self):
        self.t.obs.append(dict(endpoint_id=f.uid(),address='198.51.100.32',os='windows',revision=1))
        self.t.c.run_batch(self.t.provider,1,authorize=self.t.authorize)
        self.x.x.c.run_batch(self.t.provider,1,authorize=self.t.authorize)
        self.batch.update(observations=self.t.provider(),observed_at=self.t.now,valid_until=self.t.now+60)
        r=self.c.run_batch(self.enroll,1,authorize=self.authorize)
        self.assertEqual(r['status'],'COMPLETE'); self.assertEqual(len(self.calls),2); self.assertEqual(self.state(),['SUBMITTED','SUBMITTED'])
    def test_persist_uncertain_across_reopen(self):
        self.failure='lost'; self.submit()
        path=self.j.db.execute('PRAGMA database_list').fetchone()[2]
        other=ExecutionStore(path,self.t.scope,clock=self.t.clock); self.addCleanup(other.close)
        c=AssessmentSubmission(self.t.planner,self.t.journal,other,self.t.f.client,self.t.evidence,clock=self.t.clock)
        self.assertEqual(c.run_batch(self.enroll,1,authorize=self.authorize)['status'],'UNRESOLVED_EXECUTION'); self.assertEqual(len(self.calls),1)
