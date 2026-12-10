"""End-to-end offline lifecycle with real coordinators, journals and archive."""
import copy
from contextlib import contextmanager
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET
from assessment_cycle import AssessmentCycle, CycleError
from assessment_execution_state import ExecutionStore
from reporting import ReportArchive
from state import digest, StateError
import test_task_operation as tasks
import test_assessment_completion as reports
import test_greenbone_inventory_adapter as f


class AssessmentCycleTests(unittest.TestCase):
    def setUp(self):
        self.fixture=tasks.TaskOperationTests(); self.fixture.setUp(); self.addCleanup(self.fixture.doCleanups)
        self.t=self.fixture.t; self.client=self.t.f.client
        self.schedule=dict(enabled=True,frequency='daily',provider='external',missed_occurrence_action='skip',require_fresh_enrollment_per_batch=True,timezone='UTC',start_time='00:00')
        self.policy=dict(enabled=True,mode='live')
        self.capacity=dict(max_active_assessments=2,max_active_assessments_per_endpoint=1,prevent_overlapping_target_scope=True)
        original=self.t.planner.build_plan
        self.t.planner.build_plan=lambda obs,gen:dict(original(obs,gen),execution_policy=copy.deepcopy(self.policy),scheduling_policy=copy.deepcopy(self.schedule),concurrency_policy=copy.deepcopy(self.capacity))
        d=tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup); self.dir=Path(d.name)
        self.j=ExecutionStore(self.dir/'execution.db',self.t.scope,create=True,clock=self.t.clock); self.addCleanup(self.j.close)
        self.a=ReportArchive(self.dir/'reports.db',self.t.scope,create=True); self.addCleanup(self.a.close)
        self.batch=dict(organization=self.t.scope,enrollment_id='fixture',observed_at=self.t.now,valid_until=self.t.now+60,observations=self.t.provider())
        self.locked=False; self.starts=[]; self.reads=[]; self.report_status='Done'; self.deny_read=False; self.lose=False; self.bad_report=False
        self.client.start_task=self.start; self.client.get_report=self.report
        self.c=self.make_cycle(self.j,self.a)
    @contextmanager
    def lock(self):
        self.assertFalse(self.locked); self.locked=True
        try: yield
        finally: self.locked=False
    def make_cycle(self,j,a):
        return AssessmentCycle(self.t.planner,self.t.journal,j,a,self.client,self.t.evidence,clock=self.t.clock,lock=self.lock)
    def enroll(self):
        self.assertTrue(self.locked); return copy.deepcopy(self.batch)
    def auth(self,scope,request):
        self.assertTrue(self.locked); self.assertEqual(scope,self.t.scope); return digest(request)
    def read_auth(self,scope,request):
        if self.deny_read: return False
        return self.auth(scope,request)
    def start(self,task_id):
        self.assertTrue(self.locked); self.starts.append(task_id)
        if self.lose: raise OSError('lost fixture acknowledgement')
        root=ET.Element('start_task_response',status='202'); ET.SubElement(root,'report_id').text=f.uid(); return root
    def report(self,rid,**kwargs):
        self.assertTrue(self.locked); self.reads.append(rid)
        row=dict(self.j.db.execute('SELECT * FROM executions WHERE report=?',(rid,)).fetchone())
        requested=self.j.db.execute("SELECT timestamp FROM audit WHERE id=? AND state='SUBMISSION_STARTED'",(row['id'],)).fetchone()[0]
        root=reports.report(row,requested,self.report_status,start=requested,end=requested+1 if self.report_status in ('Done','Stopped','Interrupted') else None)
        if self.bad_report: root.find('report').set('id',f.uid())
        inner=root.find('report/report'); result=ET.SubElement(ET.SubElement(inner,'results',start='1',max='-1'),'result',id=f.uid()); ET.SubElement(result,'host').text=row['address']; ET.SubElement(result,'severity').text='9.8'
        counts=ET.SubElement(inner,'result_count'); ET.SubElement(counts,'full').text='1'; ET.SubElement(counts,'filtered').text='1'; return root
    def cycle(self,**kw):
        return self.c.run(self.enroll,1,**dict(dict(authorize_target=self.auth,authorize_task=self.auth,authorize_submission=self.auth,authorize_report=self.read_auth),**kw))
    def advance(self): self.t.now+=5
    def test_end_to_end(self):
        first=self.cycle(); self.assertEqual(first['status'],'CYCLE_COMPLETE'); self.assertEqual(len(self.starts),1); self.assertEqual(len(self.t.journal.bindings()),1); self.assertEqual(first['reports'],[])
        self.advance(); second=self.cycle(); self.assertEqual(second['reports'][0]['status'],'STORED'); self.assertEqual(self.a.overview()['severity_counts']['critical'],1); self.assertEqual(len(self.starts),1)
        third=self.cycle(); self.assertEqual(third['reports'][0]['status'],'ALREADY_STORED'); self.assertEqual(len(self.reads),2); self.assertEqual(len(self.starts),1)
    def test_mixed_os(self):
        self.batch['observations'].append(dict(endpoint_id=f.uid(),address='192.0.2.31',os='windows',revision=1)); self.cycle(); self.assertEqual(len(self.starts),2); self.advance(); self.cycle(); self.assertEqual(self.a.overview()['completed_endpoint_count'],2)
    def test_disabled(self):
        self.policy['enabled']=False; self.assertEqual(self.cycle()['status'],'NOT_DUE'); self.assertEqual(self.starts,[])
    def test_expired_enrollment(self):
        self.t.now+=60
        with self.assertRaises(CycleError): self.cycle()
        self.assertEqual(self.t.writes,[]); self.assertFalse(self.locked)
    def test_target_uncertainty(self):
        self.t.failure='lost'; self.assertEqual(self.cycle()['status'],'TARGET_BLOCKED'); self.assertEqual(self.cycle()['status'],'PROVISIONING_BLOCKED'); self.assertEqual(self.fixture.writes,[]); self.assertEqual(self.starts,[])
    def test_task_uncertainty(self):
        self.fixture.failure='lost'; self.assertEqual(self.cycle()['status'],'TASK_BLOCKED'); self.assertEqual(self.cycle()['status'],'PROVISIONING_BLOCKED'); self.assertEqual(self.starts,[])
    def test_submission_uncertainty(self):
        self.lose=True; self.assertEqual(self.cycle()['status'],'EXECUTION_BLOCKED'); self.assertEqual(self.cycle()['status'],'EXECUTION_BLOCKED'); self.assertEqual(len(self.starts),1)
    def test_unverified_report_blocks(self):
        self.cycle(); self.advance(); self.bad_report=True; self.assertEqual(self.cycle()['status'],'EXECUTION_BLOCKED'); self.assertEqual(self.a.overview()['archived_report_count'],0); self.assertEqual(len(self.starts),1)
    def test_report_authorization(self):
        self.cycle(); self.advance(); self.deny_read=True
        with self.assertRaises(CycleError): self.cycle()
        self.assertEqual(self.reads,[]); self.assertFalse(self.locked)
    def test_incomplete_opt_in(self):
        self.cycle(); self.advance(); self.report_status='Stopped'; self.cycle(); self.assertEqual(self.a.overview()['archived_report_count'],0); self.cycle(include_incomplete=True); self.assertEqual(self.a.overview()['incomplete_endpoint_count'],1)
    def test_restart(self):
        self.cycle(); self.advance(); j=ExecutionStore(self.dir/'execution.db',self.t.scope,clock=self.t.clock); self.addCleanup(j.close); a=ReportArchive(self.dir/'reports.db',self.t.scope); self.addCleanup(a.close); self.c=self.make_cycle(j,a); self.cycle(); self.assertEqual(a.overview()['archived_report_count'],1); self.assertEqual(len(self.starts),1)
    def test_authorization_denial(self):
        with self.assertRaises(StateError): self.cycle(authorize_target=lambda s,r:False)
        self.assertEqual(self.t.writes,[]); self.assertEqual(self.starts,[]); self.assertFalse(self.locked)
    def test_scope_mismatch(self):
        other=ReportArchive(self.dir/'other.db',dict(customer_id='other',environment='test'),create=True); self.addCleanup(other.close)
        with self.assertRaises(CycleError): self.make_cycle(self.j,other)
    def test_running_then_complete(self):
        self.cycle(); self.advance(); self.report_status='Running'; r=self.cycle(); self.assertEqual(r['tracking'][0]['status'],'ACTIVE'); self.assertEqual(r['reports'],[]); self.assertEqual(len(self.starts),1)
        self.advance(); self.report_status='Done'; r=self.cycle(); self.assertEqual(r['reports'][0]['status'],'STORED'); self.assertEqual(len(self.starts),1)
    def test_capacity_deferred_then_recovered(self):
        self.capacity['max_active_assessments']=1
        self.batch['observations'].append(dict(endpoint_id=f.uid(),address='192.0.2.31',os='windows',revision=1))
        self.assertEqual(self.cycle()['status'],'DEFERRED'); self.assertEqual(len(self.starts),1)
        self.advance(); self.cycle(); self.assertEqual(len(self.starts),2)
        self.advance(); self.cycle(); self.assertEqual(self.a.overview()['completed_endpoint_count'],2)
    def test_archive_failure_retry(self):
        self.cycle(); self.advance(); self.a.db.execute("CREATE TRIGGER fail BEFORE INSERT ON reports BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(Exception): self.cycle()
        self.assertEqual(self.a.overview()['archived_report_count'],0); self.assertEqual(len(self.starts),1); self.assertFalse(self.locked)
        self.a.db.execute('DROP TRIGGER fail'); self.cycle(); self.assertEqual(self.a.overview()['archived_report_count'],1); self.assertEqual(len(self.starts),1)
    def test_enrollment_change_stops_new_operations(self):
        def auth(scope,request):
            self.batch['enrollment_id']='changed'
            return self.auth(scope,request)
        with self.assertRaises(CycleError): self.cycle(authorize_target=auth)
        self.assertEqual(self.t.writes,[]); self.assertEqual(self.starts,[]); self.assertFalse(self.locked)
    def test_no_schedule(self):
        self.schedule['enabled']=False
        self.assertEqual(self.cycle()['status'],'NOT_DUE'); self.assertEqual(self.starts,[])
    def test_lock_failure(self):
        @contextmanager
        def denied():
            raise CycleError('lock busy')
            yield
        self.c.lock=denied
        with self.assertRaises(CycleError): self.cycle()
        self.assertEqual(self.t.writes,[]); self.assertEqual(self.starts,[]); self.assertEqual(self.reads,[])
