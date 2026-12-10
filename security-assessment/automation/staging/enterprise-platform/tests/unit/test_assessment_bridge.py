"""Simulated GMP, actual assessment coordinator and temporary execution journal."""
import copy,json,tempfile,unittest
from pathlib import Path
from contextlib import contextmanager
from types import SimpleNamespace
from xml.etree.ElementTree import Element
from adapters.credentials.providers import BasicCredential
from adapters.greenbone.host_bridge import HostGmpBridge,BridgeError
from adapters.greenbone.batched_inventory import BatchedInventoryClient,worker as batch_worker
from adapters.greenbone.assessment_bridge import AssessmentGmpBridge,worker
from assessment_submission import AssessmentSubmission
from state import digest
import test_assessment_submission as fixture

class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.SubmissionTests();self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        ws=Path(self.temp.name);(ws/'src').mkdir();(ws/'adapters').mkdir()
        self.args=dict(workspace=ws,image_id='sha256:'+'a'*64,socket_mount=('fixture','/run/gvmd'),settings=dict(transport='unix_socket',socket_path='/run/gvmd/gvmd.sock',timeout_seconds=10),runner=self.runner)
        self.read=HostGmpBridge(**self.args,credential=BasicCredential('inventory','read-secret'))
        self.write=HostGmpBridge(**self.args,credential=BasicCredential('executor','write-secret'))
        self.sent=[];self.auth_status='200';self.fail=False
        self.bridge=self.make_bridge();self.coordinator=AssessmentSubmission(self.f.t.planner,self.f.t.journal,self.f.j,self.bridge,self.f.t.evidence,clock=self.f.t.clock)
    def make_bridge(self, auth=None):
        return AssessmentGmpBridge(BatchedInventoryClient(self.read),self.write,self.f.j,authorize=auth or self.f.authorize,clock=self.f.t.clock)
    def runner(self,argv,**kw):
        p=json.loads(kw['input']); self.assertNotIn('write-secret',' '.join(argv))
        if argv[-2]=='adapters.greenbone.batched_inventory':
            self.assertEqual(p['username'],'inventory')
            @contextmanager
            def session(conn,credential):yield self.f.t.f.client
            raw=batch_worker(p,connection=lambda x:x,session=session)
        else:
            self.assertEqual(argv[-2: ],['adapters.greenbone.assessment_bridge','worker']);self.assertEqual(p['username'],'executor');self.sent.append(p)
            if self.fail:raise OSError('lost')
            @contextmanager
            def factory(conn):yield SimpleNamespace(authenticate=lambda u,p:Element('authenticate_response',status=self.auth_status),start_task=self.f.start)
            raw=worker(p,connection=lambda x:x,factory=factory,clock=self.f.t.clock)
        return SimpleNamespace(returncode=0,stdout=raw)
    def submit(self):return self.coordinator.submit(self.f.enroll,1,self.f.t.endpoint,authorize=self.bridge.authorize)
    def arm(self):
        e=self.coordinator.preview(self.f.enroll,1,self.f.t.endpoint)['envelope'];self.bridge.authorize(self.f.t.scope,e);i=self.f.j.reserve(e['request'],self.f.concurrency);self.bridge.authorize(self.f.t.scope,e);return e,i
    def test_success(self):
        r=self.submit();self.assertEqual(r['status'],'SUBMITTED');self.assertEqual(self.f.calls,[self.f.x.task]);self.assertEqual(len(self.sent),1);self.assertEqual(self.f.j.get(r['execution_id'])['report'],r['report_id'])
    def test_no_auth(self):
        with self.assertRaises(BridgeError):self.bridge.start_task(self.f.x.task)
        self.assertFalse(self.sent)
    def test_no_boundary(self):
        e,i=self.arm()
        with self.assertRaises(BridgeError):self.bridge.start_task(e['request']['task_id'])
        self.assertFalse(self.sent)
    def test_wrong_task(self):
        e,i=self.arm();self.f.j.transition(i,'SUBMISSION_STARTED')
        with self.assertRaises(BridgeError):self.bridge.start_task(e['request']['target_id'])
        self.assertFalse(self.sent)
    def test_expired(self):
        e,i=self.arm();self.f.j.transition(i,'SUBMISSION_STARTED');self.f.t.now=e['request']['valid_until']
        with self.assertRaises(BridgeError):self.bridge.start_task(e['request']['task_id'])
        self.assertFalse(self.sent)
    def test_lost(self):
        self.fail=True;self.assertEqual(self.submit()['status'],'SUBMISSION_UNCERTAIN')
        self.assertEqual(len(self.sent),1)
        with self.assertRaises(BridgeError):self.bridge.start_task(self.f.x.task)
        self.assertEqual(len(self.sent),1)
    def test_auth_rejected(self):
        self.auth_status='400';self.assertEqual(self.submit()['status'],'SUBMISSION_UNCERTAIN');self.assertFalse(self.f.calls)
    def test_duplicate(self):
        self.submit()
        with self.assertRaises(Exception):self.submit()
        self.assertEqual(len(self.sent),1)
    def test_authority_denial(self):
        c=self.make_bridge(lambda s,e:None);e=self.coordinator.preview(self.f.enroll,1,self.f.t.endpoint)['envelope']
        with self.assertRaises(BridgeError):c.authorize(self.f.t.scope,e)
        self.assertFalse(self.sent)
    def test_reopen_boundary(self):
        e,i=self.arm();self.f.j.transition(i,'SUBMISSION_STARTED');c=self.make_bridge()
        with self.assertRaises(BridgeError):c.authorize(self.f.t.scope,e)
        self.assertFalse(self.sent)
    def test_shared_identity(self):
        with self.assertRaises(BridgeError):AssessmentGmpBridge(BatchedInventoryClient(self.read),self.read,self.f.j,authorize=self.f.authorize)
    def test_dry_run(self):
        e=self.coordinator.preview(self.f.enroll,1,self.f.t.endpoint)['envelope'];e['execution_policy']['mode']='dry_run'
        with self.assertRaises(BridgeError):self.bridge.authorize(self.f.t.scope,e)
        self.assertFalse(self.sent)
    def test_explicit_failure_persisted(self):
        from adapters.greenbone.assessment_bridge import failure
        original=self.write.runner
        self.write.runner=lambda argv,**kw: SimpleNamespace(returncode=2,stdout=json.dumps(failure('start_task','gmp_response','400','Permission denied')).encode())
        r=self.submit();self.assertEqual(r['status'],'SUBMISSION_UNCERTAIN')
        detail=self.bridge.last_failure;self.assertEqual(detail['gmp_status'],'400');self.assertTrue(detail['diagnostic_persisted'])
        row=self.f.j.db.execute('SELECT * FROM submission_failure_evidence WHERE execution_id=?',(r['execution_id'],)).fetchone()
        self.assertEqual(json.loads(row['detail'])['status_text'],'Permission denied')
        self.assertEqual(self.f.j.get(r['execution_id'])['state'],'SUBMISSION_UNCERTAIN')
    def test_untrusted_error_redacted(self):
        from adapters.greenbone.assessment_bridge import failure
        v=failure('start_task','gmp_response','400','write-secret')
        self.assertIsNone(v['status_text']);self.assertNotIn('write-secret',json.dumps(v))
    def test_worker_raw_rejection(self):
        from adapters.greenbone.assessment_bridge import SubmissionFailure
        e,i=self.arm();p=dict(settings=self.write.settings,username='executor',password='write-secret',request=e['request'])
        @contextmanager
        def factory(conn):yield SimpleNamespace(authenticate=lambda u,p:Element('authenticate_response',status='200'),start_task=lambda t:Element('start_task_response',status='400',status_text='Permission denied'))
        with self.assertRaises(SubmissionFailure) as error:worker(p,connection=lambda x:x,factory=factory,clock=self.f.t.clock)
        self.assertEqual(error.exception.detail['gmp_status'],'400');self.assertEqual(error.exception.detail['phase'],'start_task')
    def test_invalid_worker_error(self):
        self.write.runner=lambda argv,**kw: SimpleNamespace(returncode=2,stdout=b'{"password":"write-secret"}')
        r=self.submit();self.assertEqual(r['status'],'SUBMISSION_UNCERTAIN');self.assertEqual(self.bridge.last_failure['code'],'invalid_worker_failure');self.assertNotIn('write-secret',json.dumps(self.bridge.last_failure))
    def test_transport_failure_persisted(self):
        self.fail=True;r=self.submit();self.assertEqual(r['status'],'SUBMISSION_UNCERTAIN');self.assertTrue(self.bridge.last_failure['diagnostic_persisted']);self.assertEqual(self.bridge.last_failure['code'],'transport_failure')
    def test_bad_ack_uncertain(self):
        self.write.runner=lambda argv,**kw: SimpleNamespace(returncode=0,stdout=b'<start_task_response status="202"/>')
        r=self.submit();self.assertEqual(r['status'],'SUBMISSION_UNCERTAIN');self.assertTrue(self.bridge.last_failure['diagnostic_persisted'])
    def test_gvm_exception_sanitized(self):
        from adapters.greenbone.assessment_bridge import SubmissionFailure
        e,i=self.arm();p=dict(settings=self.write.settings,username='executor',password='write-secret',request=e['request'])
        Error=type('GvmResponseError',(Exception,),{'__module__':'gvm.errors','status':400})
        def start(t):raise Error('write-secret')
        @contextmanager
        def factory(conn):yield SimpleNamespace(authenticate=lambda u,p:Element('authenticate_response',status='200'),start_task=start)
        with self.assertRaises(SubmissionFailure) as err:worker(p,connection=lambda x:x,factory=factory,clock=self.f.t.clock)
        self.assertEqual(err.exception.detail['gmp_status'],'400');self.assertIsNone(err.exception.detail['status_text'])
    def test_diagnostic_write_failure_stays_uncertain(self):
        self.f.j.db.execute('CREATE TABLE submission_failure_evidence (unexpected TEXT)')
        self.fail=True;r=self.submit();self.assertEqual(r['status'],'SUBMISSION_UNCERTAIN');self.assertFalse(self.bridge.last_failure['diagnostic_persisted'])
