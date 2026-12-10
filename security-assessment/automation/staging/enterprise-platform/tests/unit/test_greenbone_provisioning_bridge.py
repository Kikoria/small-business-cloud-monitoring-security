"""Fixture-only transport tests with actual coordinators and SQLite journal."""
import copy
import json
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from xml.etree.ElementTree import Element
from unittest.mock import Mock
from adapters.credentials.providers import BasicCredential
from adapters.greenbone import host_bridge as h, provisioning_bridge as b
from target_operation import TargetOperationCoordinator
from task_operation import TaskOperationCoordinator
from state import digest
import test_target_operation as target
import test_task_operation as task


class ProvisioningBridgeTests(unittest.TestCase):
    def setUp(self):
        self.t = target.TargetOperationTests(); self.t.setUp(); self.addCleanup(self.t.doCleanups)
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.ws = Path(self.temp.name); (self.ws/'src').mkdir(); (self.ws/'adapters').mkdir()
        self.settings = dict(transport='unix_socket', socket_path='/run/gvmd/gvmd.sock', timeout_seconds=15)
        self.args = dict(workspace=self.ws, image_id='sha256:'+'a'*64, socket_mount=('fixture','/run/gvmd'), settings=self.settings)
        self.requests = []; self.writes = []; self.failure = None; self.auth_status = '200'
        self.read = h.HostGmpBridge(**self.args,credential=BasicCredential('inventory','read-secret'),runner=self.runner)
        self.write = h.HostGmpBridge(**self.args,credential=BasicCredential('provisioning','write-secret'),runner=self.runner)
        self.client = self.bridge()
        self.coordinator = TargetOperationCoordinator(self.t.planner,self.t.journal,self.client,self.t.evidence,clock=self.t.clock)
    def bridge(self, authorizer=None):
        return b.ProvisioningGmpBridge(self.read,self.write,self.t.journal,authorize=authorizer or self.t.authorize,clock=self.t.clock)
    def runner(self, argv, **kw):
        p=json.loads(kw['input']); self.requests.append((argv,p,kw))
        if p['method'] in h.METHODS:
            self.assertEqual(p['username'],'inventory')
            @contextmanager
            def session(conn, credential): yield self.t.f.client
            data=h.worker(p,connection=lambda s:s,session=session)
        else:
            self.assertEqual(p['username'],'provisioning')
            self.assertEqual(argv[-2:],['adapters.greenbone.provisioning_bridge','worker'])
            self.assertNotIn('write-secret',' '.join(argv)); self.assertNotIn('env',kw)
            self.writes.append(p)
            if self.failure=='lost': raise OSError('write-secret')
            @contextmanager
            def factory(conn):
                yield SimpleNamespace(authenticate=lambda u,p:Element('authenticate_response',status=self.auth_status),
                   create_target=self.t.f.client.create_target,create_task=getattr(self.t.f.client,'create_task',None))
            data=b.worker(p,connection=lambda s:s,factory=factory,clock=self.t.clock)
        return SimpleNamespace(returncode=0,stdout=data)
    def preview(self): return self.coordinator.preview(self.t.provider,1,self.t.endpoint)
    def arm(self):
        request=self.preview()['request']; self.client.authorize(self.t.scope,request)
        op=self.t.journal.reserve(request)['operation_id']; self.client.authorize(self.t.scope,request)
        return op,request
    def submit(self): return self.coordinator.submit(self.t.provider,1,self.t.endpoint,authorize=self.client.authorize)
    def test_target_coordinator_real_journal(self):
        self.assertEqual(self.submit()['status'],'VERIFIED'); self.assertEqual(len(self.writes),1)
        self.assertEqual(len(self.t.journal.bindings()),1); self.assertEqual(self.t.journal.unresolved_operations(),[])
    def test_task_coordinator_real_journal(self):
        self.submit(); other=task.TaskOperationTests(); other.t=self.t; other.writes=[]; other.failure=None
        self.t.f.client.create_task=other.create_task
        c=self.bridge(); coordinator=TaskOperationCoordinator(self.t.planner,self.t.journal,c,self.t.evidence,clock=self.t.clock)
        result=coordinator.submit(self.t.provider,1,self.t.endpoint,authorize=c.authorize)
        self.assertEqual(result['status'],'VERIFIED'); self.assertEqual(len(self.writes),2)
        self.assertEqual(self.t.journal.bindings()[0]['task_id'],result['task_id'])
    def test_no_authorization_no_transport(self):
        with self.assertRaises(h.BridgeError): self.client.create_target(**self.preview()['arguments'])
        self.assertFalse(self.writes)
    def test_no_durable_boundary(self):
        _,r=self.arm()
        with self.assertRaises(h.BridgeError): self.client.create_target(**b.exact_arguments(self.t.scope,r)[1])
        self.assertFalse(self.writes)
    def test_changed_args(self):
        op,r=self.arm();self.t.journal.mark_submission_started(op); args=b.exact_arguments(self.t.scope,r)[1];args['hosts']=['192.0.2.99']
        with self.assertRaises(h.BridgeError):self.client.create_target(**args)
        self.assertFalse(self.writes)
    def test_boolean_is_not_integer(self):
        op,r=self.arm();self.t.journal.mark_submission_started(op);args=b.exact_arguments(self.t.scope,r)[1];args['reverse_lookup_only']=0
        with self.assertRaises(h.BridgeError):self.client.create_target(**args)
        self.assertFalse(self.writes)
    def test_expired_request(self):
        op,r=self.arm();self.t.journal.mark_submission_started(op);self.t.now=r['valid_until']
        with self.assertRaises(h.BridgeError):self.client.create_target(**b.exact_arguments(self.t.scope,r)[1])
        self.assertFalse(self.writes)
    def test_reopened_adapter_cannot_submit_old_intent(self):
        op,r=self.arm();self.t.journal.mark_submission_started(op); c=self.bridge()
        with self.assertRaises(h.BridgeError):c.authorize(self.t.scope,r)
        self.assertFalse(self.writes)
    def test_lost_response_not_retried(self):
        self.failure='lost';result=self.submit();self.assertEqual(result['status'],'OUTCOME_UNCERTAIN')
        self.assertEqual(len(self.writes),1);self.assertEqual(self.t.journal.unresolved_operations()[0]['state'],'OUTCOME_UNCERTAIN')
        with self.assertRaises(h.BridgeError):self.client.create_target(**self.writes[0]['kwargs'])
        self.assertEqual(len(self.writes),1)
    def test_denied_authority(self):
        c=self.bridge(lambda s,r:False); p=self.preview()
        with self.assertRaises(h.BridgeError):c.authorize(self.t.scope,p['request'])
        self.assertFalse(self.writes)
    def test_second_authorization_denied(self):
        calls=[]
        def auth(s,r):calls.append(r);return digest(r) if len(calls)==1 else False
        c=self.bridge(auth);co=TargetOperationCoordinator(self.t.planner,self.t.journal,c,self.t.evidence,clock=self.t.clock)
        with self.assertRaises(h.BridgeError):co.submit(self.t.provider,1,self.t.endpoint,authorize=c.authorize)
        self.assertFalse(self.writes); self.assertFalse(self.t.journal.unresolved_operations())
    def test_same_identity_rejected(self):
        w=h.HostGmpBridge(**self.args,credential=BasicCredential('inventory','other'),runner=self.runner)
        with self.assertRaises(h.BridgeError):b.ProvisioningGmpBridge(self.read,w,self.t.journal,authorize=self.t.authorize,clock=self.t.clock)
    def test_no_scan_or_delete(self):
        for method in ('start_task','delete_target','modify_task','resume_task','create_permission'):
            with self.assertRaises(AttributeError):getattr(self.client,method)
        self.assertFalse(self.writes)
    def test_worker_invalid_extra_args(self):
        p=self.preview(); args=copy.deepcopy(p['arguments']); args['ssh_credential_id']='anything'
        with self.assertRaises(h.BridgeError):b.worker(dict(settings=self.settings,username='u',password='p',scope=self.t.scope,request=p['request'],method='create_target',kwargs=args),connection=Mock(side_effect=AssertionError('must not connect')),clock=self.t.clock)
    def test_worker_rejects_auth(self):
        self.auth_status='401';self.assertEqual(self.submit()['status'],'OUTCOME_UNCERTAIN');self.assertFalse(self.t.writes)
    def test_ack_parser_rejects_invalid_status(self):
        with self.assertRaises(Exception):b.acknowledgement(b'<create_target_response status="200"/>','create_target')
