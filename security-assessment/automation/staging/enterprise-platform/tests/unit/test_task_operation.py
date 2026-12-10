"""Offline tests against the real provisioning journal and inventory parser."""
import copy
import unittest
from xml.etree.ElementTree import Element
import test_target_operation as target_fixture
import test_greenbone_inventory_adapter as f
from task_operation import TaskOperationCoordinator
from adapters.greenbone.task_provisioning import parse_created_task, prepare_task, verify_created_task
from adapters.greenbone.inventory import InventoryError
from state import StateError


class TaskOperationTests(unittest.TestCase):
    def setUp(self):
        self.t = target_fixture.TargetOperationTests()
        self.t.setUp()
        self.addCleanup(self.t.doCleanups)
        self.c = TaskOperationCoordinator(self.t.planner,self.t.journal,self.t.f.client,self.t.evidence,clock=self.t.clock)
        self.t.f.client.create_task = self.create_task
        self.writes=[]
        self.failure=None

    def bind(self):
        self.assertEqual(self.t.submit()['status'],'VERIFIED')
        self.t.auth_calls.clear()

    def submit(self, auth=None):
        return self.c.submit(self.t.provider,1,self.t.endpoint,authorize=auth or self.t.authorize)

    def preview(self):
        return self.c.preview(self.t.provider,1,self.t.endpoint)

    def create_task(self, **args):
        self.writes.append(copy.deepcopy(args))
        self.assertEqual(self.t.journal.unresolved_operations()[0]['state'],'SUBMISSION_STARTED')
        self.assertEqual(set(args),{'name','target_id','scanner_id','config_id'})
        self.t.now+=1
        rid=f.uid()
        spec=dict(target_id=args['target_id'],scanner_id=args['scanner_id'],scan_configuration_id=args['config_id'],schedule_id=None)
        if self.failure=='schedule': spec['schedule_id']=f.uid()
        status='running' if self.failure=='active' else 'new'
        record=dict(id=rid,name=args['name'],trashed=False,status=status,**spec)
        self.t.f.evidence['tasks'].append(record)
        old=self.t.f.responses['get_tasks',False].findall('task')
        node=f.resource('task',rid,args['name'],{'status':status.title(),'usage_type':'scan'},dict(target=spec['target_id'],scanner=spec['scanner_id'],config=spec['scan_configuration_id'],schedule=spec['schedule_id'] or ''))
        self.t.f.responses['get_tasks',False]=f.response('get_tasks','task',old+[node])
        if self.failure=='lost': raise OSError('lost response')
        if self.failure=='invisible': self.t.f.evidence['tasks'].pop()
        if self.failure=='drift':
            self.t.f.evidence['tasks'][0]['status']='running'
            self.t.f.responses['get_tasks',False].find('task/status').text='Running'
        if self.failure=='expired': self.t.now+=60
        if self.failure=='bad_ack': return Element('create_task_response',status='400')
        return Element('create_task_response',status='201',id=rid)

    def test_missing_target(self):
        with self.assertRaises(StateError): self.submit()
        self.assertEqual(self.writes,[])

    def test_preview(self):
        self.bind(); p=self.preview()
        self.assertEqual(p['arguments']['target_id'],self.t.journal.bindings()[0]['target_id'])
        self.assertFalse(p['provisioning_authorized']); self.assertFalse(p['assessment_execution_authorized'])
        self.assertEqual(self.writes,[]);self.assertEqual(self.t.journal.unresolved_operations(),[])

    def test_verified(self):
        self.bind(); r=self.submit(); self.assertEqual(r['status'],'VERIFIED')
        b=self.t.journal.bindings()[0]; self.assertEqual(b['task_id'],r['task_id']);self.assertEqual(b['revision'],2)
        self.assertEqual(self.t.auth_calls[0],self.t.auth_calls[1]);self.assertFalse(r['assessment_execution_authorized'])

    def test_no_duplicate(self):
        self.bind();self.submit()
        with self.assertRaises(StateError): self.submit()
        self.assertEqual(len(self.writes),1)

    def test_policy_disabled(self):
        self.bind();self.t.planner.policy['automatic_tasks']=False
        with self.assertRaises(StateError): self.submit()
        self.assertEqual(self.writes,[])

    def test_denied(self):
        self.bind()
        with self.assertRaises(StateError): self.submit(lambda s,r:False)
        self.assertEqual(self.writes,[])

    def test_revoked(self):
        self.bind()
        def auth(s,r):
            return False if self.t.auth_calls else self.t.authorize(s,r)
        with self.assertRaises(StateError): self.submit(auth)
        self.assertEqual(self.writes,[]);self.assertEqual(self.t.journal.unresolved_operations(),[])

    def test_configuration_drift(self):
        self.bind()
        def auth(s,r):
            if self.t.auth_calls: self.t.planner.revision='b'*64
            return self.t.authorize(s,r)
        with self.assertRaises(StateError): self.submit(auth)
        self.assertEqual(self.writes,[])

    def test_endpoint_drift(self):
        self.bind()
        def auth(s,r):
            if self.t.auth_calls: self.t.obs[0]['revision']+=1
            return self.t.authorize(s,r)
        with self.assertRaises(StateError): self.submit(auth)
        self.assertEqual(self.writes,[])

    def test_unresolved_target(self):
        self.t.failure='lost'; self.assertEqual(self.t.submit()['status'],'OUTCOME_UNCERTAIN')
        with self.assertRaises(StateError): self.submit()
        self.assertEqual(self.writes,[])

    def test_bad_binding_revision(self):
        self.bind(); p=self.preview();p['request']['expected_binding_revision']+=1
        with self.assertRaises(StateError): prepare_task(self.t.scope,p['request'],self.t.evidence(),self.t.journal.bindings(),now=self.t.now,max_age=60)

    def test_native_schedule_rejected(self):
        self.bind();p=self.preview();p['request']['resource_specification']['schedule_id']=f.uid()
        with self.assertRaises(StateError): prepare_task(self.t.scope,p['request'],self.t.evidence(),self.t.journal.bindings(),now=self.t.now,max_age=60)

    def test_historical_visibility(self):
        self.bind();self.t.f.evidence['tasks'].append(dict(self.t.f.evidence['tasks'][0],id=f.uid(),trashed=True,status='new'))
        with self.assertRaises(InventoryError): self.submit()
        self.assertEqual(self.writes,[])

    def test_uncertain_outcomes(self):
        # Isolate each scenario in its own fixture via independent test instances below.
        self.bind(); self.failure='lost';self.assert_uncertain()

    def assert_uncertain(self):
        r=self.submit();self.assertEqual(r['status'],'OUTCOME_UNCERTAIN');self.assertIsNone(self.t.journal.bindings()[0]['task_id'])
        self.assertEqual(self.t.journal.unresolved_operations()[0]['state'],'OUTCOME_UNCERTAIN')
        with self.assertRaises(StateError): self.submit()
        self.assertEqual(len(self.writes),1)

    def test_bad_ack(self): self.bind();self.failure='bad_ack';self.assert_uncertain()
    def test_invisible(self): self.bind();self.failure='invisible';self.assert_uncertain()
    def test_inventory_drift(self): self.bind();self.failure='drift';self.assert_uncertain()
    def test_schedule_in_readback(self): self.bind();self.failure='schedule';self.assert_uncertain()
    def test_running_in_readback(self): self.bind();self.failure='active';self.assert_uncertain()
    def test_expired_readback(self): self.bind();self.failure='expired';self.assert_uncertain()

    def test_bad_ack_parser(self):
        for raw in ('<create_task_response status="201"/>','<create_target_response status="201"/>','<!DOCTYPE bad><create_task_response/>','<invalid>'):
            with self.subTest(raw=raw),self.assertRaises(StateError): parse_created_task(raw)

    def test_batch(self):
        self.t.obs.append(dict(endpoint_id=f.uid(),address='198.51.100.20',os='windows',revision=1))
        self.assertEqual(self.t.c.run_batch(self.t.provider,1,authorize=self.t.authorize)['status'],'COMPLETE')
        result=self.c.run_batch(self.t.provider,1,authorize=self.t.authorize)
        self.assertEqual(result['status'],'COMPLETE');self.assertEqual(len(result['outcomes']),2)
        self.assertTrue(all(b['task_id'] for b in self.t.journal.bindings()))
        self.assertEqual(self.c.run_batch(self.t.provider,1,authorize=self.t.authorize)['outcomes'],[])
        self.assertEqual(len(self.writes),2)

    def test_batch_uncertain(self):
        self.t.obs.append(dict(endpoint_id=f.uid(),address='198.51.100.20',os='windows',revision=1))
        self.t.c.run_batch(self.t.provider,1,authorize=self.t.authorize)
        self.failure='lost';result=self.c.run_batch(self.t.provider,1,authorize=self.t.authorize)
        self.assertEqual(result['status'],'OUTCOME_UNCERTAIN');self.assertEqual(len(self.writes),1)
