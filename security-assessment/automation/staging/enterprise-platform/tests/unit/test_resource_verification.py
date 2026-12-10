"""Offline verification with actual strict inventory, journal and reconciliation."""
import copy
import unittest
import test_task_operation as fixture
import test_greenbone_inventory_adapter as f
from resource_verification import ResourceVerifier
from adapters.greenbone.inventory import InventoryError
from state import StateError, digest


class ResourceVerificationTests(unittest.TestCase):
    def setUp(self):
        self.x = fixture.TaskOperationTests()
        self.x.setUp()
        self.addCleanup(self.x.doCleanups)
        self.t = self.x.t
        self.v = ResourceVerifier(self.t.planner, self.t.journal, self.t.f.client, self.t.evidence, clock=self.t.clock)

    def verify(self, provider=None, generation=1):
        return self.v.verify(provider or self.t.provider, generation)

    def bind(self):
        self.x.bind()
        self.assertEqual(self.x.submit()['status'], 'VERIFIED')
        self.task = self.t.journal.bindings()[0]['task_id']
        self.target = self.t.journal.bindings()[0]['target_id']

    def change_task(self, field, value, xml_tag=None, attr=False):
        next(r for r in self.t.f.evidence['tasks'] if r['id']==self.task)[field] = value
        node = next(r for r in self.t.f.responses['get_tasks',False].findall('task') if r.get('id')==self.task).find(xml_tag or field)
        if attr: node.set('id', value or '')
        else: node.text = value.title() if field == 'status' else value

    def test_idle(self):
        self.bind(); r=self.verify(); self.assertEqual(r['decisions'][0]['status'],'VERIFIED_IDLE')
        self.assertEqual(r['decisions'][0]['task_id'],self.task)
        self.assertEqual(r['decisions'][0]['target_id'],self.target)
        self.assertEqual(r['decisions'][0]['binding_revision'],2)
        self.assertEqual(r['decisions'][0]['task_status'],'new')

    def test_digest_and_no_authority(self):
        self.bind(); r=self.verify(); h=r.pop('verification_digest'); self.assertEqual(digest(r),h)
        for key in ('resources_modified','bindings_modified','provisioning_authorized','assessment_execution_authorized'):
            self.assertIs(r[key],False)
        self.assertLess(r['verified_at'],r['valid_until'])

    def test_read_only(self):
        self.bind(); before=self.t.journal.connection.total_changes
        b=self.t.journal.bindings(); w=(len(self.t.writes),len(self.x.writes)); self.verify()
        self.assertEqual(self.t.journal.connection.total_changes,before)
        self.assertEqual(self.t.journal.bindings(),b); self.assertEqual((len(self.t.writes),len(self.x.writes)),w)

    def test_missing_target(self):
        r=self.verify()['decisions'][0]; self.assertEqual(r['status'],'WITHHELD'); self.assertEqual(r['reconciliation_status'],'CREATE_TARGET_AND_TASK')

    def test_missing_task(self):
        self.x.bind(); r=self.verify()['decisions'][0]; self.assertEqual(r['reconciliation_status'],'CREATE_TASK'); self.assertEqual(r['status'],'WITHHELD')

    def test_active(self):
        self.bind(); self.change_task('status','running'); r=self.verify()
        self.assertEqual(r['decisions'][0]['status'],'VERIFIED_ACTIVE'); self.assertIn(self.task,r['active_task_ids'])

    def test_done(self):
        self.bind(); self.change_task('status','done'); self.assertEqual(self.verify()['decisions'][0]['status'],'VERIFIED_IDLE')

    def test_schedule(self):
        self.bind(); self.change_task('schedule_id',f.uid(),'schedule',True); self.assertEqual(self.verify()['decisions'][0]['status'],'WITHHELD')

    def test_endpoint_revision(self):
        self.bind(); self.t.obs[0]['revision']+=1; self.assertEqual(self.verify()['decisions'][0]['status'],'WITHHELD')

    def test_removed_endpoint(self):
        self.bind(); self.t.obs.clear(); self.assertEqual(self.verify()['decisions'],[])

    def test_hidden_task(self):
        self.bind(); self.t.f.evidence['tasks'].append(dict(self.t.f.evidence['tasks'][0],id=f.uid(),trashed=True,status='new'))
        with self.assertRaises(InventoryError): self.verify()

    def test_unresolved(self):
        self.x.bind(); self.x.failure='lost'; self.assertEqual(self.x.submit()['status'],'OUTCOME_UNCERTAIN')
        with self.assertRaises(StateError): self.verify()

    def test_scope(self):
        self.t.planner.scope={'customer_id':'other','environment':'test'}
        with self.assertRaises(StateError): self.verify()

    def test_bad_generation(self):
        with self.assertRaises(StateError): self.verify(generation=True)

    def test_drift_configuration(self):
        self.bind(); calls=[]
        def provider():
            if calls: self.t.planner.revision='b'*64
            calls.append(1); return self.t.provider()
        with self.assertRaises(StateError): self.verify(provider)

    def test_drift_status(self):
        self.bind(); calls=[]
        def provider():
            if calls: self.change_task('status','running')
            calls.append(1); return self.t.provider()
        with self.assertRaises(StateError): self.verify(provider)

    def test_drift_endpoint(self):
        self.bind(); calls=[]
        def provider():
            if calls: self.t.obs[0]['revision']+=1
            calls.append(1); return self.t.provider()
        with self.assertRaises(StateError): self.verify(provider)

    def test_expired_first(self):
        self.bind(); calls=[]
        def provider():
            if calls: self.t.now+=21
            calls.append(1); return self.t.provider()
        with self.assertRaises(StateError): self.verify(provider)

    def test_mixed_batch(self):
        self.t.obs.append(dict(endpoint_id=f.uid(),address='198.51.100.32',os='windows',revision=1))
        self.t.c.run_batch(self.t.provider,1,authorize=self.t.authorize)
        self.x.c.run_batch(self.t.provider,1,authorize=self.t.authorize)
        self.assertEqual([r['status'] for r in self.verify()['decisions']],['VERIFIED_IDLE','VERIFIED_IDLE'])

    def test_independent_endpoint_withheld(self):
        self.bind(); self.t.obs.append(dict(endpoint_id=f.uid(),address='198.51.100.32',os='windows',revision=1))
        self.assertEqual({r['status'] for r in self.verify()['decisions']},{'VERIFIED_IDLE','WITHHELD'})

    def test_clock_regression(self):
        self.bind(); calls=[]
        def provider():
            if calls: self.t.now-=1
            calls.append(1); return self.t.provider()
        with self.assertRaises(StateError): self.verify(provider)

    def test_drift_policy(self):
        self.bind(); calls=[]
        def provider():
            if calls: self.t.planner.policy['automatic_tasks']=False
            calls.append(1); return self.t.provider()
        with self.assertRaises(StateError): self.verify(provider)
