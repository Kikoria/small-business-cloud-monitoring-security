import copy
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4
from adapters.greenbone.target_provisioning import prepare_target, parse_created_target, verify_created_target
from provisioning_state import ProvisioningStore
from state import StateError


def uid(): return str(uuid4())


class TargetContractTests(unittest.TestCase):
    def setUp(self):
        self.scope = dict(customer_id='fixture', environment='test')
        self.port, self.rid = uid(), uid()
        self.now = 1002
        self.request = dict(endpoint_id=uid(), endpoint_revision=1, address='192.0.2.4',
            profile_digest='a'*64, configuration_generation=1, configuration_revision='b'*64,
            reconciliation_digest='c'*64, valid_until=1010, resource_kind='target',
            expected_binding_revision=0, resource_specification=dict(hosts=['192.0.2.4'],
                excluded_hosts=[], port_list_id=self.port, alive_test='Consider Alive', credential_ids=[]))
        self.before = dict(schema_version=1, observed_at=1000, complete=True, global_visibility=True,
            scanners=[], scan_configurations=[], port_lists=[dict(id=self.port,name='Fixture ports')], targets=[], tasks=[])
        self.kw = dict(now=self.now,max_age=60)
        self.args = prepare_target(self.scope,self.request,self.before,**self.kw)
        self.after = copy.deepcopy(self.before)
        self.after['observed_at']=1001
        self.after['targets']=[dict(id=self.rid,name=self.args['name'],trashed=False,**self.request['resource_specification'])]
        self.response=f'<create_target_response status="201" id="{self.rid}"/>'
    def prepare(self): return prepare_target(self.scope,self.request,self.before,**self.kw)
    def verify(self): return verify_created_target(self.scope,self.request,self.before,self.after,self.response,**self.kw)
    def test_prepare(self):
        self.assertEqual(self.args['hosts'],[self.request['address']]); self.assertFalse(self.args['reverse_lookup_only'])
        self.assertEqual(set(self.args),{'name','hosts','port_list_id','alive_test','reverse_lookup_only','reverse_lookup_unify'})
    def test_dynamic_address(self):
        self.request['address']='198.51.100.7'; self.request['resource_specification']['hosts']=['198.51.100.7']
        self.assertEqual(self.prepare()['hosts'],['198.51.100.7'])
    def test_ack(self): self.assertEqual(parse_created_target(self.response),self.rid)
    def test_bad_ack(self):
        for r in ['<create_target_response status="400"/>','<get_targets_response status="201"/>','<create_target_response status="201" id="bad"/>','<!DOCTYPE x><x/>']:
            with self.subTest(r=r), self.assertRaises(StateError): parse_created_target(r)
    def test_valid_readback(self):
        r=self.verify(); self.assertEqual(r['resource_id'],self.rid); self.assertFalse(r['provisioning_authorized'])
        self.assertFalse(r['assessment_execution_authorized'])
    def test_scope_mismatch(self):
        self.after['targets'][0]['hosts']=['192.0.2.5']
        with self.assertRaises(StateError): self.verify()
    def test_credential_mismatch(self):
        self.after['targets'][0]['credential_ids']=[uid()]
        with self.assertRaises(StateError): self.verify()
    def test_extra_target(self):
        self.after['targets'].append(dict(self.after['targets'][0],id=uid(),name='extra'))
        with self.assertRaises(StateError): self.verify()
    def test_expiration(self):
        self.kw['now']=1010
        with self.assertRaises(StateError): self.prepare()
    def test_global_visibility(self):
        self.before['global_visibility']=False
        with self.assertRaises(StateError): self.prepare()
    def test_readback_visibility(self):
        self.after['global_visibility']=False
        with self.assertRaises(StateError): self.verify()
    def test_readback_not_newer(self):
        self.after['observed_at']=self.before['observed_at']
        with self.assertRaises(StateError): self.verify()
    def test_overlap(self):
        self.before['targets']=[dict(self.after['targets'][0],name='unmanaged',hosts=['192.0.2.0/24'])]
        with self.assertRaises(StateError): self.prepare()
    def test_name_collision_in_trash(self):
        self.before['targets']=[dict(self.after['targets'][0],trashed=True)]
        with self.assertRaises(StateError): self.prepare()
    def test_catalog_drift(self):
        self.after['port_lists'].append(dict(id=uid(),name='extra'))
        with self.assertRaises(StateError): self.verify()
    def test_port_unavailable(self):
        self.before['port_lists']=[]
        with self.assertRaises(StateError): self.prepare()
    def test_request_scope_widening(self):
        self.request['resource_specification']['hosts'].append('192.0.2.5')
        with self.assertRaises(StateError): self.prepare()
    def test_preserves_inputs(self):
        snap=copy.deepcopy((self.scope,self.request,self.before,self.after)); self.verify()
        self.assertEqual(snap,(self.scope,self.request,self.before,self.after))
    def test_existing_journal_integration(self):
        with tempfile.TemporaryDirectory() as d:
            store=ProvisioningStore(Path(d)/'journal.sqlite3',self.scope,create=True,clock=lambda:self.now)
            try:
                op=store.reserve(self.request)['operation_id']; store.mark_submission_started(op)
                result=self.verify(); store.record_verified(op,result['resource_id'],result['specification'])
                self.assertEqual(store.bindings()[0]['target_id'],self.rid)
                self.assertIsNone(store.bindings()[0]['task_id'])
                self.assertEqual(store.unresolved_operations(),[])
            finally: store.close()
    def test_uncertain_readback_retains_hold(self):
        with tempfile.TemporaryDirectory() as d:
            store=ProvisioningStore(Path(d)/'journal.sqlite3',self.scope,create=True,clock=lambda:self.now)
            try:
                op=store.reserve(self.request)['operation_id']; store.mark_submission_started(op)
                self.after['targets']=[]
                with self.assertRaises(StateError): self.verify()
                store.mark_uncertain(op,'Synthetic readback mismatch')
                self.assertEqual(len(store.unresolved_operations()),1)
                self.assertEqual(store.bindings(),[])
                with self.assertRaises(StateError): store.reserve(self.request)
            finally: store.close()
