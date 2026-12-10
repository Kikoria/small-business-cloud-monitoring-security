"""Offline full target call path: real reconciliation, inventory and journal."""
import copy
import tempfile
import unittest
from pathlib import Path
from xml.etree.ElementTree import Element
from adapters.greenbone.inventory import InventoryError
from provisioning_state import ProvisioningStore
from target_operation import TargetOperationCoordinator
from state import digest, StateError
import test_greenbone_inventory_adapter as f


class PlannerFixture:
    def __init__(self, scope, observation, clock, catalog):
        self.scope, self.observation, self.clock = scope, observation, clock
        self.policy = dict(enabled=True, automatic_targets=True, automatic_tasks=True)
        self.profile = dict(enabled=True, supported_operating_systems=['windows','linux'],
            native_schedule_enabled=False, authentication={'enabled':False},
            target=dict(allow_excluded_hosts=False,max_hosts_per_target=1,port_list=catalog['port_lists'][0]['name'],alive_test='Consider Alive'),
            scanner={'name':catalog['scanners'][0]['name']}, scan_configuration={'name':catalog['scan_configurations'][0]['name']})
        self.revision = 'a'*64
    def build_plan(self, observations, generation):
        candidates = [dict(endpoint_id=o['endpoint_id'],address=o['address'],operating_system=o['os'],
            endpoint_revision=o['revision'],profile_id='fixture',profile=self.profile,profile_digest=digest(self.profile),
            assessment_eligible=True,assessment_execution_authorized=False) for o in observations]
        return copy.deepcopy(dict(organization=self.scope,configuration_generation=generation,configuration_revision=self.revision,
            registry_digest=digest(observations),plan_id=f.uid(),plan_digest=digest(candidates),valid_until=self.clock()+20,
            candidates=candidates,provisioning_policy=self.policy))
    def validate_plan(self, plan, observations):
        if plan['configuration_revision'] != self.revision or plan['registry_digest'] != digest(observations):
            raise StateError('Fixture state changed')
        return dict(valid=True,provisioning_authorized=False,assessment_execution_authorized=False)


class TargetOperationTests(unittest.TestCase):
    def setUp(self):
        self.f = f.GreenboneAdapterTests(); self.f.setUp()
        self.now = f.NOW
        self.scope = dict(customer_id='fixture',environment='test')
        self.obs = [dict(endpoint_id=f.uid(),address='192.0.2.30',os='linux',revision=1)]
        self.endpoint=self.obs[0]['endpoint_id']
        self.planner=PlannerFixture(self.scope,self.obs,self.clock,self.f.evidence)
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup)
        self.journal=ProvisioningStore(Path(d.name)/'journal.sqlite3',self.scope,create=True,clock=self.clock)
        self.addCleanup(self.journal.close)
        self.writes=[]; self.failure=None; self.auth_calls=[]
        self.f.client.create_target=self.create_target
        self.c=TargetOperationCoordinator(self.planner,self.journal,self.f.client,self.evidence,clock=self.clock)
    def clock(self): return self.now
    def evidence(self): return dict(copy.deepcopy(self.f.evidence),observed_at=self.now)
    def authorize(self,scope,request):
        self.assertEqual(scope,self.scope); self.auth_calls.append(copy.deepcopy(request)); return digest(request)
    def provider(self): return copy.deepcopy(self.obs)
    def submit(self,authorize=None,provider=None):
        return self.c.submit(provider or self.provider,1,self.endpoint,authorize=authorize or self.authorize)
    def create_target(self,**args):
        self.writes.append(copy.deepcopy(args))
        self.assertEqual(self.journal.unresolved_operations()[0]['state'],'SUBMISSION_STARTED')
        self.now+=1
        rid=f.uid(); spec=dict(hosts=args['hosts'],excluded_hosts=[],port_list_id=args['port_list_id'],alive_test=args['alive_test'],credential_ids=[])
        record=dict(id=rid,name=args['name'],trashed=False,**spec)
        self.f.evidence['targets'].append(record)
        old=self.f.responses['get_targets',False].findall('target')
        node=f.resource('target',rid,args['name'],{'hosts':','.join(args['hosts']),'exclude_hosts':'','alive_tests':args['alive_test'],'reverse_lookup_only':'0','reverse_lookup_unify':'0'},dict(port_list=args['port_list_id'],**{x+'_credential':'' for x in ('ssh','smb','esxi','snmp','krb5','ssh_elevate')}))
        self.f.responses['get_targets',False]=f.response('get_targets','target',old+[node])
        if self.failure=='lost': raise OSError('lost')
        if self.failure=='visibility': self.f.evidence['targets'].pop()
        if self.failure=='bad_ack': return Element('create_target_response',status='400')
        if self.failure=='expiry': self.now+=30
        return Element('create_target_response',status='201',id=rid)
    def test_preview_read_only(self):
        p=self.c.preview(self.provider,1,self.endpoint)
        self.assertEqual(p['arguments']['hosts'],['192.0.2.30']);self.assertEqual(p['request_digest'],digest(p['request']))
        self.assertFalse(p['provisioning_authorized']); self.assertEqual(self.writes,[]);self.assertEqual(self.journal.unresolved_operations(),[])
    def test_verified(self):
        result=self.submit(); self.assertEqual(result['status'],'VERIFIED'); self.assertEqual(len(self.writes),1)
        self.assertEqual(self.journal.bindings()[0]['target_id'],result['target_id']); self.assertIsNone(self.journal.bindings()[0]['task_id'])
        self.assertEqual(self.auth_calls[0],self.auth_calls[1]); self.assertFalse(result['assessment_execution_authorized'])
    def test_no_duplicate(self):
        self.submit()
        with self.assertRaises(StateError): self.submit()
        self.assertEqual(len(self.writes),1)
    def test_disabled_policy(self):
        self.planner.policy['automatic_targets']=False
        with self.assertRaises(StateError): self.submit()
        self.assertEqual(self.writes,[])
    def test_no_provider(self):
        with self.assertRaises(StateError): self.c.submit(self.provider,1,self.endpoint,authorize=None)
        self.assertEqual(self.writes,[])
    def test_denied(self):
        with self.assertRaises(StateError): self.submit(lambda s,r:False)
        self.assertEqual(self.writes,[]);self.assertEqual(self.journal.unresolved_operations(),[])
    def test_revoked(self):
        def auth(s,r):
            if self.auth_calls: return False
            return self.authorize(s,r)
        with self.assertRaises(StateError): self.submit(auth)
        self.assertEqual(self.writes,[]);self.assertEqual(self.journal.unresolved_operations(),[])
    def test_changed_configuration(self):
        def auth(s,r):
            if self.auth_calls: self.planner.revision='b'*64
            return self.authorize(s,r)
        with self.assertRaises(StateError): self.submit(auth)
        self.assertEqual(self.writes,[]);self.assertEqual(self.journal.unresolved_operations(),[])
    def test_changed_endpoint(self):
        def auth(s,r):
            if self.auth_calls: self.obs[0]['revision']+=1
            return self.authorize(s,r)
        with self.assertRaises(StateError): self.submit(auth)
        self.assertEqual(self.writes,[])
    def test_lost(self):
        self.failure='lost'; result=self.submit();self.assertEqual(result['status'],'OUTCOME_UNCERTAIN')
        self.assertEqual(self.journal.unresolved_operations()[0]['state'],'OUTCOME_UNCERTAIN');self.assertEqual(self.journal.bindings(),[])
        with self.assertRaises(StateError): self.submit()
        self.assertEqual(len(self.writes),1)
    def test_bad_ack(self):
        self.failure='bad_ack';self.assertEqual(self.submit()['status'],'OUTCOME_UNCERTAIN');self.assertEqual(self.journal.bindings(),[])
    def test_visibility_loss(self):
        self.failure='visibility';self.assertEqual(self.submit()['status'],'OUTCOME_UNCERTAIN');self.assertEqual(self.journal.bindings(),[])
    def test_expired_readback(self):
        self.failure='expiry';self.assertEqual(self.submit()['status'],'OUTCOME_UNCERTAIN');self.assertEqual(self.journal.bindings(),[])
    def test_history_omitted(self):
        self.f.evidence['tasks'].append(dict(self.f.evidence['tasks'][0],id=f.uid(),trashed=True,status='new'))
        with self.assertRaises(InventoryError): self.submit()
        self.assertEqual(self.writes,[])
    def test_overlap(self):
        self.obs[0]['address']=self.f.evidence['targets'][0]['hosts'][0]
        with self.assertRaises(StateError): self.submit()
        self.assertEqual(self.writes,[])
    def test_scope_mismatch(self):
        self.planner.scope=dict(customer_id='other',environment='test')
        with self.assertRaises(StateError): self.submit()
        self.assertEqual(self.writes,[])

    def test_batch_dynamic_selection(self):
        self.obs.append(dict(endpoint_id=f.uid(),address='198.51.100.10',os='windows',revision=1))
        result=self.c.run_batch(self.provider,1,authorize=self.authorize)
        self.assertEqual(result['status'],'COMPLETE')
        self.assertEqual({w['hosts'][0] for w in self.writes},{'192.0.2.30','198.51.100.10'})
        self.assertEqual(len(self.journal.bindings()),2)
        self.assertEqual(self.c.run_batch(self.provider,1,authorize=self.authorize)['outcomes'],[])
        self.assertEqual(len(self.writes),2)
    def test_batch_uncertain_stops(self):
        self.obs.append(dict(endpoint_id=f.uid(),address='198.51.100.10',os='windows',revision=1))
        self.failure='lost'
        result=self.c.run_batch(self.provider,1,authorize=self.authorize)
        self.assertEqual(result['status'],'OUTCOME_UNCERTAIN'); self.assertEqual(len(self.writes),1)
    def test_batch_disabled(self):
        self.planner.policy['enabled']=False
        self.assertEqual(self.c.run_batch(self.provider,1,authorize=self.authorize)['status'],'POLICY_DISABLED')
        self.assertEqual(self.writes,[])
