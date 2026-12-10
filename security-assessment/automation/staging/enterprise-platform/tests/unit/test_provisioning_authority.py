"""Fixture-only integration: actual registry, planner, strict inventory and journal."""
import copy
import unittest
from pathlib import Path
from state import digest, StateError
from provisioning_state import ProvisioningStore
from provisioning_authority import CreationAuthority, PERMISSION
from assessment_planner import AssessmentPlanner
from target_operation import TargetOperationCoordinator
from task_operation import TaskOperationCoordinator
from adapters.greenbone.inventory import GreenboneInventory
from unified_enrollment import discover
import test_endpoint_enrollment as enrollment
import test_greenbone_inventory_adapter as inv


class CreationAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.e=enrollment.EndpointEnrollmentTests(); self.e.setUp(); self.addCleanup(self.e.doCleanups)
        self.e.register(); self.e.actor('verifier','endpoint.identity.verify');self.e.decide('verify_identity',1)
        self.e.actor('endpoint-approver','endpoint.authorization.approve'); self.e.decide('approve',2)
        self.f=inv.GreenboneAdapterTests(); self.f.setUp()
        cfg=copy.deepcopy(self.e.cfg); p=cfg['scan-profiles.json']['profiles'][0]
        p['target'].update(port_list='Ports',alive_test='Consider Alive');p['scanner']['name']='Scanner';p['scan_configuration']['name']='Profile'
        cfg['assessment-policy.json']['provisioning'].update(enabled=True,automatic_targets=True,automatic_tasks=True)
        self.cfg=cfg; self.rev=self.e.store.record_configuration(cfg)
        self.e.actor('config-approver','configuration.approve'); a=self.e.store.approve_configuration(self.rev,'fixture','test')
        self.e.actor('config-activator','configuration.activate');self.e.store.activate_configuration(self.rev,a['approval_id'],'fixture','test',1)
        self.e.actor('creation-authorizer',PERMISSION)
        self.j=ProvisioningStore(Path(self.e.dir.name)/'provisioning.sqlite3',enrollment.SCOPE,create=True,clock=self.clock);self.addCleanup(self.j.close)
        self.inventory=GreenboneInventory(self.f.client,self.evidence,clock=self.clock)
        self.confirmations=[];self.accesses=[]
        self.confirm_ok=True;self.access_ok=True;self.wrong_user=False;self.stale=False
        self.authority=self.make_authority()
        self.c=TargetOperationCoordinator(AssessmentPlanner(self.e.store,clock=self.clock),self.j,self.f.client,self.evidence,clock=self.clock)
        self.request=self.c.preview(self.observations,2,self.e.ids[0])['request']
    def clock(self):return self.e.now
    def observations(self):return discover(self.cfg,self.e.resolver,clock=self.clock,transport=self.e.transport)[0]
    def evidence(self):return dict(copy.deepcopy(self.f.evidence),observed_at=self.clock())
    def confirm(self,request,h):self.confirmations.append((request,h));return self.confirm_ok
    def access(self,scope,request,username):
        self.accesses.append(request)
        return dict(organization=scope,request_digest=digest(request),username='other' if self.wrong_user else username,observed_at=self.clock()-61 if self.stale else self.clock(),effective_access_verified=self.access_ok)
    def make_authority(self):return CreationAuthority(self.e.store,self.j,'fixture',self.observations,self.inventory,self.access,self.confirm,username='fixture-writer',expected_actor='creation-authorizer',clock=self.clock)
    def authorize(self,r=None):return self.authority(enrollment.SCOPE,r or self.request)
    def reserve(self):return self.j.reserve(self.request)['operation_id']
    def test_exact_request_twice(self):
        self.assertEqual(self.authorize(),digest(self.request));self.reserve();self.assertEqual(self.authorize(),digest(self.request));self.assertEqual(len(self.confirmations),1);self.assertEqual(len(self.accesses),2)
        with self.assertRaises(StateError):self.authorize()
    def test_missing_role(self):
        self.e.actor('creation-authorizer','authority.read')
        with self.assertRaises(StateError):self.authorize()
    def test_wrong_actor(self):
        self.e.actor('another',PERMISSION)
        with self.assertRaises(StateError):self.authorize()
    def test_extra_permission(self):
        self.e.actor('creation-authorizer',PERMISSION,'authority.read')
        with self.assertRaises(StateError):self.authorize()
    def test_declined(self):
        self.confirm_ok=False
        with self.assertRaises(StateError):self.authorize()
        self.assertFalse(self.accesses)
    def test_access_denied(self):
        self.access_ok=False
        with self.assertRaises(StateError):self.authorize()
    def test_access_wrong_user(self):
        self.wrong_user=True
        with self.assertRaises(StateError):self.authorize()
    def test_access_stale(self):
        self.stale=True
        with self.assertRaises(StateError):self.authorize()
    def test_changed_specification(self):
        r=copy.deepcopy(self.request);r['resource_specification']['port_list_id']=inv.uid()
        with self.assertRaises(StateError):self.authorize(r)
        self.assertFalse(self.confirmations)
    def test_generation_drift(self):
        r=dict(self.request,configuration_generation=1)
        with self.assertRaises(StateError):self.authorize(r)
    def test_second_authorization_access_lost(self):
        self.authorize();self.reserve();self.access_ok=False
        with self.assertRaises(StateError):self.authorize()
    def test_wrong_reserved_request(self):
        self.authorize();self.j.reserve(dict(self.request,reconciliation_digest='b'*64))
        with self.assertRaises(StateError):self.authorize()
    def test_expired(self):
        self.e.now=self.request['valid_until']
        with self.assertRaises(StateError):self.authorize()
    def test_unapproved_endpoint(self):
        r=dict(self.request,endpoint_id=self.e.ids[1],endpoint_revision=1,address=self.e.rows[1]['ip']);r['resource_specification']=dict(r['resource_specification'],hosts=[r['address']])
        with self.assertRaises(StateError):self.authorize(r)
    def test_strict_inventory_required(self):
        self.f.evidence['tasks'].append(dict(self.f.evidence['tasks'][0],id=inv.uid(),trashed=True))
        with self.assertRaises(Exception):self.authorize()
        self.assertFalse(self.confirmations)
    def test_first_call_with_unresolved(self):
        self.reserve()
        with self.assertRaises(StateError):self.authorize()
    def test_reservation_changed(self):
        self.authorize(); self.reserve(); r=dict(self.request,reconciliation_digest='c'*64)
        with self.assertRaises(StateError):self.authorize(r)
    def test_real_coordinators_target_and_task(self):
        import test_target_operation as target
        import test_task_operation as task
        from types import SimpleNamespace
        fixture=target.TargetOperationTests(); fixture.f=self.f;fixture.journal=self.j;fixture.now=self.clock();fixture.writes=[];fixture.failure=None
        def create_target(**kwargs):
            result=fixture.create_target(**kwargs);self.e.now=fixture.now;return result
        self.f.client.create_target=create_target
        first=self.c.submit(self.observations,2,self.e.ids[0],authorize=self.authority)
        self.assertEqual(first['status'],'VERIFIED');self.assertEqual(len(fixture.writes),1)
        second=task.TaskOperationTests();second.t=fixture;second.writes=[];second.failure=None
        def create_task(**kwargs):
            result=second.create_task(**kwargs);self.e.now=fixture.now;return result
        self.f.client.create_task=create_task
        coordinator=TaskOperationCoordinator(AssessmentPlanner(self.e.store,clock=self.clock),self.j,self.f.client,self.evidence,clock=self.clock)
        outcome=coordinator.submit(self.observations,2,self.e.ids[0],authorize=self.make_authority())
        self.assertEqual(outcome['status'],'VERIFIED');self.assertEqual(len(second.writes),1)
        self.assertEqual(self.j.bindings()[0]['task_id'],outcome['task_id'])
        self.assertFalse(outcome['assessment_execution_authorized'])
    def test_independent_actor(self):
        self.e.actor('endpoint-approver',PERMISSION);self.authority.actor='endpoint-approver'
        with self.assertRaises(StateError):self.authorize()
    def test_independent_configuration_actor(self):
        self.e.actor('config-activator',PERMISSION);self.authority.actor='config-activator'
        with self.assertRaises(StateError):self.authorize()
    def test_authorization_audit_persisted(self):
        import json
        self.authorize(); op=self.reserve(); self.authorize()
        events=self.j.audit_events(op);self.assertEqual([e['event_type'] for e in events],['INTENT_RECORDED','CREATION_AUTHORIZED'])
        row=json.loads(events[1]['details_json']);self.assertEqual(row['actor'],'creation-authorizer');self.assertEqual(row['request_digest'],digest(self.request));self.assertFalse(row['assessment_execution_authorized'])
    def test_authorization_audit_failure_blocks(self):
        self.authorize();op=self.reserve()
        self.j.connection.execute("CREATE TRIGGER reject_authorization BEFORE INSERT ON audit_events WHEN NEW.event_type='CREATION_AUTHORIZED' BEGIN SELECT RAISE(ABORT,'fixture'); END")
        self.j.connection.commit()
        with self.assertRaises(Exception):self.authorize()
        self.assertEqual([e['event_type'] for e in self.j.audit_events(op)],['INTENT_RECORDED'])
        with self.assertRaises(StateError):self.authorize()
