"""Real SQLite authority and signed proof integration, synthetic configuration/transport."""
import copy
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from authorization import Principal, PrincipalProvider, IdentityProvider, AuthorizationError
from configuration_authority import ConfigurationAuthorityStore
from configuration import validate_configuration
from state import canonical_json, StateError
import endpoint_enrollment as e

SCOPE={'customer_id':'fixture-tenant','environment':'test'}
NOW=1800000000

def configs():
    secret=dict(provider='fixture',reference='fixture')
    return {
      'deployment.json':dict(schema_version=1,paths={k:k for k in ('state','output','logs','audit')},grafana=dict(query_url='https://fixture.invalid/api/v1/query',authentication=secret,timeout_seconds=10),greenbone=dict(connection=dict(transport='unix_socket',socket_path='/fixture.sock',timeout_seconds=10),credentials={k:secret for k in ('inventory','provisioning','assessment','reporting')}),runtime=dict(adapter='docker_compose',compose_project_directory='/fixture',tools_service='fixture'),logging=dict(level='INFO',redact_secrets=True,structured_output=True)),
      'organization.json':dict(schema_version=1,organization=SCOPE.copy(),inventory=dict(scope_labels=SCOPE.copy(),identity_metric='endpoint_network_info',collection_timestamp_metric='endpoint_network_observed_timestamp_seconds',identity_labels=dict(endpoint_id='endpoint_id',hostname='hostname',address='ip',operating_system='os'))),
      'enrollment-policy.json':dict(schema_version=1,discovery=dict(enabled=True,supported_operating_systems=['windows','linux'],address_families=['ipv4']),identity=dict(require_stable_endpoint_id=True,require_unique_endpoint_id=True,require_unique_address_within_scope=True,require_hostname=True,require_operating_system=True,address_change_action='require_revalidation',identity_conflict_action='quarantine'),networks=dict(approved=['192.0.2.0/24']),authorization=dict(mode='manual',automatic_approval_enabled=False,default_scan_authorized=False,require_approved_network=True,explicit_denial_overrides_approval=True,pending_exception_overrides_automatic_approval=True),freshness=dict(max_sample_age_seconds=30,max_collection_age_seconds=60,max_enrollment_age_seconds=120),failure_handling=dict(stale_endpoint='withhold_endpoint',conflicting_endpoint='quarantine_endpoint',invalid_global_configuration='abort_workflow',unavailable_inventory='abort_workflow')),
      'assessment-policy.json':dict(schema_version=1,execution=dict(enabled=False,mode='dry_run',require_fresh_enrollment=True,require_scan_authorization=True,require_exact_target_scope=True,require_valid_resource_binding=True,require_audit_intent=True,prevent_duplicate_submission=True,retry_uncertain_submission=False),provisioning=dict(enabled=False,automatic_targets=False,automatic_tasks=False,automatic_deletion=False,adopt_existing_resources=False,require_managed_resource_ownership=True),scheduling=dict(enabled=False,provider='external',timezone='UTC',frequency='daily',start_time='03:00',missed_occurrence_action='skip',require_fresh_enrollment_per_batch=True),concurrency=dict(max_active_assessments=2,max_active_assessments_per_endpoint=1,prevent_overlapping_target_scope=True),inventory=dict(require_global_visibility=True,unmanaged_resource_action='evaluate_conflicts',unknown_resource_ownership_action='withhold_affected_assessment'),failure_handling=dict(endpoint_failure='continue_independent_endpoints',uncertain_submission='withhold_affected_scope',invalid_policy='abort_workflow',unavailable_audit='abort_workflow',untrusted_global_inventory='abort_workflow'),profile_selection=dict(default_profile='fixture',operating_system_overrides={})),
      'scan-profiles.json':dict(schema_version=1,profiles=[dict(profile_id='fixture',enabled=True,description='Synthetic profile',supported_operating_systems=['windows','linux'],scanner=dict(name='fixture',resolution='unique_inventory_match'),scan_configuration=dict(name='fixture',resolution='unique_inventory_match'),target=dict(port_list='fixture',alive_test='fixture',max_hosts_per_target=1,allow_excluded_hosts=False),authentication=dict(enabled=False,credential_reference=None),native_schedule_enabled=False)])}

class Principals(PrincipalProvider):
    def authenticate(self,credential):
        if credential!='fixture': raise AuthorizationError('Rejected')
        return self.principal
class Disabled(IdentityProvider):
    def verify(self,evidence): raise AuthorizationError('Disabled')
class Authority(e.EnrollmentOperations,ConfigurationAuthorityStore):
    def register_endpoint(self,*a,**k): raise AuthorizationError('Raw registration disabled')
    def authorize_active(self,*a,**k): raise AuthorizationError('Raw decision disabled')
class Resolver:
    def resolve(self,a): return None

class EndpointEnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.dir=tempfile.TemporaryDirectory();self.addCleanup(self.dir.cleanup)
        self.path=Path(self.dir.name)/'state.sqlite3';self.now=NOW
        self.principals=Principals();self.resolver=Resolver()
        self.store=Authority(self.path,SCOPE,principal_provider=self.principals,identity_provider=Disabled(),create=True,clock=lambda:self.now);self.addCleanup(self.store.close)
        self.cfg=configs();validate_configuration(self.cfg,operational=True)
        self.revision=self.store.record_configuration(self.cfg)
        self.actor('approver','configuration.approve');a=self.store.approve_configuration(self.revision,'fixture','test')
        self.actor('activator','configuration.activate');self.store.activate_configuration(self.revision,a['approval_id'],'fixture','test',0)
        self.actor('registrar',e.REGISTER)
        self.ids=[str(uuid4()),str(uuid4())];self.rows=[dict(endpoint_id=i,hostname=f'fixture-{n}',ip=f'192.0.2.{n+10}',os=os,**SCOPE) for n,(i,os) in enumerate(zip(self.ids,['windows','linux']))]
        self.sample=NOW-1;self.collected=NOW-2;self.calls=0
        self.keys={i:Ed25519PrivateKey.generate() for i in self.ids}
        self.trust=dict(schema_version=1,organization=SCOPE.copy(),public_keys={i:k.public_key().public_bytes_raw().hex() for i,k in self.keys.items()})
    def actor(self,name,*permissions): self.principals.principal=Principal(name,**SCOPE,permissions=frozenset(permissions),expires_at=self.now+300)
    def transport(self,url,expr,at,credential,timeout):
        self.calls+=1
        stamp=expr.startswith('timestamp(');col='observed_timestamp_seconds' in expr
        value=self.sample if stamp else self.collected if col else 1
        return dict(status='success',data=dict(resultType='vector',result=[dict(metric=dict(r),value=[at,value]) for r in self.rows]))
    def register(self): return self.store.register_discovered('fixture','Register fresh pending identities',1,self.revision,self.resolver,transport=self.transport)
    def proof(self,operation,revision,endpoint=0,**overrides):
        i=self.ids[endpoint];row=self.rows[endpoint]
        doc=dict(schema_version=1,operation=operation,configuration_generation=1,configuration_revision=self.revision,endpoint_revision=revision,evidence_id=str(uuid4()),endpoint_id=i,**SCOPE,address=row['ip'],operating_system=row['os'],observed_at=self.now-1,expires_at=self.now+20)
        doc.update(overrides);return dict(document=doc,signature=self.keys[i].sign(canonical_json(doc).encode()).hex())
    def decide(self,operation,revision,proof=None,endpoint=0,trust=None):
        self.store._identity_provider=e.SignedEndpointProof(trust or self.trust,scope=SCOPE,generation=1,revision=self.revision,operation=operation,endpoint_revision=revision)
        return self.store.decide_discovered('fixture','Independent endpoint decision',1,self.revision,self.resolver,operation,self.ids[endpoint],revision,proof or self.proof(operation,revision,endpoint),transport=self.transport)
    def test_mixed_os_atomic_pending_registration(self):
        r=self.register();self.assertEqual(r['registered_count'],2);self.assertEqual(r['registry_authorization_counts'],{'pending':2});self.assertFalse(r['assessment_execution_authorized']);self.assertTrue(all(not x['identity_verified'] for x in self.store.list_registry()))
    def test_repeat_does_not_duplicate_or_change(self):
        self.register();self.assertEqual(self.register()['registered_count'],0);self.assertEqual(len(self.store.list_registry()),2)
    def test_missing_permission(self):
        self.actor('reader','authority.read')
        with self.assertRaises(StateError): self.register()
        self.assertEqual(self.calls,0);self.assertEqual(self.store.list_registry(),[])
    def test_configuration_drift(self):
        self.revision='0'*64
        with self.assertRaises(StateError): self.register()
        self.assertEqual(self.calls,0)
    def test_stale_observations(self):
        self.collected-=100;self.assertEqual(self.register()['registered_count'],0)
    def test_conflicting_address(self):
        self.rows[1]['ip']=self.rows[0]['ip'];self.assertEqual(self.register()['registered_count'],0)
    def test_outside_network(self):
        self.rows[1]['ip']='198.51.100.10';self.assertEqual(self.register()['registered_count'],1)
    def test_address_already_reserved(self):
        self.register();self.rows=[dict(self.rows[0],endpoint_id=str(uuid4()),hostname='new')];self.assertEqual(self.register()['registered_count'],0)
    def test_rollback_partial_registration(self):
        self.store.db.execute("CREATE TRIGGER fixture_fail BEFORE INSERT ON endpoints WHEN NEW.operating_system='linux' BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(Exception): self.register()
        self.assertEqual(self.store.list_registry(),[])
    def test_expired_token_before_commit(self):
        original=self.transport
        def expire(*a):
            result=original(*a);self.now=NOW+301;return result
        self.transport=expire
        with self.assertRaises(Exception): self.register()
        self.assertEqual(self.store.list_registry(),[])
    def test_verify_then_approve(self):
        self.register();self.actor('verifier',e.PERMISSIONS['verify_identity']);r=self.decide('verify_identity',1);self.assertEqual((r['identity_verified'],r['authorization']),(True,'pending'))
        self.actor('endpoint-approver',e.PERMISSIONS['approve']);r=self.decide('approve',2);self.assertEqual(r['authorization'],'approved');self.assertFalse(r['assessment_execution_authorized'])
    def test_registrant_cannot_verify(self):
        self.register();self.actor('registrar',e.PERMISSIONS['verify_identity'])
        with self.assertRaises(StateError):self.decide('verify_identity',1)
        self.assertFalse(self.store.get_endpoint(self.ids[0])['identity_verified'])
    def test_verifier_cannot_approve(self):
        self.register();self.actor('verifier',e.PERMISSIONS['verify_identity']);self.decide('verify_identity',1);self.actor('verifier',e.PERMISSIONS['approve'])
        with self.assertRaises(StateError):self.decide('approve',2)
    def test_signature_tampering(self):
        self.register();self.actor('verifier',e.PERMISSIONS['verify_identity']);p=self.proof('verify_identity',1);p['document']['address']='192.0.2.44'
        with self.assertRaises(ValueError):self.decide('verify_identity',1,p)
    def test_wrong_key(self):
        self.register();self.actor('verifier',e.PERMISSIONS['verify_identity']);trust=copy.deepcopy(self.trust);trust['public_keys'][self.ids[0]]=Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
        with self.assertRaises(ValueError):self.decide('verify_identity',1,trust=trust)
    def test_wrong_operation(self):
        self.register();self.actor('verifier',e.PERMISSIONS['verify_identity'])
        with self.assertRaises(StateError):self.decide('verify_identity',1,self.proof('approve',1))
    def test_address_changed_after_registration(self):
        self.register();self.actor('verifier',e.PERMISSIONS['verify_identity']);self.rows[0]['ip']='192.0.2.99'
        with self.assertRaises(StateError):self.decide('verify_identity',1)
    def test_expired_signed_proof(self):
        self.register();self.actor('verifier',e.PERMISSIONS['verify_identity'])
        with self.assertRaises(AuthorizationError):self.decide('verify_identity',1,self.proof('verify_identity',1,observed_at=NOW-10,expires_at=NOW-1))
    def test_reused_evidence_id(self):
        self.register();self.actor('verifier',e.PERMISSIONS['verify_identity']);p=self.proof('verify_identity',1);self.decide('verify_identity',1,p)
        self.actor('endpoint-approver',e.PERMISSIONS['approve']);p2=self.proof('approve',2,evidence_id=p['document']['evidence_id'])
        with self.assertRaises(StateError):self.decide('approve',2,p2)
        self.assertEqual(self.store.get_endpoint(self.ids[0])['authorization'],'pending')
    def test_shared_key_rejected(self):
        self.trust['public_keys'][self.ids[1]]=self.trust['public_keys'][self.ids[0]]
        with self.assertRaises(StateError):e.SignedEndpointProof(self.trust,scope=SCOPE,generation=1,revision=self.revision,operation='verify_identity',endpoint_revision=1)
    def test_direct_unprotected_paths_disabled(self):
        with self.assertRaises(AuthorizationError):self.store.register_endpoint({})
        with self.assertRaises(AuthorizationError):self.store.authorize_active()

if __name__=='__main__':unittest.main()
