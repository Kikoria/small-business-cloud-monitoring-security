import copy,json,unittest
from uuid import uuid4
from unittest.mock import patch
import test_permission_execution_authority as fixture
from state import digest,canonical_json,StateError
from adapters.greenbone.permission_initialization import digest as row_digest
import permission_execution_evidence as ev
import permission_execution_reservation as res
import permission_execution_authority as auth
import permission_execution_policy as pol
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class ReservationTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.ExecutionTests();self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.store=self.f.store; self.clock=self.f.clock
        self.clock.actor(self.f.submitter,pol.SUBMIT,fixture.AUDIT_PERMISSION)
        self.authorization=self.f.grant(); self.clock.now+=1
        self.evidence=copy.deepcopy(self.f.evidence);self.evidence['nonce']=str(uuid4());self.evidence['observed_at']=self.clock.now
    def initialize(self): return res.initialize(self.store,'migration','initialize reservation')
    def reserve(self,credential=None,env=None,h=None):
        a=self.authorization
        return res.reserve(self.store,a['authorization_id'],h or a['authorization_sha256'],env or self.f.envelope(self.evidence),credential or self.f.submitter,'reserve non-executable hold')
    def count(self):return self.store.db.execute('SELECT count(*) FROM '+res.TABLE).fetchone()[0]
    def test_schema_explicit(self):
        with self.assertRaises(StateError):self.reserve()
        self.initialize()
        with self.assertRaises(StateError):self.initialize()
    def test_schema_unauthorized(self):
        with self.assertRaises(StateError):res.initialize(self.store,self.f.submitter,'not initializer')
        self.assertFalse(res.schema(self.store,required=False))
    def test_durable_hold(self):
        self.initialize();r=self.reserve();self.assertEqual(r['state'],'HELD_NO_TRANSPORT');self.assertEqual(len(r['operation_sha256']),17);self.assertFalse(r['live_submission_enabled']);self.assertFalse(r['permission_application_authorized']);self.assertEqual(json.loads(self.store.db.execute('SELECT document FROM '+res.TABLE).fetchone()[0]),r)
    def test_replay(self):
        self.initialize(); self.reserve()
        self.evidence['nonce']=str(uuid4())
        with self.assertRaises(StateError):self.reserve()
        self.assertEqual(self.count(),1)
    def test_wrong_submitter(self):
        self.initialize();self.clock.actor('other',pol.SUBMIT,fixture.AUDIT_PERMISSION)
        with self.assertRaises(StateError):self.reserve(credential='other')
        self.assertEqual(self.count(),0)
    def test_missing_audit_scope(self):
        self.initialize();self.clock.actor(self.f.submitter,pol.SUBMIT)
        with self.assertRaises(StateError):self.reserve()
    def test_expired_authorization(self):
        self.initialize();self.clock.now=self.authorization['expires_at']+1
        with self.assertRaises(StateError):self.reserve()
    def test_original_nonce_reuse(self):
        self.initialize()
        with self.assertRaises(StateError):self.reserve(env=self.f.envelope())
    def test_bad_signature(self):
        self.initialize()
        with self.assertRaises(ValueError):self.reserve(env=self.f.envelope(self.evidence,key=Ed25519PrivateKey.generate()))
    def test_stale_evidence(self):
        self.initialize();self.evidence['observed_at']-=61
        with self.assertRaises(ValueError):self.reserve()
    def test_changed_role(self):
        self.initialize();self.evidence['role']['member_count']=1
        with self.assertRaises(ValueError):self.reserve()
    def test_authorization_digest(self):
        self.initialize()
        with self.assertRaises(StateError):self.reserve(h='0'*64)
    def test_rehashed_operation_tamper(self):
        self.initialize();a=copy.deepcopy(self.authorization);a['operations'][0]['operation']['command']='get_tasks';a.pop('authorization_sha256');a['authorization_sha256']=digest(a)
        self.store.db.execute('UPDATE '+auth.TABLE+' SET document=?',(canonical_json(a),))
        with self.assertRaises(StateError):self.reserve(h=a['authorization_sha256'])
    def test_config_drift(self):
        self.initialize();cfg=copy.deepcopy(self.f.cfg);cfg['assessment-policy.json']['scheduling']['start_time']='05:00';self.f.activate(cfg,3)
        with self.assertRaises(StateError):self.reserve()
    def test_commit_expiry_rolls_back(self):
        self.initialize();real=self.store._check_expiration
        def expire(principal,started):
            if self.count():self.clock.now=self.authorization['expires_at']
            return real(principal,started)
        with patch.object(self.store,'_check_expiration',side_effect=expire),self.assertRaises(StateError):self.reserve()
        self.assertEqual(self.count(),0)

class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.ExecutionTests();self.f.setUp();self.addCleanup(self.f.doCleanups)
        f=self.f;self.m=copy.deepcopy(f.manifest)
        self.s={k:[] for k in ev.COLLECTIONS};self.s.update(schema_version=1,read_only='on',observed_at=f.clock.now)
        self.s['users']=[dict(id=1,uuid=f.f.owner,name='synthetic owner',owner=None)]
        self.s['roles']=[dict(id=2,uuid=f.role,name=f.cfg['permission-policy.json']['inventory']['role_name'],owner=1)]
        self.s['resources']=[dict(id=i+10,uuid=r['resource_uuid'],resource_type=r['resource_type'],owner=1,trashed=False) for i,r in enumerate(f.policy['resources'])]
        self.m['sql_inventory_sha256']=digest({k:sorted(row_digest(r) for r in self.s[k]) for k in ev.COLLECTIONS});self.m.pop('manifest_sha256');self.m['manifest_sha256']=digest(self.m)
    def sign(self,key=None):
        f=self.f;return ev.attest(canonical_json(self.s).encode(),self.m,f.policy,f.cfg['permission-policy.json'],organization=f.store.organization,generation=3,revision=f.rev,key=key or f.key,now=f.clock.now)
    def test_sign_observed_snapshot(self):
        e=self.sign();f=self.f;self.assertEqual(len(e['document']['resources']),17);self.assertEqual(pol.verify_evidence(e,policy=f.policy,organization=f.store.organization,generation=3,revision=f.rev,manifest=self.m,now=f.clock.now),digest(e));self.assertNotEqual(e['document']['nonce'],self.sign()['document']['nonce'])
    def test_wrong_key(self):
        with self.assertRaises(ValueError):self.sign(Ed25519PrivateKey.generate())
    def test_writeable(self):
        self.s['read_only']='off'
        with self.assertRaises(ValueError):self.sign()
    def test_stale(self):
        self.s['observed_at']-=61
        with self.assertRaises(ValueError):self.sign()
    def test_ambiguous_role(self):
        self.s['roles'].append(dict(id=3,uuid=str(uuid4()),name=self.s['roles'][0]['name'],owner=1))
        with self.assertRaises(ValueError):self.sign()
    def test_role_membership(self):
        self.s['role_memberships']=[dict(role=2,user=1)]
        with self.assertRaises(ValueError):self.sign()
    def test_existing_grant(self):
        self.s['permissions']=[dict(subject_type='role',subject=2)]
        with self.assertRaises(ValueError):self.sign()
    def test_trash(self):
        self.s['resources'][0]['trashed']=True
        with self.assertRaises(ValueError):self.sign()
    def test_unrelated_drift(self):
        self.s['groups']=[dict(id=9,uuid=str(uuid4()),name='unrelated',owner=1)]
        with self.assertRaises(ValueError):self.sign()
    def test_owner(self):
        self.s['resources'][0]['owner']=3
        with self.assertRaises(ValueError):self.sign()
    def test_duplicate_resource(self):
        self.s['resources'].append(copy.deepcopy(self.s['resources'][0]))
        with self.assertRaises(ValueError):self.sign()
class DeltaTests(unittest.TestCase):
    def setUp(self):
        import permission_execution_delta as delta
        self.delta=delta; self.f=EvidenceTests(); self.f.setUp(); self.addCleanup(self.f.doCleanups)
        self.after=copy.deepcopy(self.f.s);self.after['observed_at']+=1;self.ids=[]
    def add(self,n):
        for i in range(len(self.ids),n):
            op=self.f.m['operations'][i]['operation']; uid=str(uuid4());self.ids.append(uid)
            target=next(r for r in self.after['resources'] if r['uuid']==op['resource_id'])
            self.after['permissions'].append(dict(uuid=uid,name=op['command'],owner=1,resource_type=op['resource_type'],resource=target['id'],resource_uuid=op['resource_id'],resource_location=0,subject_type='role',subject=2,subject_location=0))
    def reconcile(self):
        f=self.f.f;return self.delta.reconcile_prefix(canonical_json(self.f.s).encode(),canonical_json(self.after).encode(),self.f.m,f.policy,f.cfg['permission-policy.json'],self.ids,mutation_owner_uuid=f.f.owner,now=f.clock.now+1)
    def test_every_prefix(self):
        for n in range(18):
            self.add(n);r=self.reconcile();self.assertEqual(r['verified_prefix_count'],n);self.assertEqual(r['remaining_count'],17-n);self.assertFalse(r['effective_access_verified'])
    def test_unexpected_extra_permission(self):
        self.add(2);self.ids.pop()
        with self.assertRaises(ValueError):self.reconcile()
    def test_missing_acknowledgement(self):
        self.add(1);self.after['permissions'].clear()
        with self.assertRaises(ValueError):self.reconcile()
    def test_wrong_subject(self):
        self.add(1);self.after['permissions'][0]['subject']=1
        with self.assertRaises(ValueError):self.reconcile()
    def test_wrong_location(self):
        self.add(1);self.after['permissions'][0]['resource_location']=1
        with self.assertRaises(ValueError):self.reconcile()
    def test_wrong_resource_id(self):
        self.add(1);self.after['permissions'][0]['resource']=999
        with self.assertRaises(ValueError):self.reconcile()
    def test_membership_drift(self):
        self.add(1);self.after['role_memberships']=[dict(role=2,user=1)]
        with self.assertRaises(ValueError):self.reconcile()
    def test_reordered_acknowledgement(self):
        self.add(2);self.ids.reverse()
        with self.assertRaises(ValueError):self.reconcile()
    def test_duplicate_acknowledgement(self):
        self.add(2);self.ids[1]=self.ids[0]
        with self.assertRaises(ValueError):self.reconcile()
    def test_stale_poststate(self):
        self.add(1);self.after['observed_at']-=61
        with self.assertRaises(ValueError):self.reconcile()
    def test_existing_permission_removed(self):
        old=dict(uuid=str(uuid4()),name='get_users',owner=1,resource_type='user',resource=1,resource_uuid=self.f.f.f.owner,resource_location=0,subject_type='user',subject=1,subject_location=0)
        self.f.s['permissions'].append(old)
        self.f.m['sql_inventory_sha256']=digest({k:sorted(row_digest(r) for r in self.f.s[k]) for k in ev.COLLECTIONS});self.f.m.pop('manifest_sha256');self.f.m['manifest_sha256']=digest(self.f.m)
        with self.assertRaises(ValueError):self.reconcile()
if __name__=='__main__':unittest.main()
