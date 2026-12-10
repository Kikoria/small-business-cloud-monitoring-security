import copy,json,unittest
from uuid import uuid4
from unittest.mock import patch
from state import canonical_json,digest,StateError
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_permission_execution_reservation as fixture
import permission_execution_policy as pol
import permission_execution_evidence as ev
import permission_execution_reservation as res
import permission_execution_prefix as prefix
import permission_execution_lifecycle as life
import permission_exact_review as exact
from adapters.greenbone.permission_initialization import digest as row_digest

class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.e=fixture.EvidenceTests();self.e.setUp();self.addCleanup(self.e.doCleanups)
        f=self.f=self.e.f;self.store=f.store;self.clock=f.clock
        self.clock.actor(f.submitter,pol.SUBMIT,fixture.fixture.AUDIT_PERMISSION)
        # Create an independent review whose manifest binds actual synthetic SQL rows.
        pub=copy.deepcopy(f.pub);pub['publication_id']=str(uuid4());pub.pop('publication_sha256');pub['publication_sha256']=digest(pub)
        self.store.register_review(pub,'registrar','register lifecycle review');self.store.decide_review(pub['publication_id'],pub['publication_sha256'],'approve','approver','approve lifecycle review')
        selection=exact.preview(self.store,pub['publication_id'],pub['publication_sha256'],f.ids,'reader')
        self.m=copy.deepcopy(self.e.m);self.m['selection']=selection;self.m.pop('manifest_sha256');self.m['manifest_sha256']=digest(self.m)
        exact.record(self.store,pub['publication_id'],pub['publication_sha256'],f.ids,selection['selection_sha256'],'operator','Role-bound resource review only; manifest SHA256 '+self.m['manifest_sha256'])
        self.before=copy.deepcopy(self.e.s);self.clock.now+=1;self.before['observed_at']=self.clock.now
        self.after=copy.deepcopy(self.before);self.ids=[]
        auth=self.grant(pub['publication_id']);self.clock.now+=1;self.after['observed_at']=self.clock.now
        res.initialize(self.store,'migration','reservation schema')
        self.r=res.reserve(self.store,auth['authorization_id'],auth['authorization_sha256'],self.sign_empty(self.after),f.submitter,'rehearsal hold')
        self.rid=self.r['reservation_id'];self.clock.now+=1;self.after['observed_at']=self.clock.now
        life.initialize(self.store,'migration','rehearsal schema')
    def sign_empty(self,s):
        f=self.f;return ev.attest(canonical_json(s).encode(),self.m,f.policy,f.cfg['permission-policy.json'],organization=self.store.organization,generation=3,revision=f.rev,key=f.key,now=self.clock.now)
    def grant(self,pub):
        import permission_execution_authority as auth
        return auth.authorize(self.store,pub,self.m,self.sign_empty(self.before),self.f.authorizer,'lifecycle authorization')
    def signed(self,ids=None,key=None):
        f=self.f;return prefix.attest(canonical_json(self.before).encode(),canonical_json(self.after).encode(),reservation=self.r,manifest=self.m,policy=f.policy,review=f.cfg['permission-policy.json'],organization=self.store.organization,ids=self.ids if ids is None else ids,owner=f.f.owner,key=key or f.key,now=self.clock.now,minimum_observed_at=self.r['reserved_at'])
    def start(self,envelope=None,actor=None):return life.begin_rehearsal(self.store,self.rid,envelope or self.signed(),actor or self.f.submitter,'simulate start')
    def xml(self,uid=None):
        op=self.m['operations'][len(self.ids)]['operation'];uid=uid or str(uuid4());return uid,f'<create_permission_response status="201" id="{uid}"/>',f'<get_permissions_response status="200"><permission id="{uid}"><name>{op["command"]}</name><resource id="{op["resource_id"]}"><type>{op["resource_type"]}</type></resource><subject id="{op["subject_id"]}"><type>role</type></subject></permission></get_permissions_response>'
    def ack(self,xml=None):
        uid,create,read=xml or self.xml();life.acknowledge_rehearsal(self.store,self.rid,create,read,self.f.submitter,'simulate acknowledgement');return uid
    def add(self,uid):
        op=self.m['operations'][len(self.ids)]['operation'];self.ids.append(uid);target=next(r for r in self.after['resources'] if r['uuid']==op['resource_id']);self.after['permissions'].append(dict(uuid=uid,name=op['command'],owner=1,resource_type=op['resource_type'],resource=target['id'],resource_uuid=op['resource_id'],resource_location=0,subject_type='role',subject=2,subject_location=0));self.clock.now+=1;self.after['observed_at']=self.clock.now
    def verify(self,envelope=None):return life.verify_rehearsal(self.store,self.rid,envelope or self.signed(),self.f.submitter,'simulate verify')
    def status(self):return life.status(self.store,self.rid,self.f.submitter,'inspect rehearsal')
    def recover(self):return life.recover_rehearsal(self.store,self.rid,self.f.submitter,'reconcile without retry')
    def test_full_17(self):
        for i in range(17):
            if i: self.clock.now+=1;self.after['observed_at']=self.clock.now
            self.start();self.add(self.ack());self.verify()
        r=self.status();self.assertEqual((r['phase'],r['verified_count'],r['event_count']),('COMPLETE',17,51));self.assertFalse(r['live_submission_enabled']);self.assertFalse(r['effective_access_verified']);self.assertEqual(json.loads(self.store.db.execute('SELECT document FROM '+res.TABLE).fetchone()[0])['state'],'HELD_NO_TRANSPORT')
        with self.assertRaises(StateError):self.start()
    def test_no_skip(self):
        with self.assertRaises(StateError):self.ack()
        with self.assertRaises(StateError):self.verify()
    def test_no_parallel(self):
        self.start()
        with self.assertRaises(StateError):self.start()
    def test_wrong_actor(self):
        self.clock.actor('other',pol.SUBMIT)
        with self.assertRaises(StateError):self.start(actor='other')
    def test_wrong_signature(self):
        e=self.signed();e['signature']='0'*128
        with self.assertRaises(ValueError):self.start(e)
    def test_wrong_reservation(self):
        e=self.signed();e['document']['reservation_id']=str(uuid4());e['signature']=self.f.key.sign(canonical_json(e['document']).encode()).hex()
        with self.assertRaises(ValueError):self.start(e)
    def test_wrong_readback(self):
        self.start();uid,c,r=self.xml()
        with self.assertRaises(ValueError):self.ack((uid,c,r.replace('get_configs','get_tasks')) if 'get_configs' in r else (uid,c,r.replace('get_port_lists','get_tasks')))
        self.assertEqual(self.status()['phase'],'STARTED')
    def test_bad_sql(self):
        self.start();self.add(self.ack());self.after['permissions'][0]['subject']=99
        with self.assertRaises(ValueError):self.verify()
        self.assertEqual(self.status()['phase'],'ACKNOWLEDGED')
    def test_replay_prefix(self):
        self.start();self.add(self.ack());e=self.signed();self.verify(e)
        with self.assertRaises((StateError,ValueError)):self.start(e)
    def test_uncertain_after_start(self):
        self.start();self.recover();self.assertEqual(self.status()['phase'],'UNCERTAIN')
        with self.assertRaises(StateError):self.start()
    def test_uncertain_after_ack(self):
        self.start();self.ack();self.recover();self.assertEqual(self.status()['phase'],'UNCERTAIN')
        with self.assertRaises(StateError):self.verify()
    def test_expiry_recovery(self):
        self.start();self.clock.now=self.r['valid_until']+1;self.after['observed_at']=self.clock.now
        with self.assertRaises(StateError):self.ack()
        self.recover();self.assertEqual(self.status()['phase'],'UNCERTAIN')
    def test_stop_before_submission(self):
        self.recover();self.assertEqual(self.status()['phase'],'STOPPED')
        with self.assertRaises(StateError):self.start()
    def test_configuration_drift_recovery(self):
        self.start();cfg=copy.deepcopy(self.f.cfg);cfg['assessment-policy.json']['scheduling']['start_time']='05:00';self.f.activate(cfg,3)
        with self.assertRaises(StateError):self.ack()
        self.recover();self.assertEqual(self.status()['phase'],'UNCERTAIN')
    def test_event_tamper(self):
        self.start();row=self.store.db.execute('SELECT document FROM '+life.TABLE).fetchone();e=json.loads(row[0]);e['actor']='wrong';self.store.db.execute('UPDATE '+life.TABLE+' SET document=?',(canonical_json(e),))
        with self.assertRaises(StateError):self.status()
    def test_expiry_rollback(self):
        e=self.signed();real=self.store._check_expiration
        def expire(principal,started):
            if self.store.db.execute('SELECT count(*) FROM '+life.TABLE).fetchone()[0]:self.clock.now=self.r['valid_until']
            return real(principal,started)
        with patch.object(self.store,'_check_expiration',side_effect=expire),self.assertRaises(StateError):self.start(e)
        self.assertEqual(self.status()['event_count'],0)
    def test_wrong_signing_key(self):
        with self.assertRaises(ValueError):self.signed(key=Ed25519PrivateKey.generate())
    def test_explicit_schema(self):
        with self.assertRaises(StateError):life.initialize(self.store,'migration','duplicate schema')
    def test_later_prefix_requires_new_observation(self):
        self.start();self.add(self.ack());self.verify();self.clock.now+=1
        self.after['observed_at']=self.clock.now-2
        with self.assertRaises((ValueError,StateError)):self.start()
    def test_truncated_history(self):
        self.start();self.store.db.execute('DELETE FROM '+life.TABLE)
        with self.assertRaises(StateError):self.status()
    def test_same_observation_new_nonce(self):
        self.start();self.add(self.ack());self.verify()
        with self.assertRaises(StateError):self.start()
    def test_rehashed_invalid_historical_signature(self):
        self.start();row=self.store.db.execute('SELECT document FROM '+life.TABLE).fetchone();e=json.loads(row[0]);e['data']['envelope']['signature']='0'*128;e['data']['envelope_sha256']=digest(e['data']['envelope']);e.pop('event_sha256');e['event_sha256']=digest(e);self.store.db.execute('UPDATE '+life.TABLE+' SET document=?',(canonical_json(e),));self.store.db.execute('UPDATE '+life.HEAD+' SET head_sha256=?',(e['event_sha256'],))
        with self.assertRaises(ValueError):self.status()

if __name__=='__main__':unittest.main()
