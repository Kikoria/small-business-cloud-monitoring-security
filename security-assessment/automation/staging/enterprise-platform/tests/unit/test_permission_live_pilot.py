import copy, json, unittest
from unittest.mock import patch, MagicMock
from uuid import uuid4
from state import digest, canonical_json, StateError
from adapters.credentials.providers import BasicCredential
from adapters.greenbone.permission_initialization import digest as row_digest
from configuration import validate_configuration, ConfigurationError
import permission_execution_policy as pol
import permission_execution_prefix as prefix
import permission_execution_evidence as ev
import permission_execution_lifecycle as life
import permission_live_pilot as pilot
import permission_live_pilot_policy as pp
import test_permission_execution_lifecycle as lf
import test_permission_execution_authority as af
import test_permission_execution_reservation as rf

class PilotTests(unittest.TestCase):
    def setUp(self):
        self.mutation_user=str(uuid4());self.username='enterprise-permission-pilot'
        orig=af.ExecutionTests.activate; orig_ev=rf.EvidenceTests.setUp; owner=self.mutation_user; name=self.username
        def activate(f,cfg,generation):
            if generation==2:
                p=cfg[pol.NAME]
                proposals=[dict(operation='ensure_role_resource_read_permission',role_name=cfg['permission-policy.json']['inventory']['role_name'],owner_uuid=p['owner_uuid'],resource_type=r['resource_type'],resource_uuid=r['resource_uuid'],command=pol.KINDS[r['resource_type']]) for r in p['resources']]
                first=sorted(proposals,key=digest)[0]
                op=dict(command=first['command'],resource_type=first['resource_type'],resource_id=first['resource_uuid'],subject_type='role',subject_id=p['role_uuid'])
                cfg[pp.NAME]=dict(schema_version=1,mode='single_resource_grant_pilot',enabled=True,operation_sha256=digest(op),mutation_user_uuid=owner,mutation_username=name,assessment_execution_allowed=False)
            return orig(f,cfg,generation)
        def evidence_setup(f):
            orig_ev(f);f.s['users'].append(dict(id=3,uuid=owner,name=name,owner=1));f.m['sql_inventory_sha256']=digest({k:sorted(row_digest(r) for r in f.s[k]) for k in ev.COLLECTIONS});f.m.pop('manifest_sha256');f.m['manifest_sha256']=digest(f.m)
        with patch.object(af.ExecutionTests,'activate',activate),patch.object(rf.EvidenceTests,'setUp',evidence_setup):
            self.x=lf.LifecycleTests();self.x.setUp()
        self.addCleanup(self.x.doCleanups);self.store=self.x.store;self.f=self.x.f;self.actor=self.f.submitter;self.clock=self.x.clock
        self.clock.actor(self.actor,pol.SUBMIT,pp.SUBMIT,af.AUDIT_PERMISSION)
        pilot.initialize(self.store,'migration','initialize pilot');self.secret=BasicCredential(self.username,'synthetic secret')
        self.client=MagicMock();self.client.__enter__.return_value=self.client;self.client.__exit__.return_value=False
        self.client.authenticate.return_value='<authenticate_response status="200"/>'
        self.client.get_user.return_value=f'<get_users_response status="200"><user id="{owner}"><name>{name}</name></user></get_users_response>'
        self.uid,creation,readback=self.x.xml();self.client.create_permission.return_value=creation;self.client.get_permission.return_value=readback
        self.factory=MagicMock(return_value=self.client);self.connection=MagicMock(return_value='synthetic connection')
    def evidence(self,ids=None,purpose=pp.PURPOSE):
        return prefix.attest(canonical_json(self.x.before).encode(),canonical_json(self.x.after).encode(),reservation=self.x.r,manifest=self.x.m,policy=self.f.policy,review=self.f.cfg['permission-policy.json'],organization=self.store.organization,ids=[] if ids is None else ids,owner=self.mutation_user,key=self.f.key,now=self.clock.now,minimum_observed_at=self.x.r['reserved_at'],purpose=purpose)
    def submit(self,env=None,actor=None,secret=None):
        return pilot.submit(self.store,self.x.rid,env or self.evidence(),actor or self.actor,'one approved pilot',secret or self.secret,client_factory=self.factory,connection_factory=self.connection)
    def count(self):return self.store.db.execute('SELECT count(*) FROM '+pilot.TABLE).fetchone()[0]
    def post(self):
        self.x.add(self.uid);self.x.after['permissions'][0]['owner']=3
        return pilot.verify_post(self.store,self.x.rid,self.evidence([self.uid]),self.actor,'verify pilot')
    def test_exact_single_operation(self):
        def check_claim(**args):
            # The independent committed transaction has completed before dispatch.
            self.assertEqual(pilot._row(self.store,self.x.rid)['state'],'CLAIMED')
            self.assertEqual(args,self.x.m['operations'][0]['prepared_gmp_arguments'])
            return self.client.create_permission.return_value
        self.client.create_permission.side_effect=check_claim
        pre=self.evidence();r=self.submit(env=pre);self.assertEqual(r['state'],'ACKNOWLEDGED');self.client.create_permission.assert_called_once();self.client.get_permission.assert_called_once_with(self.uid)
        self.assertEqual(self.post()['state'],'VERIFIED');self.assertEqual(self.count(),1)
        self.assertFalse(pilot._row(self.store,self.x.rid)['effective_access_verified'])
        with self.assertRaises(StateError):self.submit(env=pre)
        self.client.create_permission.assert_called_once()
    def test_timeout_durable_hold(self):
        self.client.create_permission.side_effect=TimeoutError('uncertain')
        with self.assertRaises(RuntimeError):self.submit()
        self.assertEqual(pilot._row(self.store,self.x.rid)['state'],'CLAIMED')
        with self.assertRaises(StateError):self.submit()
        self.clock.now=self.x.r['valid_until']+1
        self.assertEqual(pilot.hold_uncertain(self.store,self.x.rid,self.actor,'recover')['state'],'UNCERTAIN');self.client.create_permission.assert_called_once()
    def test_invalid_readback(self):
        self.client.get_permission.return_value='<get_permissions_response status="200"/>'
        with self.assertRaises(RuntimeError):self.submit()
        self.assertEqual(pilot._row(self.store,self.x.rid)['state'],'CLAIMED');self.client.create_permission.assert_called_once()
    def test_wrong_user(self):
        self.client.get_user.return_value='<get_users_response status="200"/>'
        with self.assertRaises(RuntimeError):self.submit()
        self.assertEqual(self.count(),0);self.client.create_permission.assert_not_called()
    def test_wrong_secret(self):
        with self.assertRaises(StateError):self.submit(secret=BasicCredential('wrong','secret'))
        self.factory.assert_not_called()
    def test_missing_scope(self):
        self.clock.actor(self.actor,pol.SUBMIT,af.AUDIT_PERMISSION)
        with self.assertRaises(StateError):self.submit()
        self.factory.assert_not_called()
    def test_rehearsal_evidence_not_live(self):
        with self.assertRaises(ValueError):self.submit(env=self.evidence(purpose='rehearsal_prefix_observation'))
        self.factory.assert_not_called()
    def test_rehearsed_reservation_rejected(self):
        self.x.start()
        with self.assertRaises(StateError):self.submit()
        self.factory.assert_not_called()
    def test_live_claim_excludes_rehearsal(self):
        self.submit()
        with self.assertRaises(StateError):self.x.start()
    def test_expired_before_claim(self):
        env=self.evidence()
        self.client.get_user.side_effect=lambda *args:(setattr(self.clock,'now',self.x.r['valid_until']) or self.client.get_user.return_value)
        with self.assertRaises(RuntimeError):self.submit(env=env)
        self.assertEqual(self.count(),0);self.client.create_permission.assert_not_called()
    def test_wrong_post_owner(self):
        self.submit();self.x.add(self.uid)
        with self.assertRaises(ValueError):self.evidence([self.uid])
        self.assertEqual(pilot._row(self.store,self.x.rid)['state'],'ACKNOWLEDGED')
    def test_expired_after_claim(self):
        def timeout(**args):self.clock.now=self.x.r['valid_until'];return self.client.create_permission.return_value
        self.client.create_permission.side_effect=timeout
        with self.assertRaises(RuntimeError):self.submit()
        self.assertEqual(pilot._row(self.store,self.x.rid)['state'],'CLAIMED');self.client.create_permission.assert_called_once()
    def test_configuration_drift(self):
        cfg=copy.deepcopy(self.f.cfg);cfg[pp.NAME]['enabled']=False;self.f.activate(cfg,3)
        with self.assertRaises(StateError):self.submit()
        self.factory.assert_not_called()
    def test_policy_validation(self):
        for field,value in [('mutation_user_uuid',self.f.policy['owner_uuid']),('mutation_username','admin'),('operation_sha256','a'*64),('assessment_execution_allowed',True)]:
            c=copy.deepcopy(self.f.cfg);c[pp.NAME][field]=value
            with self.subTest(field=field),self.assertRaises(ConfigurationError):validate_configuration(c)
    def test_initialization_explicit(self):
        with self.assertRaises(StateError):pilot.initialize(self.store,'migration','duplicate')
    def collector(self,req):
        import permission_sequential_collector as collector
        f=self.f; job=dict(schema_version=1,organization=self.store.organization,generation=3,revision=f.rev,configuration=f.cfg,manifest=self.x.m,db_host='db.test',db_port=5432,db_user='enterprise_evidence_reader',psql='/usr/bin/psql',psql_sha256='1'*64,ca_sha256='2'*64)
        baseline=copy.deepcopy(self.x.before);e=self.x.r['signed_fresh_evidence'];baseline['observed_at']=e['document']['observed_at']
        b=dict(schema_version=1,job_sha256=digest(job),envelope=e,sql=baseline)
        return collector.reconcile_request(job,req,b,canonical_json(self.x.after).encode(),f.key,now=self.clock.now,live_pilot=True)
    def test_protected_signer_contract(self):
        req=pilot.prefix_request(self.store,self.x.rid,self.actor,'prepare collector request')
        self.assertEqual(req['acknowledged_permission_ids'],[])
        pre=self.collector(req);self.assertEqual(pre['document']['purpose'],pp.PURPOSE)
        self.submit(pre);self.x.add(self.uid);self.x.after['permissions'][0]['owner']=3
        req=pilot.prefix_request(self.store,self.x.rid,self.actor,'post collector request');self.assertEqual(req['acknowledged_permission_ids'],[self.uid]);post=self.collector(req)
        self.assertEqual(pilot.verify_post(self.store,self.x.rid,post,self.actor,'verify post')['state'],'VERIFIED')
        with self.assertRaises(StateError):pilot.prefix_request(self.store,self.x.rid,self.actor,'no more grants')
    def test_invalid_signature_no_connection(self):
        e=self.evidence();e['signature']='0'*128
        with self.assertRaises(ValueError):self.submit(e)
        self.factory.assert_not_called()
    def test_wrong_post_signature(self):
        self.submit();self.x.add(self.uid);self.x.after['permissions'][0]['owner']=3;e=self.evidence([self.uid]);e['signature']='0'*128
        with self.assertRaises(ValueError):pilot.verify_post(self.store,self.x.rid,e,self.actor,'verify post')
        self.assertEqual(pilot._row(self.store,self.x.rid)['state'],'ACKNOWLEDGED')
    def test_wrong_phase_no_post_request(self):
        self.client.create_permission.side_effect=TimeoutError('uncertain')
        with self.assertRaises(RuntimeError):self.submit()
        with self.assertRaises(StateError):pilot.prefix_request(self.store,self.x.rid,self.actor,'no fabricated ids')
    def test_nested_transaction_rejected(self):
        with self.store._transaction(),self.assertRaises(StateError):self.submit()
        self.factory.assert_not_called()

if __name__=='__main__':unittest.main()
