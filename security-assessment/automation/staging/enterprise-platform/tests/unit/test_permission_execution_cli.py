import copy, hashlib, io, json, tempfile, unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch
from state import StateError, canonical_json
import test_permission_execution_lifecycle as fixture
import test_permission_execution_authority as af
import permission_execution_cli as cli
import permission_execution_authority as auth
import permission_execution_reservation as res
import permission_execution_lifecycle as life

class CLITests(unittest.TestCase):
    def setUp(self):
        self.x=fixture.LifecycleTests(); self.x.setUp();self.addCleanup(self.x.doCleanups)
        self.dir=tempfile.TemporaryDirectory();self.addCleanup(self.dir.cleanup);self.root=Path(self.dir.name)
    def file(self,name,value):
        p=self.root/name;raw=value if isinstance(value,bytes) else canonical_json(value).encode();p.write_bytes(raw)
        return [str(p),hashlib.sha256(raw).hexdigest()]
    def args(self,op,*extra):return cli.parser().parse_args(['--bootstrap','ignored','--bootstrap-sha256','a'*64,'--database','ignored',op,'--reason','rehearsal test',*extra])
    def call(self,op,*extra,actor=None):return cli.dispatch(self.x.store,self.args(op,'--reservation-id',self.x.rid,*extra),actor or self.x.f.submitter)
    def evidence(self):
        path,h=self.file('evidence.json',self.x.signed());return ['--evidence',path,'--evidence-sha256',h]
    def test_full_cli_lifecycle(self):
        for i in range(17):
            if i:self.x.clock.now+=1;self.x.after['observed_at']=self.x.clock.now
            request=self.call('rehearsal-prefix-request');self.assertEqual(request['request']['acknowledged_permission_ids'],self.x.ids);self.assertEqual(request['phase'],'READY')
            self.call('rehearsal-start',*self.evidence())
            uid,c,r=self.x.xml();cp,ch=self.file('create.xml',c.encode());rp,rh=self.file('read.xml',r.encode())
            self.call('rehearsal-acknowledge','--simulated-creation',cp,'--simulated-creation-sha256',ch,'--simulated-readback',rp,'--simulated-readback-sha256',rh)
            self.x.add(uid);q=self.call('rehearsal-prefix-request');self.assertEqual(q['request']['acknowledged_permission_ids'],self.x.ids);self.assertEqual(q['phase'],'ACKNOWLEDGED')
            self.call('rehearsal-verify',*self.evidence())
        s=self.call('rehearsal-status');self.assertEqual((s['phase'],s['event_count'],s['verified_count']),('COMPLETE',51,17));self.assertFalse(s['live_submission_enabled'])
    def test_export_no_write(self):
        before=self.x.store.db.total_changes;q=self.call('rehearsal-prefix-request');self.assertEqual(self.x.store.db.total_changes,before);self.assertFalse(q['permission_application_authorized']);self.assertEqual(q['request']['reservation'],self.x.r)
    def test_cannot_export_started(self):
        self.x.start()
        with self.assertRaises(StateError):self.call('rehearsal-prefix-request')
    def test_wrong_actor(self):
        with self.assertRaises(StateError):self.call('rehearsal-prefix-request',actor='reader')
    def test_expired(self):
        self.x.clock.now=self.x.r['valid_until']
        with self.assertRaises(StateError):self.call('rehearsal-prefix-request')
    def test_recovery(self):
        self.x.start();self.call('rehearsal-recover');self.assertEqual(self.call('rehearsal-status')['phase'],'UNCERTAIN')
        with self.assertRaises(StateError):self.call('rehearsal-prefix-request')
    def test_drift(self):
        cfg=copy.deepcopy(self.x.f.cfg);cfg['assessment-policy.json']['scheduling']['start_time']='05:00';self.x.f.activate(cfg,3)
        with self.assertRaises(StateError):self.call('rehearsal-prefix-request')
    def test_digest_tamper(self):
        a=self.evidence();Path(a[1]).write_bytes(b'{}')
        with self.assertRaises(StateError):self.call('rehearsal-start',*a)
        self.assertEqual(self.call('rehearsal-status')['event_count'],0)
    def test_duplicate_json(self):
        raw=b'{"nonce":1,"nonce":2}';p,h=self.file('dup',raw)
        with self.assertRaises(ValueError):cli.pinned_json(p,h)
    def test_size_bound(self):
        p,h=self.file('too-large',b'12345')
        with self.assertRaises(StateError):cli.pinned_bytes(p,h,4)
    def test_no_live_commands_or_manual_ids(self):
        for op,extra in [('submit',[]),('rehearsal-prefix-request',['--acknowledged-permission-id','x'])]:
            with redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):self.args(op,'--reservation-id',self.x.rid,*extra)
    def test_bootstrap_rejected_before_credentials(self):
        p,h=self.file('bootstrap',b'{}')
        with patch.object(cli,'acquire_credential') as acquire,redirect_stderr(io.StringIO()) as err:
            code=cli.main(['--bootstrap',p,'--bootstrap-sha256','0'*64,'--database','ignored','rehearsal-status','--reservation-id',self.x.rid,'--reason','status'])
        self.assertEqual(code,1);acquire.assert_not_called();self.assertEqual(json.loads(err.getvalue())['phase'],'bootstrap')

class AuthorizationDispatchTests(unittest.TestCase):
    def test_authorize_reserve_initialize(self):
        f=af.ExecutionTests();f.setUp();self.addCleanup(f.doCleanups)
        with tempfile.TemporaryDirectory() as d:
            def argfile(n,value):
                p=Path(d)/n;b=canonical_json(value).encode();p.write_bytes(b);return ['--'+n,str(p),'--'+n+'-sha256',hashlib.sha256(b).hexdigest()]
            def call(op,actor,*extra):
                args=cli.parser().parse_args(['--bootstrap','ignored','--bootstrap-sha256','a'*64,'--database','ignored',op,'--reason','test',*extra]);return cli.dispatch(f.store,args,actor)
            a=call('authorize-review',f.authorizer,'--publication-id',f.uid,*argfile('manifest',f.manifest),*argfile('evidence',f.envelope()))
            self.assertFalse(a['live_submission_enabled']);call('initialize-reservation','migration');call('initialize-rehearsal','migration')
            f.clock.actor(f.submitter,af.pol.SUBMIT,af.AUDIT_PERMISSION);f.clock.now+=1
            from uuid import uuid4
            e=copy.deepcopy(f.evidence);e['nonce']=str(uuid4());e['observed_at']=f.clock.now
            r=call('reserve-hold',f.submitter,'--authorization-id',a['authorization_id'],'--authorization-sha256',a['authorization_sha256'],*argfile('evidence',f.envelope(e)))
            self.assertEqual(r['state'],'HELD_NO_TRANSPORT');self.assertFalse(r['live_submission_enabled'])
