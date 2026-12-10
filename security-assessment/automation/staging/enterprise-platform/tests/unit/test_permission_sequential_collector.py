import copy, hashlib, json, os, shutil, subprocess, sys, tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch
from state import canonical_json,digest
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
import permission_sequential_collector as c
import permission_execution_lifecycle as life
import permission_execution_prefix as prefix
import test_permission_execution_lifecycle as fixture

class SequentialTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.LifecycleTests();self.f.setUp();self.addCleanup(self.f.doCleanups)
        f=self.f;self.job=dict(schema_version=1,organization=f.store.organization,generation=3,revision=f.f.rev,configuration=f.f.cfg,manifest=f.m,db_host='db.example.test',db_port=5432,db_user='enterprise_evidence_reader',psql='/usr/bin/psql',psql_sha256='1'*64,ca_sha256='2'*64)
        e=f.r['signed_fresh_evidence'];s=copy.deepcopy(f.before);s['observed_at']=e['document']['observed_at'];self.b=dict(schema_version=1,job_sha256=digest(self.job),envelope=e,sql=s)
        self.req=dict(schema_version=1,reservation=copy.deepcopy(f.r),acknowledged_permission_ids=[],minimum_observed_at=f.r['reserved_at'])
    def sign(self):
        f=self.f;return c.reconcile_request(self.job,self.req,self.b,canonical_json(f.after).encode(),f.f.key,now=f.clock.now)
    def rehash(self):
        r=self.req['reservation'];r['reservation_sha256']=digest({k:v for k,v in r.items() if k!='reservation_sha256'})
    def test_complete_rehearsal(self):
        f=self.f
        for i in range(17):
            if i: f.clock.now+=1;f.after['observed_at']=f.clock.now
            self.req['acknowledged_permission_ids']=list(f.ids); f.start(self.sign())
            f.add(f.ack());self.req['acknowledged_permission_ids']=list(f.ids);f.verify(self.sign())
        self.assertEqual(f.status()['phase'],'COMPLETE');self.assertEqual(f.status()['event_count'],51)
    def test_baseline_tamper(self):
        self.b['sql']['users'][0]['name']='other'
        with self.assertRaises(ValueError):self.sign()
    def test_baseline_time_tamper(self):
        self.b['sql']['observed_at']-=1
        with self.assertRaises(ValueError):self.sign()
    def test_baseline_envelope_tamper(self):
        self.b['envelope']=copy.deepcopy(self.b['envelope']);self.b['envelope']['signature']='0'*128
        with self.assertRaises(ValueError):self.sign()
    def test_reservation_digest(self):
        self.req['reservation']['reason']='different'
        with self.assertRaises(ValueError):self.sign()
    def test_rehashed_wrong_job(self):
        self.req['reservation']['revision']='0'*64;self.rehash()
        with self.assertRaises(ValueError):self.sign()
    def test_live_flag_rejected(self):
        self.req['reservation']['live_submission_enabled']=True;self.rehash()
        with self.assertRaises(ValueError):self.sign()
    def test_expiry(self):
        self.f.clock.now=self.f.r['valid_until'];self.f.after['observed_at']=self.f.clock.now
        with self.assertRaises(ValueError):self.sign()
    def test_future_minimum(self):
        self.req['minimum_observed_at']=self.f.clock.now+1
        with self.assertRaises(ValueError):self.sign()
    def test_wrong_acknowledgement(self):
        from uuid import uuid4
        self.req['acknowledged_permission_ids']=[str(uuid4())]
        with self.assertRaises(ValueError):self.sign()
    def test_no_arbitrary_sql_field(self):
        self.req['sql']={}
        with self.assertRaises(ValueError):self.sign()
    def test_path_escape(self):
        with self.assertRaises(ValueError):c.baseline_name('../../job')
    @unittest.skipUnless(os.name=='posix' and hasattr(os,'geteuid') and os.geteuid()==0,'Requires root fixture and unprivileged child')
    def test_protected_capture_and_prefix(self):
        # Real isolated UID and file permissions, synthetic psql only.
        root=Path(tempfile.mkdtemp(prefix='enterprise-prefix-test-',dir='/opt'));self.addCleanup(shutil.rmtree,root);root.chmod(0o755)
        private=root/'private';private.mkdir(mode=0o700);os.chown(private,65534,65534)
        def write(p,data,mode,owner=0):
            if p.exists():p.chmod(0o600)
            p.write_bytes(data);p.chmod(mode);os.chown(p,owner,owner)
        f=self.f;sql=(Path(__file__).resolve().parents[2]/'adapters/greenbone/sql/permissions.sql').read_bytes()
        write(root/'permissions.sql',sql,0o444);write(root/'postgres-ca.pem',b'test ca',0o444);write(private/'pgpass',b'synthetic only',0o600,65534)
        write(private/'ed25519.key',f.f.key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()),0o600,65534)
        g=dict(login=self.job['db_user'],effective=self.job['db_user'],database='gvmd',read_only='on',privileged=False,memberships=0,public_schema_create=False,database_create=False,public_write=False)
        def response(s):write(root/'response',(canonical_json(g)+'\n'+canonical_json(s)+'\n').encode(),0o444)
        fake=root/'psql';write(fake,('#!/bin/sh\n/usr/bin/grep -q "REPEATABLE READ READ ONLY" || exit 2\n/bin/cat '+str(root/'response')+'\n').encode(),0o555)
        self.job['psql']=str(fake);self.job['psql_sha256']=hashlib.sha256(fake.read_bytes()).hexdigest();self.job['ca_sha256']=hashlib.sha256(b'test ca').hexdigest();write(root/'job.json',canonical_json(self.job).encode(),0o444)
        s=copy.deepcopy(f.before);s['observed_at']=time.time();response(s)
        src=Path(c.__file__).resolve().parent
        def child(mode):
            code='import sys,json;sys.path[:0]='+repr([str(src),str(src.parent)])+';from pathlib import Path;from permission_sequential_collector import '+mode+';print(json.dumps('+mode+'(Path('+repr(str(root))+'),Path('+repr(str(private))+'))))'
            return subprocess.run([sys.executable,'-I','-B','-c',code],capture_output=True,text=True,user=65534,group=65534,extra_groups=[],timeout=15)
        p=child('capture');self.assertEqual(p.returncode,0,p.stderr);out=json.loads(p.stdout);e=json.loads((private/out['file']).read_bytes());b=private/c.baseline_name(e['document']['nonce']);self.assertEqual(b.stat().st_mode&0o777,0o600);self.assertEqual(b.stat().st_uid,65534)
        r=self.req['reservation'];r['signed_fresh_evidence']=e;r['evidence_nonce']=e['document']['nonce'];r['fresh_evidence_sha256']=digest(e);r['reserved_at']=time.time();r['valid_until']=r['reserved_at']+30;self.rehash();self.req['minimum_observed_at']=r['reserved_at'];write(root/'prefix-request.json',canonical_json(self.req).encode(),0o444)
        s['observed_at']=time.time();response(s);p=child('run_prefix');self.assertEqual(p.returncode,0,p.stderr);out=json.loads(p.stdout);env=json.loads((private/out['file']).read_bytes());self.assertTrue(out['simulation_only']);self.assertEqual(prefix.verify(env,reservation=r,manifest=f.m,policy=f.f.policy,organization=f.store.organization,ids=[],owner=f.f.policy['owner_uuid'],now=time.time(),minimum_observed_at=r['reserved_at']),digest(env))
        (root/'prefix-request.json').chmod(0o666);self.assertNotEqual(child('run_prefix').returncode,0);(root/'prefix-request.json').chmod(0o444)
        b.chmod(0o644);self.assertNotEqual(child('run_prefix').returncode,0);self.assertEqual(len(list(private.glob('evidence-*.json'))),2)

if __name__=='__main__':unittest.main()
