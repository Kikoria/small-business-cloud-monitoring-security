import copy, hashlib, json, os, shutil, subprocess, sys, tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
from state import canonical_json
import permission_evidence_collector as c
import test_permission_execution_reservation as fixtures

class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.e=fixtures.EvidenceTests();self.e.setUp();self.addCleanup(self.e.doCleanups)
        f=self.e.f
        self.job=dict(schema_version=1,organization=f.store.organization,generation=3,revision=f.rev,configuration=f.cfg,manifest=self.e.m,db_host='db.example.test',db_port=5432,db_user='enterprise_evidence_reader',psql='/usr/bin/psql',psql_sha256='1'*64,ca_sha256='2'*64)
        self.guard=dict(login=self.job['db_user'],effective=self.job['db_user'],database='gvmd',read_only='on',privileged=False,memberships=0,public_schema_create=False,database_create=False,public_write=False)
        self.sql=(Path(__file__).resolve().parents[2]/'adapters/greenbone/sql/permissions.sql').read_bytes()
    def response(self):return (canonical_json(self.guard)+'\n'+canonical_json(self.e.s)+'\n').encode()
    def env(self):return c.connection(self.job,Path('/etc/enterprise-evidence'),Path('/var/lib/enterprise-evidence'))
    def test_fixed_query(self):
        q=c.checked_query(self.sql);self.assertIn(b'REPEATABLE READ READ ONLY',q);self.assertIn(b'row_security=off',q);self.assertIn(b'ROLLBACK;',q);self.assertIn(b'has_any_column_privilege',q)
    def test_sql_tampering(self):
        with self.assertRaises(ValueError):c.checked_query(self.sql+b' ')
    def test_tls_environment(self):
        with patch.dict(os.environ,{'PGHOST':'evil','PGPASSWORD':'secret','PGSERVICE':'evil','LD_PRELOAD':'evil'}):
            e=self.env()
        self.assertEqual(e['PGHOST'],'db.example.test');self.assertEqual(e['PGSSLMODE'],'verify-full');self.assertEqual(e['PGGSSENCMODE'],'disable');self.assertNotIn('PGPASSWORD',e);self.assertNotIn('PGSERVICE',e);self.assertNotIn('LD_PRELOAD',e)
    def test_host_injection(self):
        self.job['db_host']='host=evil sslmode=disable'
        with self.assertRaises(ValueError):self.env()
    def test_wrong_user(self):
        self.job['db_user']='postgres'
        with self.assertRaises(ValueError):self.env()
    def test_revision_drift(self):
        self.job['revision']='0'*64
        with self.assertRaises(ValueError):self.env()
    def test_scope_drift(self):
        self.job['organization']={'customer_id':'other','environment':'other'}
        with self.assertRaises(ValueError):self.env()
    def test_generation_drift(self):
        self.job['generation']=2
        with self.assertRaises(ValueError):self.env()
    def test_response(self):self.assertEqual(c.parse_response(self.response(),self.job['db_user']),canonical_json(self.e.s).encode())
    def test_privileged(self):
        for k in ('privileged','public_schema_create','database_create','public_write'):
            with self.subTest(k=k):
                self.guard[k]=True
                with self.assertRaises(ValueError):c.parse_response(self.response(),self.job['db_user'])
                self.guard[k]=False
    def test_memberships(self):
        self.guard['memberships']=1
        with self.assertRaises(ValueError):c.parse_response(self.response(),self.job['db_user'])
    def test_effective_user(self):
        self.guard['effective']='postgres'
        with self.assertRaises(ValueError):c.parse_response(self.response(),self.job['db_user'])
    def test_extra_output(self):
        with self.assertRaises(ValueError):c.parse_response(self.response()+b'bad\n',self.job['db_user'])
    def test_writable_session(self):
        self.guard['read_only']='off'
        with self.assertRaises(ValueError):c.parse_response(self.response(),self.job['db_user'])
    @unittest.skipUnless(os.name=='posix','POSIX child process required')
    def test_child_failure_and_timeout(self):
        with tempfile.TemporaryDirectory() as d:
            exe=Path(d)/'fake';exe.write_text('#!/bin/sh\nexit 9\n');exe.chmod(0o700)
            with self.assertRaises(ValueError):c.bounded_psql(exe,b'SELECT 1;',self.env(),timeout=2)
            exe.write_text('#!/bin/sh\nexec /bin/sleep 5\n')
            start=time.monotonic()
            with self.assertRaises(ValueError):c.bounded_psql(exe,b'SELECT 1;',self.env(),timeout=0.1)
            self.assertLess(time.monotonic()-start,2)
    @unittest.skipUnless(os.name=='posix' and hasattr(os,'geteuid') and os.geteuid()==0,'Requires root test fixture and unprivileged child')
    def test_private_key_create_only(self):
        root=Path(tempfile.mkdtemp(prefix='enterprise-key-test-',dir='/opt'));self.addCleanup(shutil.rmtree,root);root.chmod(0o755)
        private=root/'private';private.mkdir(mode=0o700);os.chown(private,65534,65534)
        src=Path(c.__file__).resolve().parent
        def child(create):
            code='import sys,json;sys.path[:0]='+repr([str(src),str(src.parent)])+';from pathlib import Path;from permission_evidence_collector import public_key;print(json.dumps(public_key(Path('+repr(str(private))+'),create='+str(create)+')))'
            return subprocess.run([sys.executable,'-I','-B','-c',code],capture_output=True,text=True,user=65534,group=65534,extra_groups=[],timeout=15)
        p=child(True);self.assertEqual(p.returncode,0,p.stderr);r=json.loads(p.stdout);self.assertEqual(len(r['evidence_public_key']),64);self.assertFalse(r['private_key_exported'])
        key=private/'ed25519.key';raw=key.read_bytes();self.assertEqual(len(raw),32);self.assertEqual(key.stat().st_mode&0o777,0o600);self.assertNotIn(raw.hex(),p.stdout)
        self.assertNotEqual(child(True).returncode,0);self.assertEqual(key.read_bytes(),raw);self.assertEqual(json.loads(child(False).stdout),r)
    @unittest.skipUnless(os.name=='posix' and hasattr(os,'geteuid') and os.geteuid()==0,'Requires root test fixture and unprivileged child')
    def test_unprivileged_process(self):
        # Actual POSIX UID switch, filesystem protection, child process and signature.
        # The executable simulates psql; no actual database/network access occurs.
        root=Path(tempfile.mkdtemp(prefix='enterprise-sign-test-',dir='/opt'));self.addCleanup(shutil.rmtree,root);root.chmod(0o755)
        private=root/'private';private.mkdir(mode=0o700);os.chown(private,65534,65534)
        def write(p,data,mode,owner=0):
            p.write_bytes(data);p.chmod(mode);os.chown(p,owner,owner)
        write(root/'permissions.sql',self.sql,0o444);write(root/'postgres-ca.pem',b'synthetic ca',0o444)
        write(private/'pgpass',b'synthetic only',0o600,65534)
        key=self.e.f.key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption());write(private/'ed25519.key',key,0o600,65534)
        self.e.s['observed_at']=time.time();write(root/'response',self.response(),0o444)
        fake=root/'psql';write(fake,('#!/bin/sh\n[ "$PGSSLMODE" = verify-full ] || exit 2\n[ "$PGUSER" = enterprise_evidence_reader ] || exit 2\n/usr/bin/grep -q "REPEATABLE READ READ ONLY" || exit 2\n/bin/cat '+str(root/'response')+'\n').encode(),0o555)
        self.job['psql']=str(fake);self.job['psql_sha256']=hashlib.sha256(fake.read_bytes()).hexdigest();self.job['ca_sha256']=hashlib.sha256(b'synthetic ca').hexdigest();write(root/'job.json',canonical_json(self.job).encode(),0o444)
        src=Path(c.__file__).resolve().parent; base=src.parent
        code='import sys,json;sys.path[:0]='+repr([str(src),str(base)])+';from pathlib import Path;from permission_evidence_collector import run;print(json.dumps(run(Path('+repr(str(root))+'),Path('+repr(str(private))+'))))'
        def child():return subprocess.run([sys.executable,'-I','-B','-c',code],capture_output=True,text=True,user=65534,group=65534,extra_groups=[],timeout=15)
        p=child();self.assertEqual(p.returncode,0,p.stderr);r=json.loads(p.stdout);self.assertEqual(r['status'],'SIGNED_INITIAL_OBSERVATION');self.assertFalse(r['permission_application_authorized']);out=private/r['file'];self.assertEqual(out.stat().st_mode&0o777,0o600);self.assertEqual(out.stat().st_uid,65534)
        from permission_execution_policy import verify_evidence
        f=self.e.f;verify_evidence(json.loads(out.read_bytes()),policy=f.policy,organization=f.store.organization,generation=3,revision=f.rev,manifest=self.e.m,now=time.time())
        # A world-readable key and a root-owned symlink both fail closed.
        (private/'ed25519.key').chmod(0o644);self.assertNotEqual(child().returncode,0);(private/'ed25519.key').chmod(0o600)
        (root/'permissions.sql').unlink();(root/'permissions.sql').symlink_to(root/'response');self.assertNotEqual(child().returncode,0)
        self.assertEqual(len(list(private.glob('evidence-*.json'))),1)

if __name__=='__main__':unittest.main()
