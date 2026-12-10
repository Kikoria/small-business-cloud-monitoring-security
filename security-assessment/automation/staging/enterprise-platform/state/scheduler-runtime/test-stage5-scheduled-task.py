import contextlib, hashlib, importlib.util, json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('runner',Path(__file__).with_name('run-stage5-scheduled-task.py'));r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
class Tests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.ws=Path(self.t.name)/'workspace';self.state=self.ws/'state';self.root=self.state/'scheduler-runtime';self.root.mkdir(parents=True)
        for n in ('authority.sqlite3','provisioning.sqlite3','grant.json','key','known_hosts'):(self.state/n).write_text(n)
        self.c={'workspace':str(self.ws),'database':str(self.state/'authority.sqlite3'),'provisioning-db':str(self.state/'provisioning.sqlite3'),'grant':str(self.state/'grant.json'),'grant-sha256':r.digest((self.state/'grant.json').read_bytes()),'credential-reference':'test','evidence-ssh':'user@host','identity-file':str(self.state/'key'),'known-hosts':str(self.state/'known_hosts'),'generation':6,'revision':'a'*64}
        self.p=self.root/'config.json'
    def config(self):
        self.p.write_text(json.dumps(self.c));return r.load_config(self.p,r.digest(self.p.read_bytes()),self.root)
    def test_config(self):self.assertEqual(self.config(),self.c)
    def test_wrong_hash(self):
        self.config()
        with self.assertRaises(r.RunnerError):r.load_config(self.p,'0'*64,self.root)
    def test_grant_changed(self):
        (self.state/'grant.json').write_text('changed')
        with self.assertRaises(r.RunnerError):self.config()
    def test_extra_field(self):
        self.c['endpoint-id']='x'
        with self.assertRaises(r.RunnerError):self.config()
    def test_wrong_state(self):
        self.c['database']=self.c['workspace']
        with self.assertRaises(r.RunnerError):self.config()
    def test_args(self):
        a=r.arguments(self.c,'cycle-review');self.assertEqual(a[:2],['--mode','cycle-review']);self.assertNotIn('--endpoint-id',a)
    def test_busy(self):
        @contextlib.contextmanager
        def busy(path):raise r.Busy();yield
        self.assertEqual(r.run(self.root,self.c,'cycle',lock=busy)[1]['status'],'WORKSPACE_BUSY')
    def test_lock_path_and_release(self):
        events=[]
        @contextlib.contextmanager
        def lock(path):
            events.append(path)
            try:yield
            finally:events.append('released')
        with patch.object(r,'verify_files'):
            self.assertEqual(r.run(self.root,self.c,'cycle-review',lock=lock,executor=lambda *x:(0,{'status':'OK'}))[0],0)
        self.assertEqual(events,[self.ws.parent/'enterprise-candidate-install.lock','released'])
    def test_pin(self):
        with patch.object(r,'FILES',{'x':r.digest(b'a')}):
            (self.root/'x').write_bytes(b'a');r.verify_files(self.root);(self.root/'x').write_bytes(b'b')
            with self.assertRaises(r.RunnerError):r.verify_files(self.root)
    def test_cycle_result(self):
        (self.root/'run-stage5-scheduler-cycle.py').write_text('import json;print(json.dumps({"status":"NO_ELIGIBLE_ASSESSMENT"}));raise SystemExit(0)')
        self.assertEqual(r.invoke(self.root,self.c,'cycle'),(0,{'status':'NO_ELIGIBLE_ASSESSMENT'}))
    def test_raw_output_rejected(self):
        (self.root/'run-stage5-scheduler-cycle.py').write_text('print("secret-like unstructured output");raise SystemExit(2)')
        self.assertEqual(r.invoke(self.root,self.c,'cycle')[1]['status'],'INVALID_CYCLE_OUTPUT')
if __name__=='__main__':unittest.main()
