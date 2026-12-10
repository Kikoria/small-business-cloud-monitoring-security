import copy, importlib.util, unittest
from datetime import datetime, timezone
from pathlib import Path
p=Path(__file__).with_name('run-stage5-runtime-recovery-v2.py');spec=importlib.util.spec_from_file_location('recovery',p);r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
AT=datetime(2026,12,7,tzinfo=timezone.utc)
def entry(n,i,deps=None,kind='service',health=False):return dict(id=f'{i:064x}',name=n,project='lab',service=n,kind=kind,health_required=health,depends_on=deps or {})
def row(e,status='running',health=None,exitcode=0):return {'Id':e['id'],'Name':'/'+e['name'],'Config':{'Labels':{'com.docker.compose.project':e['project'],'com.docker.compose.service':e['service']}},'State':{'Status':status,'Running':status=='running','ExitCode':exitcode,'Health':{'Status':health},'StartedAt':'t'},'RestartCount':0,'Mounts':[{'Type':'volume','Name':'feed','Destination':'/mnt' if e['service']=='feed' else '/var/lib/openvas/plugins'}]}
class Docker:
    def __init__(self,rows):self.rows=rows;self.started=[];self.feed_logs='ok';self.scan_logs='ok'
    def inspect(self,ids):return {k:copy.deepcopy(self.rows[k]) for k in ids if k in self.rows}
    def start(self,id):self.started.append(id);self.rows[id]['State'].update(Status='running',Running=True)
    def logs(self,d):return self.feed_logs if d['Name']=='/feed' else self.scan_logs
    def readable(self,d,p):pass
class Tests(unittest.TestCase):
    def setUp(self):
        self.c={'workspace':'x','context':'desktop-linux','containers':{'init':entry('init',1,kind='completed'),'feed':entry('feed',2,health=True),'scan':entry('scan',3,{'init':'service_completed_successfully','feed':'service_healthy'}),'db':entry('db',4,health=True),'forward':entry('forward',5,{'db':'service_healthy'})},'feed':'feed','scanner':'scan','feed_scanners':['scan'],'evidence':{'host':'u@h','identity_file':'key','known_hosts':'known'}}
        self.d=Docker({e['id']:row(e,'exited' if k=='init' else 'running','healthy' if e['health_required'] else None) for k,e in self.c['containers'].items()})
    def stop(self,k,code=0):self.d.rows[self.c['containers'][k]['id']]['State'].update(Status='exited',Running=False,ExitCode=code)
    def run_cycle(self,mode='review',evidence=True):
        def feed(x):
            if x!='ok':raise ValueError('incomplete')
            return AT
        def scan(x,t):
            if x!='ok':raise ValueError('not ready')
            return AT,'202611210546'
        return r.recover(self.c,self.d,mode,feed,scan,lambda:evidence)
    def test_healthy(self):self.assertEqual(self.run_cycle()['status'],'RUNTIME_READY');self.assertEqual(self.d.started,[])
    def test_review_no_start(self):self.stop('forward');self.assertEqual(self.run_cycle()['containers']['forward']['decision'],'WOULD_START');self.assertEqual(self.d.started,[])
    def test_restore(self):self.stop('forward');self.assertEqual(self.run_cycle('recover')['started_services'],['forward']);self.assertEqual(self.d.started,[self.c['containers']['forward']['id']])
    def test_init_never_restarted(self):self.stop('init',1);self.stop('scan');x=self.run_cycle('recover');self.assertEqual(x['containers']['init']['decision'],'OPERATOR_REVIEW_REQUIRED');self.assertEqual(x['containers']['scan']['decision'],'WAIT_DEPENDENCY');self.assertEqual(self.d.started,[])
    def test_feed_wait(self):self.stop('scan');self.d.feed_logs='copying';self.assertEqual(self.run_cycle('recover')['containers']['scan']['decision'],'WAIT_FEED_COPY');self.assertEqual(self.d.started,[])
    def test_scanner_already_running_never_restarts(self):self.d.scan_logs='failed';x=self.run_cycle('recover');self.assertEqual(x['status'],'RUNTIME_NOT_READY');self.assertEqual(self.d.started,[])
    def test_feed_health_gate(self):self.stop('scan');self.d.rows[self.c['containers']['feed']['id']]['State']['Health']['Status']='starting';self.assertEqual(self.run_cycle('recover')['containers']['scan']['decision'],'WAIT_DEPENDENCY')
    def test_failed_container(self):self.stop('forward',137);self.assertEqual(self.run_cycle('recover')['containers']['forward']['decision'],'OPERATOR_REVIEW_REQUIRED')
    def test_dependency_order(self):self.stop('db');self.stop('forward');self.assertEqual(self.run_cycle('recover')['started_services'],['db','forward'])
    def test_missing_container(self):self.stop('forward');del self.d.rows[self.c['containers']['scan']['id']];self.assertRaises(r.RecoveryError,self.run_cycle,'recover');self.assertEqual(self.d.started,[])
    def test_identity_changed(self):self.stop('forward');self.d.rows[self.c['containers']['scan']['id']]['Name']='/wrong';self.assertRaises(r.RecoveryError,self.run_cycle,'recover');self.assertEqual(self.d.started,[])
    def test_cycle_rejected(self):self.c['containers']['db']['depends_on']={'forward':'service_started'};self.assertRaises(r.RecoveryError,self.run_cycle)
    def test_evidence_down(self):self.assertEqual(self.run_cycle(evidence=False)['status'],'RUNTIME_NOT_READY')
    def test_volume_mismatch(self):self.d.rows[self.c['containers']['scan']['id']]['Mounts'][0]['Name']='wrong';self.assertFalse(self.run_cycle()['scanner_readiness']['scanner_vt_ready'])
    def test_duplicate_id(self):self.c['containers']['forward']['id']=self.c['containers']['db']['id'];self.assertRaises(r.RecoveryError,self.run_cycle)
    def test_oom_not_restarted(self):self.stop('forward');self.d.rows[self.c['containers']['forward']['id']]['State']['OOMKilled']=True;self.assertEqual(self.run_cycle('recover')['containers']['forward']['decision'],'OPERATOR_REVIEW_REQUIRED')
    def test_explicit_exit_code_recovery(self):
        self.c['containers']['forward']['recoverable_exit_codes']=[0,2,143]
        self.stop('forward',2)
        self.assertEqual(self.run_cycle()['containers']['forward']['decision'],'WOULD_START')
        self.assertEqual(self.d.started,[])
        self.assertEqual(self.run_cycle('recover')['started_services'],['forward'])
    def test_exit_code_isolation(self):
        self.c['containers']['forward']['recoverable_exit_codes']=[0,2,143]
        self.stop('db',2);self.stop('scan',2)
        x=self.run_cycle('recover');self.assertEqual(self.d.started,[])
        for k in ('db','scan'):self.assertEqual(x['containers'][k]['decision'],'OPERATOR_REVIEW_REQUIRED')
    def test_explicit_exit_code_oom_rejected(self):
        self.c['containers']['forward']['recoverable_exit_codes']=[2]
        self.stop('forward',2);self.d.rows[self.c['containers']['forward']['id']]['State']['OOMKilled']=True
        self.assertEqual(self.run_cycle('recover')['containers']['forward']['decision'],'OPERATOR_REVIEW_REQUIRED')
        self.assertEqual(self.d.started,[])
    def test_docker_error_rejected(self):
        self.c['containers']['forward']['recoverable_exit_codes']=[2]
        self.stop('forward',2);self.d.rows[self.c['containers']['forward']['id']]['State']['Error']='runtime error'
        self.assertEqual(self.run_cycle('recover')['containers']['forward']['decision'],'OPERATOR_REVIEW_REQUIRED')
        self.assertEqual(self.d.started,[])
    def test_invalid_policy(self):
        for codes in ([],[True],[2,2],[-1],[256],['2'],2,None):
            with self.subTest(codes=codes):
                self.c['containers']['forward']['recoverable_exit_codes']=codes
                self.assertRaises(r.RecoveryError,self.run_cycle,'recover')
                self.assertEqual(self.d.started,[])
    def test_completed_policy_forbidden(self):
        self.c['containers']['init']['recoverable_exit_codes']=[0,2]
        self.assertRaises(r.RecoveryError,self.run_cycle,'recover');self.assertEqual(self.d.started,[])
    def test_default_exit_two_rejected(self):
        self.stop('forward',2)
        self.assertEqual(self.run_cycle('recover')['containers']['forward']['decision'],'OPERATOR_REVIEW_REQUIRED')
        self.assertEqual(self.d.started,[])
    def test_recheck_policy_before_start(self):
        self.c['containers']['forward']['recoverable_exit_codes']=[2]
        self.stop('forward',2)
        original=self.d.inspect
        calls=[0]
        def changed(ids):
            calls[0]+=1
            if calls[0]==2:self.stop('forward',137)
            return original(ids)
        self.d.inspect=changed
        self.assertRaises(r.RecoveryError,self.run_cycle,'recover');self.assertEqual(self.d.started,[])
if __name__=='__main__':unittest.main()
