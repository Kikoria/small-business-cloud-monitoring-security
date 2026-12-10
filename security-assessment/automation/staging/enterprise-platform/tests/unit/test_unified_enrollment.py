import copy
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4
from endpoint_identity_synthetic_fixture import synthetic_configs, SCOPE
from test_authorization import SyntheticPrincipalProvider, SyntheticIdentityProvider
from authorization import Principal, IdentityEvidence, PERMISSIONS
from configuration_authority import ConfigurationAuthorityStore, APPROVE_PERMISSION, ACTIVATE_PERMISSION
from assessment_planner import PlanningError
from adapters.grafana.inventory import InventoryError
from unified_enrollment import discover, preview, plan_from_authority, query_configuration, SHADOW
from state import RevisionConflict

NOW=1800000000
URL='https://example.invalid/api/v1/query'

class UnifiedEnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.configs=synthetic_configs()
        self.now=NOW
        self.rows=[self.row(10,'windows'),self.row(11,'linux')]
        self.resolver=SimpleNamespace(resolve=lambda _:None)
        self.calls=[]
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
    def row(self,n,os):
        return dict(SCOPE,endpoint_id=str(uuid4()),hostname=f'HOST-{n}',ip=f'192.0.2.{n}',os=os,job=os,instance=f'host-{n}')
    def transport(self,url,expr,at,credential,timeout):
        self.calls.append((expr,at))
        stamp=expr.startswith('timestamp(')
        name=expr.removeprefix('timestamp(').split('{')[0]
        self.assertIn(name,SHADOW)
        value=self.now-2 if stamp else self.now-5 if name==SHADOW[1] else 1
        return {'status':'success','data':{'resultType':'vector','result':[{'metric':dict(r,__name__=name),'value':[at,str(value)]} for r in self.rows]}}
    def preview(self,transport=None):
        return preview(self.configs,self.resolver,query_url=URL,transport=transport or self.transport,clock=lambda:self.now)
    def authority(self):
        def principal(name,permissions):return Principal(name,**SCOPE,permissions=frozenset(permissions),expires_at=NOW+600)
        self.approver=principal('approver',[APPROVE_PERMISSION]); self.activator=principal('activator',[ACTIVATE_PERMISSION]); self.operator=principal('operator',PERMISSIONS.values())
        self.principals=SyntheticPrincipalProvider(self.approver)
        self.identities=SyntheticIdentityProvider(None)
        store=ConfigurationAuthorityStore(Path(self.temp.name)/'test.sqlite3',SCOPE,create=True,principal_provider=self.principals,identity_provider=self.identities,clock=lambda:self.now)
        self.addCleanup(store.close)
        rev=store.record_configuration(self.configs)
        approval=store.approve_configuration(rev,'synthetic-credential','Test approval')
        self.principals.principal=self.activator
        store.activate_configuration(rev,approval['approval_id'],'synthetic-credential','Test activation',0)
        return store
    def register(self,store,row,approve=False):
        record=dict(SCOPE,endpoint_id=row['endpoint_id'],approved_address=row['ip'],operating_system=row['os'],identity_verified=False,authorization='pending')
        store.register_endpoint(record,'test','Test registration')
        if approve:
            self.principals.principal=self.operator
            for operation in ('verify_identity','approve'):
                self.identities.evidence=IdentityEvidence(str(uuid4()),row['endpoint_id'],**SCOPE,address=row['ip'],operating_system=row['os'],observed_at=self.now-5,expires_at=self.now+60)
                store.authorize_active(row['endpoint_id'],operation,'synthetic-credential','Test decision',store.get_endpoint(row['endpoint_id'])['revision'],1,evidence='synthetic-evidence')
    def plan(self,store,generation=1,transport=None):
        return plan_from_authority(store,self.resolver,expected_generation=generation,query_url=URL,transport=transport or self.transport,clock=lambda:self.now)
    def test_live_preview_two_os_pending(self):
        before=copy.deepcopy(self.configs); r=self.preview()
        self.assertEqual(r['evaluation']['status_counts'],{'PENDING_IDENTITY_VERIFICATION':2})
        self.assertEqual(len(r['pending_registration_previews']),2); self.assertEqual(r['evaluation']['eligible_count'],0)
        self.assertEqual(self.configs,before); self.assertFalse(r['registry_available']); self.assertFalse(r['assessment_execution_authorized'])
        self.assertEqual(len(self.calls),4); self.assertEqual(len({at for _,at in self.calls}),1)
    def test_add_endpoint(self):
        self.rows.append(self.row(12,'linux')); self.assertEqual(len(self.preview()['pending_registration_previews']),3)
    def test_network_rejection(self):
        self.rows[0]['ip']='198.51.100.10'; r=self.preview(); self.assertEqual(r['evaluation']['status_counts']['NETWORK_NOT_APPROVED'],1); self.assertEqual(len(r['pending_registration_previews']),1)
    def test_duplicate_uuid(self):
        self.rows[1]['endpoint_id']=self.rows[0]['endpoint_id']; self.assertEqual(self.preview()['evaluation']['status_counts'],{'IDENTITY_CONFLICT':2})
    def test_duplicate_ip(self):
        self.rows[1]['ip']=self.rows[0]['ip']; self.assertEqual(self.preview()['evaluation']['status_counts'],{'ADDRESS_CONFLICT':2})
    def test_duplicate_hostname(self):
        self.rows[1]['hostname']=self.rows[0]['hostname'].lower(); self.assertRaises(PlanningError,self.preview)
    def test_empty(self):
        self.rows=[]; self.assertRaises(PlanningError,self.preview)
    def test_exported_identity_collision(self):
        self.rows[0]['exported_hostname']='other'; self.assertRaises(InventoryError,self.preview)
    def test_full_label_mismatch(self):
        def transport(*args):
            p=self.transport(*args)
            if args[1].startswith(SHADOW[1]):p['data']['result'][0]['metric']['job']='different'
            return p
        self.assertRaises(PlanningError,self.preview,transport)
    def test_stale(self):
        def transport(*args):
            p=self.transport(*args)
            if args[1].startswith(SHADOW[1]):p['data']['result'][0]['value'][1]=str(NOW-1000)
            return p
        self.assertEqual(self.preview(transport)['evaluation']['status_counts']['STALE_OBSERVATION'],1)
    def test_url_conflict(self):
        self.configs['deployment.json']['grafana']['query_url']='https://other.invalid/api/v1/query'
        self.assertRaises(PlanningError,self.preview); self.assertFalse(self.calls)
    def test_url_invalid(self):
        self.assertRaises(PlanningError,query_configuration,self.configs,'http://example.invalid/api/v1/query')
    def test_authorized_mixed_plan(self):
        store=self.authority()
        for row in self.rows:self.register(store,row,True)
        before=store.list_registry(); result=self.plan(store)
        self.assertEqual(result['plan']['eligible_count'],2); self.assertTrue(result['validation']['valid'])
        self.assertEqual({c['operating_system'] for c in result['plan']['candidates']},{'windows','linux'})
        self.assertFalse(result['plan']['assessment_execution_authorized']); self.assertEqual(store.list_registry(),before)
    def test_pending_not_eligible(self):
        store=self.authority(); self.register(store,self.rows[0]); self.assertEqual(self.plan(store)['plan']['eligible_count'],0)
    def test_address_change(self):
        store=self.authority(); self.register(store,self.rows[0],True); self.rows[0]['ip']='192.0.2.99'
        r=self.plan(store)['plan']; self.assertIn('ADDRESS_CHANGE_REVALIDATION',[x['status'] for x in r['withheld']]); self.assertEqual(r['eligible_count'],0)
    def test_missing_registered_endpoint(self):
        store=self.authority(); missing=self.rows.pop(); self.register(store,missing,True)
        r=self.plan(store); self.assertEqual(r['missing_registry_endpoint_ids'],[missing['endpoint_id']]); self.assertEqual(r['plan']['eligible_count'],0)
    def test_generation_mismatch(self):
        store=self.authority(); self.assertRaises(RevisionConflict,self.plan,store,2); self.assertFalse(self.calls)
    def test_profile_override(self):
        p=copy.deepcopy(self.configs['scan-profiles.json']['profiles'][0]); p.update(profile_id='linux-only',supported_operating_systems=['linux']); self.configs['scan-profiles.json']['profiles'].append(p)
        self.configs['assessment-policy.json']['profile_selection']['operating_system_overrides']={'linux':'linux-only'}
        store=self.authority(); [self.register(store,row,True) for row in self.rows]
        self.assertEqual({x['operating_system']:x['profile_id'] for x in self.plan(store)['plan']['candidates']},{'windows':'test','linux':'linux-only'})
    def test_invalid_generation_boolean(self):
        store=self.authority(); self.assertRaises(PlanningError,self.plan,store,True); self.assertFalse(self.calls)
    def test_os_change(self):
        store=self.authority(); self.register(store,self.rows[0],True); self.rows[0]['os']='linux'
        r=self.plan(store)['plan']; self.assertIn('OS_CHANGE_REVALIDATION',[x['status'] for x in r['withheld']]); self.assertEqual(r['eligible_count'],0)
    def test_denied(self):
        store=self.authority(); self.register(store,self.rows[0]); self.principals.principal=self.operator
        store.authorize_active(self.rows[0]['endpoint_id'],'deny','synthetic-credential','Test denial',1,1)
        self.assertIn('DENIED',[x['status'] for x in self.plan(store)['plan']['withheld']])
    def test_cli_success_and_config_unchanged(self):
        import contextlib,io,json
        from unified_enrollment import main
        d=Path(self.temp.name)/'config'; d.mkdir()
        for name,doc in self.configs.items():(d/name).write_text(json.dumps(doc))
        before={p.name:p.read_bytes() for p in d.iterdir()}; out=io.StringIO()
        with contextlib.redirect_stdout(out):
            status=main(['--workspace',self.temp.name,'--query-url',URL,'--windows-credential-reference','test'],transport=self.transport,clock=lambda:self.now,provider=self.resolver)
        self.assertEqual(status,0); r=json.loads(out.getvalue()); self.assertTrue(r['configuration_files_unchanged']); self.assertFalse(r['operational_registry_accessed']); self.assertEqual(before,{p.name:p.read_bytes() for p in d.iterdir()})
    def test_cli_rejects_config_drift(self):
        import contextlib,io,json
        from unified_enrollment import main
        d=Path(self.temp.name)/'config'; d.mkdir()
        for name,doc in self.configs.items():(d/name).write_text(json.dumps(doc))
        def transport(*args):
            (d/'organization.json').write_text(json.dumps(self.configs['organization.json'],indent=2)); return self.transport(*args)
        out=io.StringIO()
        with contextlib.redirect_stdout(out),contextlib.redirect_stderr(io.StringIO()):
            status=main(['--workspace',self.temp.name,'--query-url',URL,'--windows-credential-reference','test'],transport=transport,clock=lambda:self.now,provider=self.resolver)
        self.assertEqual(status,1); self.assertEqual(out.getvalue(),'')
    def test_cli_rejects_invalid_url_before_credential(self):
        import contextlib,io,json
        from unified_enrollment import main
        d=Path(self.temp.name)/'config'; d.mkdir()
        for name,doc in self.configs.items():(d/name).write_text(json.dumps(doc))
        calls=[]; provider=SimpleNamespace(resolve=lambda ref:calls.append(ref))
        with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            status=main(['--workspace',self.temp.name,'--query-url','http://invalid.invalid/api/v1/query','--windows-credential-reference','test'],transport=self.transport,clock=lambda:self.now,provider=provider)
        self.assertEqual(status,1); self.assertEqual(calls,[])
