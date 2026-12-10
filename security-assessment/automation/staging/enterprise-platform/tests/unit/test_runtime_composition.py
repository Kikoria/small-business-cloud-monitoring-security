"""Read-only composition tests: genuine SQL normalization and GMP read adapter,
fixture transport and authority, no external connections or credentials."""
from contextlib import contextmanager
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace
from adapters.credentials.providers import BasicCredential
from adapters.greenbone.connection import ReadOnlyGmp, inventory_session
from adapters.greenbone.inventory import InventoryMismatch
import runtime_composition as r
import test_scan_catalog_scope as sql_fixture
import test_greenbone_inventory_adapter as gmp_fixture

NOW=gmp_fixture.NOW

class RuntimeCompositionTests(unittest.TestCase):
    def setUp(self):
        self.sql=sql_fixture.ScopeTests(); self.sql.setUp()
        self.gmp=gmp_fixture.GreenboneAdapterTests(); self.gmp.setUp()
        e=self.gmp.evidence
        for table,key in [('scanners','scanners'),('port_lists','port_lists'),('targets','targets'),('configs','scan_configurations')]:
            self.sql.s[table][0].update(uuid=e[key][0]['id'],name=e[key][0]['name'])
        self.sql.s['configs']=self.sql.s['configs'][:1]+self.sql.s['configs'][7:]
        self.sql.s['tasks']=[dict(self.sql.task(),uuid=e['tasks'][0]['id'],name=e['tasks'][0]['name'])]
        self.expected=hashlib.sha256(r.SQL.read_bytes()).hexdigest()
        self.calls=[]
        def transport(query):
            self.calls.append(query); return json.dumps(self.sql.s).encode()
        self.transport=transport
        self.reader=r.IndependentInventoryReader(transport,self.sql.m,self.expected,clock=lambda:NOW)
        self.d=tempfile.TemporaryDirectory(); self.addCleanup(self.d.cleanup)
        self.folder=Path(self.d.name)
        self.credential=BasicCredential('reader','fixture-password')
        self.active=dict(generation=1,revision='fixture-revision',operational_policy_authorized=False,assessment_execution_authorized=False,
            configuration={'deployment.json':{'greenbone':{'connection':{'transport':'unix_socket','socket_path':'/run/fixture.sock','timeout_seconds':15},'credentials':{'inventory':{'provider':'fixture','reference':'reader'}}}}})
        self.store=Mock(); self.store.read_administrative.return_value=deepcopy(self.active)
        self.resolver=Mock(); self.resolver.resolve.return_value=self.credential
        self.preview=dict(plan=dict(configuration_revision=self.active['revision'],candidates=[{}]),observations=[{}],provisioning_authorized=False,assessment_execution_authorized=False)
        self.planner=Mock(); self.planner.validate_plan.return_value=dict(valid=True,assessment_execution_authorized=False,provisioning_authorized=False)
        self.session_closed=False
        @contextmanager
        def client_session(conn, cred):
            self.assertIs(cred,self.credential)
            try: yield ReadOnlyGmp(self.gmp.client)
            finally: self.session_closed=True
        self.session=client_session
    def snapshot(self,**kwargs):
        with patch.object(r,'plan_from_authority',return_value=deepcopy(self.preview)) as plan,patch.object(r,'AssessmentPlanner',return_value=self.planner):
            return r.read_only_runtime_snapshot(self.store,'fixture-authority',self.resolver,self.reader,**dict(dict(generation=1,clock=lambda:NOW,connection_factory=lambda cfg:cfg,session_factory=self.session),**kwargs))
    def test_independent_normalization(self): self.assertEqual(self.reader(),self.gmp.evidence)
    def test_reader_requeries(self): self.reader();self.reader();self.assertEqual(self.calls,[r.SQL.read_bytes()]*2)
    def test_sql_digest_rejected_before_transport(self):
        reader=r.IndependentInventoryReader(self.transport,self.sql.m,'0'*64,clock=lambda:NOW)
        with self.assertRaises(r.RuntimeCompositionError): reader()
        self.assertEqual(self.calls,[])
    def test_stale_snapshot(self):
        self.sql.s['observed_at']-=1
        with self.assertRaises(r.RuntimeCompositionError): self.reader()
    def test_write_mode_rejected(self):
        self.sql.s['read_only']='off'
        with self.assertRaises(r.RuntimeCompositionError): self.reader()
    def test_duplicate_json_rejected(self):
        reader=r.IndependentInventoryReader(lambda _:b'{"read_only":"on","read_only":"off"}',self.sql.m,self.expected,clock=lambda:NOW)
        with self.assertRaises(r.RuntimeCompositionError): reader()
    def test_mapping_must_be_integer_keyed(self):
        with self.assertRaises(r.RuntimeCompositionError): r.IndependentInventoryReader(self.transport,dict(self.sql.m,hidden={'0':False}),self.expected)
    def test_mapping_isolated(self):
        self.sql.m['alive_tests'].clear();self.assertEqual(self.reader(),self.gmp.evidence)
    def compose(self,runner,**kwargs):
        return r.ComposeSqlTransport(**dict(dict(project_directory=self.folder,service='fixture-db',database='fixture',db_role='evidence_reader',os_user='reader',runner=runner),**kwargs))
    def test_compose_transport(self):
        runner=Mock(return_value=SimpleNamespace(returncode=0,stdout=b'{}'))
        transport=self.compose(runner); self.assertEqual(transport(r.SQL.read_bytes()),b'{}')
        args,kw=runner.call_args
        self.assertEqual(args[0][:6],['docker','compose','exec','-T','--user','reader'])
        self.assertIn('--username=evidence_reader',args[0]);self.assertIn('--no-password',args[0]);self.assertEqual(kw['input'],r.SQL.read_bytes());self.assertNotIn('shell',kw)
    def test_compose_no_elevation(self):
        with self.assertRaises(r.RuntimeCompositionError): self.compose(Mock(),db_role='postgres')
    def test_compose_rejects_arbitrary_sql(self):
        runner=Mock();transport=self.compose(runner)
        with self.assertRaises(r.RuntimeCompositionError): transport(b'SELECT 1')
        runner.assert_not_called()
    def test_compose_failure_redacted(self):
        transport=self.compose(Mock(return_value=SimpleNamespace(returncode=1,stdout=b'fixture-secret')))
        with self.assertRaisesRegex(r.RuntimeCompositionError,'^Read-only database transport failed$'): transport(r.SQL.read_bytes())
    def test_compose_timeout_redacted(self):
        transport=self.compose(Mock(side_effect=subprocess.TimeoutExpired(['fixture-secret'],1)))
        with self.assertRaisesRegex(r.RuntimeCompositionError,'^Read-only database transport failed$'): transport(r.SQL.read_bytes())
    def test_snapshot(self):
        result=self.snapshot(); self.assertEqual(result['status'],'READ_ONLY_RUNTIME_VERIFIED');self.assertTrue(result['global_visibility_verified']);self.assertFalse(result['assessment_execution_authorized']);self.assertFalse(result['provisioning_authorized']);self.assertEqual(result['candidate_count'],1)
        self.assertEqual(len(self.gmp.client.calls),10);self.assertTrue(self.session_closed);self.assertEqual(self.store.read_administrative.call_count,2);self.planner.validate_plan.assert_called_once()
        self.assertNotIn('fixture-password',json.dumps(result))
    def test_generation_drift_before_queries(self):
        with self.assertRaises(r.RuntimeCompositionError): self.snapshot(generation=2)
        self.resolver.resolve.assert_not_called();self.assertEqual(self.calls,[])
    def test_authority_drift(self):
        self.store.read_administrative.side_effect=[self.active,dict(self.active,generation=2)]
        with self.assertRaises(r.RuntimeCompositionError): self.snapshot()
        self.assertTrue(self.session_closed)
    def test_plan_revalidation(self):
        self.planner.validate_plan.return_value['valid']=False
        with self.assertRaises(r.RuntimeCompositionError): self.snapshot()
    def test_historical_omission_still_blocks(self):
        self.sql.s['tasks'].append(dict(self.sql.task(hidden=2),id=2))
        with self.assertRaises(InventoryMismatch): self.snapshot()
        self.assertTrue(self.session_closed)
    def test_readonly_gmp_does_not_export_mutations(self):
        with self.assertRaises(AttributeError): ReadOnlyGmp(self.gmp.client).create_target
    def test_local_configuration_review(self):
        (self.folder/'config').mkdir(); (self.folder/'config'/'runtime.json').write_text(json.dumps(dict(schema_version=1,operational=dict(enabled=False,live_authentication_enabled=False,permission_application_enabled=False,assessment_execution_enabled=False))),encoding='utf-8')
        configs={'assessment-policy.json':dict(provisioning=dict(enabled=False),execution=dict(enabled=False),scheduling=dict(enabled=False)),'enrollment-policy.json':dict(discovery=dict(enabled=True),authorization=dict(mode='discovery_only')),'deployment.json':dict(grafana=dict(query_url=None))}
        with patch.object(r,'load_configuration',return_value=(configs,{},'fixture')):
            report=r.inspect_workspace(self.folder)
        self.assertFalse(report['checks']['grafana_query_url_configured']);self.assertFalse(report['active_authority_verified']);self.assertFalse(report['greenbone_requests_performed'])

if __name__=='__main__': unittest.main()
