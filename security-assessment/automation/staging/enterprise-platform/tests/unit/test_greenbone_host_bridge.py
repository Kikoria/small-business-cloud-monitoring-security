"""Host bridge exercises actual existing read contracts with fixture Docker/GMP."""
from contextlib import contextmanager
from copy import deepcopy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock
from xml.etree.ElementTree import Element
from adapters.greenbone import host_bridge as b
from adapters.greenbone.inventory import GreenboneInventory, InventoryMismatch
from adapters.credentials.providers import BasicCredential
import test_greenbone_inventory_adapter as inv

class HostBridgeTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.ws=Path(self.temp.name);(self.ws/'src').mkdir();(self.ws/'adapters').mkdir()
        self.settings=dict(transport='unix_socket',socket_path='/run/gvmd/gvmd.sock',timeout_seconds=15)
        self.image='sha256:'+'a'*64;self.mount=('fixture_gvmd_socket','/run/gvmd');self.secret=BasicCredential('reader','fixture-secret')
        self.fixture=inv.GreenboneAdapterTests();self.fixture.setUp()
        self.requests=[];self.closed=0
        @contextmanager
        def session(conn,credential):
            self.assertEqual(conn,self.settings);self.assertEqual(credential,self.secret)
            try:yield self.fixture.client
            finally:self.closed+=1
        self.session=session
        def runner(argv,**kw):
            request=json.loads(kw['input']);self.requests.append((argv,request,kw))
            return SimpleNamespace(returncode=0,stdout=b.worker(request,connection=lambda s:s,session=self.session))
        self.runner=runner
    def bridge(self,**kwargs):return b.HostGmpBridge(**dict(dict(workspace=self.ws,image_id=self.image,socket_mount=self.mount,settings=self.settings,credential=self.secret,runner=self.runner),**kwargs))
    def test_inventory_adapter_exact_match(self):
        client=self.bridge();self.assertEqual(GreenboneInventory(client,lambda:deepcopy(self.fixture.evidence),clock=lambda:inv.NOW).collect(),self.fixture.evidence);self.assertEqual(len(self.requests),10);self.assertEqual(self.closed,10)
    def test_inventory_mismatch_still_blocks(self):
        self.fixture.evidence['tasks'].append(dict(self.fixture.evidence['tasks'][0],id=inv.uid()))
        with self.assertRaises(InventoryMismatch):GreenboneInventory(self.bridge(),lambda:deepcopy(self.fixture.evidence),clock=lambda:inv.NOW).collect()
    def test_no_mutations(self):
        for method in ('create_target','create_task','start_task','delete_task','modify_task'):
            with self.assertRaises(AttributeError):getattr(self.bridge(),method)
        self.assertFalse(self.requests)
    def test_invalid_filter(self):
        with self.assertRaises(b.BridgeError):self.bridge().get_targets(filter_string='arbitrary')
        self.assertFalse(self.requests)
    def test_invalid_report_context(self):
        with self.assertRaises(b.BridgeError):self.bridge().get_report(inv.uid(),filter_string='rows=1')
        self.assertFalse(self.requests)
    def test_command_has_no_secrets_or_state_mount(self):
        self.bridge().get_targets(filter_string='rows=1',trash=False);argv,request,kw=self.requests[0]
        self.assertNotIn('fixture-secret',' '.join(argv));self.assertNotIn('env',kw);self.assertNotIn('shell',kw);self.assertEqual(request['password'],'fixture-secret');self.assertIn('none',argv);self.assertIn('--read-only',argv)
        self.assertFalse(any('target=/workspace,readonly' in arg for arg in argv));self.assertTrue(any('target=/workspace/src,readonly' in arg for arg in argv))
    def test_wrong_socket_mount(self):
        with self.assertRaises(b.BridgeError):self.bridge(socket_mount=('fixture','/other'))
    def test_unpinned_image(self):
        with self.assertRaises(b.BridgeError):self.bridge(image_id='latest')
    def test_unsafe_xml(self):
        with self.assertRaises(b.BridgeError):b.response_bytes(b'<!DOCTYPE foo><get_targets_response status="200"/>','get_targets')
    def test_wrong_response(self):
        with self.assertRaises(b.BridgeError):b.response_bytes(b'<get_tasks_response status="200"/>','get_targets')
    def test_failed_worker_redacted(self):
        client=self.bridge(runner=Mock(return_value=SimpleNamespace(returncode=1,stdout=b'fixture-secret')))
        with self.assertRaisesRegex(b.BridgeError,'^Authenticated GMP read failed$'):client.get_targets(filter_string='rows=1')
    def test_worker_rejects_mutations(self):
        with self.assertRaises(b.BridgeError):b.worker(dict(settings=self.settings,username='reader',password='fixture-secret',method='start_task',args=[],kwargs={}),connection=lambda _:self.fail(),session=self.session)
    def docker_fixture(self):
        deployment=dict(greenbone=dict(connection=self.settings),runtime=dict(compose_project_directory=str(self.ws),adapter='docker_compose',tools_service='tools'))
        doc=dict(services={'tools':dict(volumes=[dict(type='volume',source='socket',target='/run/gvmd')]),'manager':dict(image='registry/gvmd:stable')},volumes={'socket':dict(name=self.mount[0])})
        info=[dict(State=dict(Running=True),Mounts=[dict(Type='volume',Name=self.mount[0])])]
        def runner(argv,**kw):
            data=json.dumps(doc).encode() if 'config' in argv else b'a'*64 if 'ps' in argv else json.dumps(info).encode()
            return SimpleNamespace(returncode=0,stdout=data)
        return deployment,doc,info,runner
    def test_socket_resolution(self):
        deployment,_,_,runner=self.docker_fixture();self.assertEqual(b.resolve_socket(deployment,runner=runner),self.mount)
    def test_socket_not_mounted(self):
        deployment,_,info,runner=self.docker_fixture();info[0]['Mounts']=[]
        with self.assertRaises(b.BridgeError):b.resolve_socket(deployment,runner=runner)
    def test_ambiguous_socket(self):
        deployment,doc,_,runner=self.docker_fixture();doc['services']['tools']['volumes'].append(dict(type='volume',source='socket',target='/run'))
        with self.assertRaises(b.BridgeError):b.resolve_socket(deployment,runner=runner)
    def probe_fixture(self):
        deployment,_,_,_=self.docker_fixture();deployment['greenbone']['credentials']={r:dict(provider='fixture',reference=r) for r in b.ROLES}
        active=dict(generation=3,revision='revision',assessment_execution_authorized=False,configuration={'deployment.json':deployment})
        store=Mock();store.read_administrative.return_value=active
        resolver=Mock();resolver.resolve.return_value=self.secret
        class Client:
            def __getattr__(self,method):return lambda **kw:Element(b.METHODS[method]+'_response',status='200')
        return store,resolver,Client()
    def test_role_probe_no_authority(self):
        store,resolver,client=self.probe_fixture();out=b.probe(store,'token',resolver,self.ws,self.image,3,'revision',bridge=lambda *a:client,socket_resolver=lambda _:self.mount)
        self.assertEqual(out['status'],'GMP_ROLE_READS_COMPLETE');self.assertEqual(set(out['roles']),set(b.ROLES));self.assertFalse(out['global_visibility_verified']);self.assertFalse(out['effective_mutation_permissions_verified']);self.assertFalse(out['assessment_execution_authorized']);self.assertEqual(resolver.resolve.call_count,4)
    def test_missing_role_withheld(self):
        store,resolver,client=self.probe_fixture();resolver.resolve.side_effect=[self.secret,ValueError('secret'),self.secret,self.secret]
        out=b.probe(store,'token',resolver,self.ws,self.image,3,'revision',bridge=lambda *a:client,socket_resolver=lambda _:self.mount)
        self.assertEqual(out['status'],'GMP_ROLE_READS_WITHHELD');self.assertEqual(out['roles']['provisioning'],dict(status='WITHHELD',phase='credential_resolution'));self.assertNotIn('secret',json.dumps(out))
    def test_generation_mismatch(self):
        store,resolver,client=self.probe_fixture()
        with self.assertRaises(b.BridgeError):b.probe(store,'token',resolver,self.ws,self.image,2,'revision',bridge=lambda *a:client,socket_resolver=lambda _:self.mount)
        resolver.resolve.assert_not_called()
    def test_revision_change(self):
        store,resolver,client=self.probe_fixture();active=store.read_administrative.return_value;store.read_administrative.side_effect=[active,dict(active,generation=4)]
        with self.assertRaises(b.BridgeError):b.probe(store,'token',resolver,self.ws,self.image,3,'revision',bridge=lambda *a:client,socket_resolver=lambda _:self.mount)
if __name__=='__main__':unittest.main()
