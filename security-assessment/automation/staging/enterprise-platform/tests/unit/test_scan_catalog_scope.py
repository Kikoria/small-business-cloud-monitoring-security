import copy, unittest
from uuid import uuid4
from adapters.greenbone.postgresql import normalize_snapshot, SnapshotError, SQL
from adapters.greenbone.inventory import GreenboneInventory, InventoryError
import test_greenbone_inventory_adapter as fixture_module
NOW = fixture_module.NOW

def uid(): return str(uuid4())

class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.s=dict(read_only='on',observed_at=NOW,tasks=[],targets_login_data=[],targets_trash_login_data=[])
        for t in ('scanners','configs','port_lists','schedules','credentials','targets'):
            self.s[t]=[]; self.s[t+'_trash']=[]
        self.m=dict(locations={0:'active',1:'trash'},statuses={0:'done'},alive_tests={0:'Consider Alive'},hidden={0:False,2:True})
        self.s['configs']=[dict(id=i+1,uuid=uid(),name=f'Generated {kind} {i}',usage_type=kind) for i,kind in enumerate(['scan']*7+['policy']*7)]
        self.s['scanners']=[dict(id=1,uuid=uid(),name='Scanner')]
        self.s['port_lists']=[dict(id=1,uuid=uid(),name='Ports')]
        self.s['targets']=[dict(id=1,uuid=uid(),name='Target',hosts='10.20.0.5',exclude_hosts='',port_list=1,alive_test=0,reverse_lookup_only=0,reverse_lookup_unify=0)]
    def norm(self): return normalize_snapshot(self.s,self.m,NOW)
    def task(self,hidden=0,config=1):
        return dict(id=1,uuid=uid(),name='Task',hidden=hidden,run_status=0,config=config,target=1,schedule=0,scanner=1,config_location=0,target_location=0,schedule_location=0,scanner_location=0,agent_group=0,oci_image_target=0,web_application_target=0,usage_type='scan')
    def test_scope(self):
        out=self.norm(); self.assertEqual({x['id'] for x in out['scan_configurations']},{x['uuid'] for x in self.s['configs'][:7]})
        self.assertEqual(len(self.s['configs']),14)
    def test_sql_columns(self):
        sql=SQL.read_text(); self.assertIn('id,uuid,name,usage_type FROM public.configs)',sql); self.assertIn('id,uuid,name,usage_type FROM public.configs_trash)',sql)
    def test_unknown_type(self):
        self.s['configs'][0]['usage_type']='future'
        with self.assertRaises(SnapshotError): self.norm()
    def test_missing_type(self):
        del self.s['configs'][0]['usage_type']
        with self.assertRaises(SnapshotError): self.norm()
    def test_null_type(self):
        self.s['configs'][0]['usage_type']=None
        with self.assertRaises(SnapshotError): self.norm()
    def test_policy_trash(self):
        self.s['configs_trash'].append(self.s['configs'].pop())
        self.assertEqual(len(self.norm()['scan_configurations']),7)
    def test_scan_trash_rejected(self):
        self.s['configs_trash'].append(self.s['configs'].pop(0))
        with self.assertRaises(SnapshotError): self.norm()
    def test_unknown_trash_type(self):
        self.s['configs_trash'].append(dict(id=99,uuid=uid(),name='Other',usage_type='unknown'))
        with self.assertRaises(SnapshotError): self.norm()
    def test_duplicate_policy_uuid(self):
        self.s['configs'][8]['uuid']=self.s['configs'][7]['uuid']
        with self.assertRaises(SnapshotError): self.norm()
    def test_scan_referencing_policy(self):
        self.s['tasks']=[self.task(config=8)]
        with self.assertRaises(SnapshotError): self.norm()
    def test_policy_task_remains_blocking(self):
        self.s['tasks']=[dict(self.task(),usage_type='audit')]
        with self.assertRaises(SnapshotError): self.norm()
    def test_hidden_trash_preserved(self):
        self.s['tasks']=[self.task(hidden=2)]; evidence=self.norm()
        self.assertTrue(evidence['tasks'][0]['trashed'])
        self.assertEqual(evidence['tasks'][0]['id'],self.s['tasks'][0]['uuid'])
    def test_composition_and_hidden_trash_rejection(self):
        # Reuse existing GMP fixture to prove exact comparison still gates the inventory.
        fixture=fixture_module.GreenboneAdapterTests(); fixture.setUp(); expected=fixture.evidence
        self.s['configs'][0].update(uuid=expected['scan_configurations'][0]['id'],name=expected['scan_configurations'][0]['name'])
        self.s['configs']=self.s['configs'][:1]+self.s['configs'][7:]
        self.s['scanners'][0].update(uuid=expected['scanners'][0]['id'],name=expected['scanners'][0]['name'])
        self.s['port_lists'][0].update(uuid=expected['port_lists'][0]['id'],name=expected['port_lists'][0]['name'])
        self.s['targets'][0].update(uuid=expected['targets'][0]['id'],name=expected['targets'][0]['name'])
        self.s['tasks']=[dict(self.task(),uuid=expected['tasks'][0]['id'],name=expected['tasks'][0]['name'])]
        self.assertEqual(self.norm(),expected)
        result=GreenboneInventory(fixture.client,self.norm,clock=lambda:NOW).collect(); self.assertEqual(result,expected)
        self.s['tasks'].append(dict(self.task(hidden=2),id=2))
        with self.assertRaisesRegex(InventoryError,'Independent inventory mismatch: tasks'):
            GreenboneInventory(fixture.client,self.norm,clock=lambda:NOW).collect()
