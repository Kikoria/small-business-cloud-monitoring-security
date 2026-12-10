import copy
import unittest
from uuid import uuid4
from xml.etree.ElementTree import Element, SubElement
from adapters.greenbone.inventory import GreenboneInventory, InventoryError

NOW = 1800000000

def uid(): return str(uuid4())

def response(command, tag, rows):
    root = Element(command+'_response', status='200')
    root.extend(rows)
    count = SubElement(root, tag+'_count'); count.text = str(len(rows))
    for name in ('filtered','page'): SubElement(count,name).text = str(len(rows))
    return root

def resource(tag, id, name, fields=None, refs=None):
    node = Element(tag,id=id); SubElement(node,'name').text=name
    for key,value in (fields or {}).items(): SubElement(node,key).text=value
    for key,value in (refs or {}).items(): SubElement(node,key,id=value)
    return node

class Client:
    def __init__(self, responses): self.responses=responses; self.calls=[]
    def __getattr__(self, name):
        def get(**kwargs):
            self.calls.append((name,kwargs))
            return copy.deepcopy(self.responses[name,kwargs.get('trash',False)])
        return get

class GreenboneAdapterTests(unittest.TestCase):
    def setUp(self):
        s,c,p,t,k=[uid() for _ in range(5)]
        self.evidence=dict(schema_version=1,observed_at=NOW,complete=True,global_visibility=True,
            scanners=[dict(id=s,name='Scanner')],scan_configurations=[dict(id=c,name='Profile')],port_lists=[dict(id=p,name='Ports')],
            targets=[dict(id=t,name='Target',hosts=['10.20.0.5'],excluded_hosts=[],port_list_id=p,alive_test='Consider Alive',credential_ids=[],trashed=False)],
            tasks=[dict(id=k,name='Task',target_id=t,scanner_id=s,scan_configuration_id=c,schedule_id=None,status='done',trashed=False)])
        target=resource('target',t,'Target',{'hosts':'10.20.0.5','exclude_hosts':'','alive_tests':'Consider Alive','reverse_lookup_only':'0','reverse_lookup_unify':'0'},dict(port_list=p,**{x+'_credential':'' for x in ('ssh','smb','esxi','snmp','krb5','ssh_elevate')}))
        task=resource('task',k,'Task',{'status':'Done','usage_type':'scan'},dict(target=t,scanner=s,config=c,schedule=''))
        self.responses={}
        for method,command,tag,rows in [('get_scanners','get_scanners','scanner',[resource('scanner',s,'Scanner')]),('get_scan_configs','get_configs','config',[resource('config',c,'Profile')]),('get_port_lists','get_port_lists','port_list',[resource('port_list',p,'Ports')]),('get_targets','get_targets','target',[target]),('get_tasks','get_tasks','task',[task])]:
            self.responses[method,False]=response(command,tag,rows)
            self.responses[method,True]=response(command,tag,[])
        self.client=Client(self.responses)
    def collect(self): return GreenboneInventory(self.client,lambda:copy.deepcopy(self.evidence),clock=lambda:NOW).collect()
    def test_valid(self): self.assertEqual(self.collect(),self.evidence)
    def test_read_only(self):
        self.collect(); self.assertEqual(len(self.client.calls),10); self.assertTrue(all(n.startswith('get_') for n,_ in self.client.calls))
    def test_hidden_task(self):
        self.evidence['tasks'].append(dict(self.evidence['tasks'][0],id=uid()))
        with self.assertRaises(InventoryError): self.collect()
    def test_unverified(self):
        self.evidence['global_visibility']=False
        with self.assertRaises(InventoryError): self.collect()
    def test_stale(self):
        self.evidence['observed_at']-=1
        with self.assertRaises(InventoryError): self.collect()
    def test_pagination(self):
        self.responses['get_tasks',False].find('task_count/page').text='0'
        with self.assertRaises(InventoryError): self.collect()
    def test_status(self):
        self.responses['get_tasks',False].set('status','403')
        with self.assertRaises(InventoryError): self.collect()
    def test_missing_credential(self):
        target=self.responses['get_targets',False].find('target'); target.remove(target.find('ssh_credential'))
        with self.assertRaises(InventoryError): self.collect()
    def test_unknown_status(self):
        self.responses['get_tasks',False].find('task/status').text='Unknown'; self.evidence['tasks'][0]['status']='unknown'
        with self.assertRaises(InventoryError): self.collect()
    def test_unresolved_scope(self):
        self.responses['get_targets',False].find('target/hosts').text='host.example'; self.evidence['targets'][0]['hosts']=['host.example']
        with self.assertRaises(InventoryError): self.collect()
    def test_schedule_mismatch(self):
        self.responses['get_tasks',False].find('task/schedule').set('id',uid())
        with self.assertRaises(InventoryError): self.collect()
    def test_trash(self):
        old=copy.deepcopy(self.responses['get_tasks',False].find('task')); old.set('id',uid())
        self.responses['get_tasks',True]=response('get_tasks','task',[old]); self.evidence['tasks'].append(dict(self.evidence['tasks'][0],id=old.get('id'),trashed=True))
        self.assertEqual(sum(t['trashed'] for t in self.collect()['tasks']),1)

    def test_target_arguments(self):
        self.collect()
        for name, kwargs in self.client.calls:
            if name == 'get_targets': self.assertNotIn('details', kwargs)
            if name == 'get_tasks' and kwargs['trash']: self.assertNotIn('details', kwargs)
    def test_unknown_credential(self):
        SubElement(self.responses['get_targets',False].find('target'),'future_credential',id='')
        with self.assertRaises(InventoryError): self.collect()
    def test_hidden_catalog(self):
        self.responses['get_scan_configs',False]=response('get_configs','config',[])
        with self.assertRaises(InventoryError): self.collect()
    def test_rejected_trash(self):
        self.responses['get_tasks',True].set('status','400')
        with self.assertRaises(InventoryError): self.collect()
