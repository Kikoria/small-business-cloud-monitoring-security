"""Collector-to-Grafana-to-enrollment contract tests with simulated Prometheus responses."""
import json
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from endpoint_identity_synthetic_fixture import synthetic_configs, SCOPE
from endpoint_identity_collector import collect, CollectionError
from adapters.grafana.inventory import GrafanaInventory, InventoryError
from identity import evaluate_inventory

NOW=1800000000
METRIC=re.compile(r'^(\w+)\{(.*)\} ([0-9.]+)$')
LABEL=re.compile(r'(\w+)=("(?:\\.|[^"\\])*")')

class CollectorInventoryContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.configs=synthetic_configs()
        self.lines=[]
        self.now=NOW
    def emit(self,name,addresses,os_name,observed=NOW-1):
        d=self.root/name; d.mkdir(exist_ok=True)
        state=d/'state'; metrics=d/'metrics'
        state.mkdir(mode=0o700,exist_ok=True); metrics.mkdir(mode=0o755,exist_ok=True)
        eid=collect(state,metrics,SCOPE['customer_id'],SCOPE['environment'],
                     discover=lambda:(name,os_name,addresses,observed))
        return eid,metrics/'endpoint_network.prom'
    def read(self,*paths):
        self.lines=[]
        for path in paths:
            for line in path.read_text().splitlines():
                if line.startswith('#'): continue
                match=METRIC.fullmatch(line)
                self.assertIsNotNone(match)
                metric,labels,value=match.groups()
                parsed={key:json.loads(val) for key,val in LABEL.findall(labels)}
                self.lines.append((metric,parsed,float(value)))
    def observe(self):
        def transport(url,expr,at,credential,timeout):
            stamp=expr.startswith('timestamp(')
            name=expr.removeprefix('timestamp(').split('{',1)[0]
            rows=[dict(metric=dict(labels,__name__=metric),value=[at,self.now if stamp else val])
                  for metric,labels,val in self.lines if metric==name]
            return dict(status='success',data=dict(resultType='vector',result=rows))
        adapter=GrafanaInventory(self.configs['deployment.json'],self.configs['organization.json'],
            SimpleNamespace(resolve=lambda _:None),transport=transport,clock=lambda:self.now)
        return adapter.observations()
    def evaluate(self):
        return evaluate_inventory(self.observe(),[],self.configs,evaluation_time=self.now)
    def test_two_os_contract(self):
        w,wp=self.emit('win',['192.0.2.10'],'windows')
        l,lp=self.emit('lin',['192.0.2.11'],'linux')
        self.read(wp,lp); obs=self.observe()
        self.assertEqual({row['endpoint_id'] for row in obs},{w,l})
        self.assertEqual({row['operating_system'] for row in obs},{'windows','linux'})
        self.assertEqual(self.evaluate()['status_counts'],{'PENDING_IDENTITY_VERIFICATION':2})
    def test_multi_address_current_policy_fails_closed(self):
        _,path=self.emit('multi',['192.0.2.10','192.0.2.11'],'linux')
        self.read(path)
        self.assertEqual(len(self.observe()),2)
        self.assertEqual(self.evaluate()['status_counts'],{'IDENTITY_CONFLICT':2})
        self.assertEqual(self.evaluate()['eligible_count'],0)
    def test_stale_collection_not_hidden_by_fresh_scrape(self):
        _,path=self.emit('lin',['192.0.2.11'],'linux',NOW-90)
        self.read(path)
        self.assertEqual(self.evaluate()['status_counts'],{'STALE_OBSERVATION':1})
    def test_duplicate_series_rejected(self):
        _,path=self.emit('lin',['192.0.2.11'],'linux')
        self.read(path,path)
        with self.assertRaises(InventoryError): self.observe()
    def test_ip_change_preserves_identity(self):
        before,path=self.emit('lin',['192.0.2.11'],'linux')
        after,path=self.emit('lin',['192.0.2.12'],'linux')
        self.read(path)
        self.assertEqual(before,after)
        self.assertEqual(self.observe()[0]['address'],'192.0.2.12')
