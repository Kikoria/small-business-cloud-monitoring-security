import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import endpoint_identity_collector as base
import endpoint_identity_scope as scoped
from endpoint_identity_synthetic_fixture import synthetic_configs
from identity import evaluate_inventory

NOW = 1800000000

class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.config = synthetic_configs()
        self.settings = scoped.from_configuration(self.config['organization.json'], self.config['enrollment-policy.json'])
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.state = self.root / 'state'; self.state.mkdir(mode=0o700)
        self.metrics = self.root / 'metrics'; self.metrics.mkdir(mode=0o755)
    def observation(self, addresses, stamp=NOW):
        return ('Mixed-Host', 'windows', addresses, stamp)
    def inspect(self, addresses):
        return scoped.inspect_observation(self.settings, self.observation(addresses))
    def collect(self, addresses, stamp=NOW):
        return scoped.collect_scoped(self.state, self.metrics, self.settings, discover=lambda: self.observation(addresses, stamp))
    def test_policy_projection(self):
        self.assertEqual(self.settings, dict(schema_version=1, customer_id='synthetic', environment='test', networks=['192.0.2.0/24'], hostname_case='upper'))
    def test_windows_multi_interface(self):
        result = self.inspect(['172.27.176.1','192.168.17.1','192.0.2.10','192.168.247.1'])
        self.assertEqual(result['selected_addresses'], ['192.0.2.10'])
        self.assertEqual(len(result['excluded_addresses']), 3)
        self.assertEqual(result['status'], 'READY')
        self.assertEqual(result['hostname'], 'MIXED-HOST')
    def test_no_match(self):
        self.assertEqual(self.inspect(['10.0.0.1'])['status'], 'NO_MATCH')
    def test_multiple_matches(self):
        self.assertEqual(self.inspect(['192.0.2.10','192.0.2.11'])['status'], 'AMBIGUOUS')
    def test_network_broadcast_excluded(self):
        self.assertEqual(self.inspect(['192.0.2.0','192.0.2.255'])['status'], 'NO_MATCH')
    def test_overlapping_networks_do_not_duplicate(self):
        self.settings['networks'].append('192.0.2.0/25')
        self.assertEqual(self.inspect(['192.0.2.10'])['selected_addresses'], ['192.0.2.10'])
    def test_point_to_point(self):
        self.settings['networks'] = ['192.0.2.10/31']
        self.assertEqual(self.inspect(['192.0.2.10'])['status'], 'READY')
    def test_invalid_scope_rejected(self):
        for networks in ([], ['0.0.0.0/0'], ['192.0.2.1/24'], ['192.0.2.1'], ['::/0'], ['192.0.2.0/24']*2):
            with self.subTest(networks=networks), self.assertRaises(base.CollectionError):
                scoped.validate_scope(dict(self.settings, networks=networks))
    def test_mapping_drift_rejected(self):
        self.config['organization.json']['inventory']['identity_labels']['address']='wrong'
        with self.assertRaises(base.CollectionError): scoped.from_configuration(self.config['organization.json'], self.config['enrollment-policy.json'])
    def test_scope_drift_rejected(self):
        self.config['organization.json']['inventory']['scope_labels']['customer_id']='other'
        with self.assertRaises(base.CollectionError): scoped.from_configuration(self.config['organization.json'], self.config['enrollment-policy.json'])
    def test_no_approved_network_requirement_rejected(self):
        self.config['enrollment-policy.json']['authorization']['require_approved_network']=False
        with self.assertRaises(base.CollectionError): scoped.from_configuration(self.config['organization.json'], self.config['enrollment-policy.json'])
    def test_preview_no_writes(self):
        self.inspect(['192.0.2.10'])
        self.assertEqual(list(self.state.iterdir()), [])
        self.assertEqual(list(self.metrics.iterdir()), [])
    def test_failure_does_not_refresh_metrics(self):
        self.collect(['192.0.2.10']); path = self.metrics/'endpoint_network.prom'; before = path.read_bytes()
        for addresses in (['192.0.2.10','192.0.2.11'],['10.0.0.1']):
            with self.assertRaises(base.CollectionError): self.collect(addresses, NOW+100)
            self.assertEqual(path.read_bytes(), before)
    def test_address_change_keeps_identity(self):
        first = self.collect(['192.0.2.10','10.0.0.1']); identity = (self.state/'identity.json').read_bytes()
        self.assertEqual(self.collect(['192.0.2.11'], NOW+10), first)
        self.assertEqual((self.state/'identity.json').read_bytes(), identity)
        text = (self.metrics/'endpoint_network.prom').read_text()
        self.assertIn('ip="192.0.2.11"', text); self.assertNotIn('ip="192.0.2.10"',text)
    def test_legacy_metric_not_overwritten_on_initialization(self):
        path = self.metrics/'endpoint_network.prom'; path.write_text('legacy\n')
        with self.assertRaises(base.CollectionError): self.collect(['192.0.2.10'])
        self.assertEqual(path.read_text(), 'legacy\n')
    def test_clone_conflict_preserved(self):
        eid = self.collect(['192.0.2.10'])
        def record(address, name):
            return dict(endpoint_id=eid,customer_id='synthetic',environment='test',hostname=name,address=address,
                operating_system='windows',identity_value=1,sample_timestamp=NOW,collection_timestamp=NOW,collection_sample_timestamp=NOW)
        result = evaluate_inventory([record('192.0.2.10','A'), record('192.0.2.11','B')], [], self.config, evaluation_time=NOW)
        self.assertEqual(result['status_counts'], {'IDENTITY_CONFLICT':2})
        self.assertEqual(result['eligible_count'], 0)
    def test_selected_address_not_automatically_authorized(self):
        eid = self.collect(['192.0.2.10'])
        row=dict(endpoint_id=eid,customer_id='synthetic',environment='test',hostname='MIXED-HOST',address='192.0.2.10',
                 operating_system='windows',identity_value=1,sample_timestamp=NOW,collection_timestamp=NOW,collection_sample_timestamp=NOW)
        result=evaluate_inventory([row], [], self.config, evaluation_time=NOW)
        self.assertEqual(result['status_counts'], {'PENDING_IDENTITY_VERIFICATION':1})
        self.assertEqual(result['eligible_count'], 0)

if __name__ == '__main__': unittest.main()
