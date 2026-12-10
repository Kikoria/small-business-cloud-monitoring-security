"""Adapter/normalizer/reconciliation integration with offline GMP fixtures."""
import copy
import unittest
from adapters.greenbone.inventory import GreenboneInventory, InventoryError, InventoryMismatch
from greenbone_reconciliation import validate_inventory, GreenboneReconciler, ReconciliationError
import test_greenbone_inventory_adapter as fixtures
import test_scan_catalog_scope as catalog

NOW = fixtures.NOW

class VisibilityIntegrationTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.GreenboneAdapterTests(); f.setUp()
        self.f = f
        self.history = dict(f.evidence['tasks'][0], id=fixtures.uid(), name='Historical fixture', trashed=True, status='new')
        self.adapter = GreenboneInventory(f.client, lambda: copy.deepcopy(f.evidence), clock=lambda:NOW)

    def omit_history(self):
        self.f.evidence['tasks'].append(copy.deepcopy(self.history))

    def test_exact_collect_unchanged(self):
        self.assertEqual(self.adapter.collect(), self.f.evidence)
        self.assertEqual(len(self.f.client.calls),10)

    def test_exact_diagnostic_not_authorization(self):
        r=self.adapter.inspect_visibility()
        self.assertEqual(r['status'],'EXACT_MATCH')
        self.assertFalse(r['global_visibility_established'])
        self.assertFalse(r['assessment_execution_authorized'])
        self.assertFalse(r['provisioning_authorized'])
        self.assertNotIn('tasks',r)

    def test_missing_history_report(self):
        self.omit_history(); r=self.adapter.inspect_visibility()
        self.assertEqual(r['status'],'HISTORICAL_ONLY_DISCREPANCY')
        self.assertEqual(r['missing_historical_tasks'],[self.history])
        self.assertEqual(r['independent_task_count'],2)
        self.assertEqual(r['visible_task_count'],1)
        self.assertFalse(r['global_visibility_established'])

    def test_missing_history_blocks_collect(self):
        self.omit_history()
        with self.assertRaisesRegex(InventoryMismatch,'Independent inventory mismatch: tasks') as ctx:
            self.adapter.collect()
        self.assertEqual(ctx.exception.report['missing_historical_tasks'],[self.history])
        self.assertFalse(ctx.exception.report['assessment_execution_authorized'])

    def test_report_preserves_input(self):
        self.omit_history(); before=copy.deepcopy(self.f.evidence)
        report=self.adapter.inspect_visibility(); report['missing_historical_tasks'][0]['name']='changed'
        self.assertEqual(self.f.evidence,before)

    def test_missing_active_not_historical(self):
        self.omit_history(); self.f.responses['get_tasks',False]=fixtures.response('get_tasks','task',[])
        report=self.adapter.inspect_visibility()
        self.assertEqual(report['status'],'INVENTORY_MISMATCH')
        self.assertEqual(report['other_missing_task_ids'],[self.f.evidence['tasks'][0]['id']])
        with self.assertRaises(InventoryMismatch): self.adapter.collect()

    def test_scheduled_historical_blocks(self):
        self.omit_history(); self.f.evidence['tasks'][-1]['schedule_id']=fixtures.uid()
        r=self.adapter.inspect_visibility()
        self.assertEqual(r['status'],'INVENTORY_MISMATCH')
        self.assertEqual(r['missing_historical_tasks'],[])

    def test_catalog_missing_reports_mismatch(self):
        self.omit_history(); self.f.responses['get_scan_configs',False]=fixtures.response('get_configs','config',[])
        r=self.adapter.inspect_visibility()
        self.assertEqual(r['status'],'INVENTORY_MISMATCH')
        self.assertEqual(r['catalog_or_target_mismatches'],['scan_configurations'])
        with self.assertRaisesRegex(InventoryMismatch,'scan_configurations'): self.adapter.collect()

    def test_changed_visible_task(self):
        self.omit_history(); self.f.responses['get_tasks',False].find('task/status').text='New'
        self.assertEqual(self.adapter.inspect_visibility()['status'],'INVENTORY_MISMATCH')

    def test_stale_evidence_blocks_diagnostic(self):
        self.f.evidence['observed_at']-=1
        with self.assertRaises(InventoryError): self.adapter.inspect_visibility()

    def test_expiry_during_comparison(self):
        times=iter([NOW,NOW,NOW+60]); self.adapter.clock=lambda:next(times)
        with self.assertRaisesRegex(InventoryError,'comparison expired'): self.adapter.inspect_visibility()

    def test_incomplete_page_blocks_diagnostic(self):
        self.f.responses['get_tasks',False].find('task_count/page').text='0'
        with self.assertRaises(InventoryError): self.adapter.inspect_visibility()

    def test_bad_independent_scope_blocks_diagnostic(self):
        self.f.evidence['targets'][0]['hosts']=['unresolved.example']
        with self.assertRaises(InventoryError): self.adapter.inspect_visibility()

    def test_report_not_inventory(self):
        with self.assertRaises(ReconciliationError): validate_inventory(self.adapter.inspect_visibility(),NOW,60)

    def test_exact_trash_preserved_by_reconciliation(self):
        self.omit_history()
        old=copy.deepcopy(self.f.responses['get_tasks',False].find('task'))
        old.set('id',self.history['id']); old.find('name').text=self.history['name']; old.find('status').text='New'
        self.f.responses['get_tasks',True]=fixtures.response('get_tasks','task',[old])
        result=self.adapter.collect(); idx=validate_inventory(result,NOW,60)
        self.assertEqual(idx['tasks'][self.history['id']],self.history)
        # Reconciler contract test: the planner is a fixture, not operational authority.
        class Planner:
            def validate_plan(self,*args): return dict(valid=True,provisioning_authorized=False,assessment_execution_authorized=False)
        plan=dict(candidates=[],valid_until=NOW+60,organization={},plan_id=fixtures.uid(),plan_digest='fixture',configuration_generation=1,configuration_revision='fixture',registry_digest='fixture')
        r=GreenboneReconciler(Planner(),max_inventory_age_seconds=60,clock=lambda:NOW).reconcile(plan,[],result,[])
        self.assertEqual(r['active_task_ids'],[])
        self.assertFalse(r['provisioning_authorized'])
        self.assertFalse(r['assessment_execution_authorized'])

    def test_catalog_sql_to_gmp_history(self):
        c=catalog.ScopeTests(); c.setUp(); e=self.f.evidence
        for table,key in [('scanners','scanners'),('port_lists','port_lists'),('targets','targets'),('configs','scan_configurations')]:
            c.s[table][0].update(uuid=e[key][0]['id'],name=e[key][0]['name'])
        c.s['configs']=c.s['configs'][:1]+c.s['configs'][7:]
        c.m['statuses'][2]='new'
        c.s['tasks']=[dict(c.task(),uuid=e['tasks'][0]['id'],name=e['tasks'][0]['name']),dict(c.task(hidden=2),id=2,uuid=self.history['id'],name=self.history['name'],run_status=2)]
        a=GreenboneInventory(self.f.client,c.norm,clock=lambda:NOW)
        r=a.inspect_visibility(); self.assertEqual(r['status'],'HISTORICAL_ONLY_DISCREPANCY')
        self.assertEqual(r['missing_historical_tasks'],[self.history])
        with self.assertRaises(InventoryMismatch): a.collect()

if __name__=='__main__': unittest.main()
