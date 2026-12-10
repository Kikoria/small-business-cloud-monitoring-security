import copy
import unittest
from uuid import uuid4
from adapters.greenbone.historical_visibility import compare_visibility, VisibilityError

NOW = 1800000000


def uid(): return str(uuid4())


class HistoricalVisibilityTests(unittest.TestCase):
    def setUp(self):
        s,c,p,t,a,h = [uid() for _ in range(6)]
        self.active, self.history = a,h
        self.sql = dict(schema_version=1,observed_at=NOW,complete=True,global_visibility=True,
            scanners=[dict(id=s,name='Scanner')],scan_configurations=[dict(id=c,name='Profile')],port_lists=[dict(id=p,name='Ports')],
            targets=[dict(id=t,name='Target',hosts=['192.0.2.7'],excluded_hosts=[],port_list_id=p,alive_test='Consider Alive',credential_ids=[],trashed=False)],
            tasks=[dict(id=a,name='Active',target_id=t,scanner_id=s,scan_configuration_id=c,schedule_id=None,status='done',trashed=False),
                   dict(id=h,name='Historical',target_id=t,scanner_id=s,scan_configuration_id=c,schedule_id=None,status='new',trashed=True)])
        self.gmp=copy.deepcopy(self.sql)
        self.gmp['global_visibility']=False

    def compare(self):
        return compare_visibility(self.sql,self.gmp,now=NOW)

    def omit_history(self): self.gmp['tasks'].pop()

    def test_exact(self):
        r=self.compare(); self.assertEqual(r['status'],'EXACT_MATCH'); self.assertTrue(r['exact_rows_match']); self.assertFalse(r['global_visibility_established'])
    def test_history_only(self):
        self.omit_history(); r=self.compare(); self.assertEqual(r['status'],'HISTORICAL_ONLY_DISCREPANCY'); self.assertEqual(r['missing_historical_task_ids'],[self.history]); self.assertFalse(r['exact_rows_match']); self.assertEqual(r['independent_task_count'],2); self.assertEqual(r['visible_task_count'],1)
    def test_never_authorizes(self):
        for omit in (False,True):
            if omit: self.omit_history()
            r=self.compare(); self.assertTrue(all(r[k] is False for k in ('global_visibility_established','provisioning_authorized','assessment_execution_authorized')))
    def test_missing_active(self):
        self.gmp['tasks'].pop(0); r=self.compare(); self.assertEqual(r['status'],'INVENTORY_MISMATCH'); self.assertEqual(r['other_missing_task_ids'],[self.active])
    def test_missing_both(self):
        self.gmp['tasks']=[]; self.assertEqual(self.compare()['status'],'INVENTORY_MISMATCH')
    def test_active_status_in_trash(self):
        self.omit_history(); self.sql['tasks'][1]['status']='running'; self.assertEqual(self.compare()['status'],'INVENTORY_MISMATCH')
    def test_done_trash(self):
        self.omit_history(); self.sql['tasks'][1]['status']='done'; self.assertEqual(self.compare()['status'],'INVENTORY_MISMATCH')
    def test_scheduled_trash(self):
        self.omit_history(); self.sql['tasks'][1]['schedule_id']=uid(); self.assertEqual(self.compare()['status'],'INVENTORY_MISMATCH')
    def test_unknown_historical_reference(self):
        self.omit_history(); self.sql['tasks'][1]['target_id']=uid(); self.assertEqual(self.compare()['status'],'INVENTORY_MISMATCH')
    def test_changed_active(self):
        self.omit_history(); self.gmp['tasks'][0]['status']='new'; r=self.compare(); self.assertEqual(r['status'],'INVENTORY_MISMATCH'); self.assertEqual(r['changed_task_ids'],[self.active])
    def test_changed_historical(self):
        self.gmp['tasks'][1]['name']='Different'; self.assertEqual(self.compare()['status'],'INVENTORY_MISMATCH')
    def test_extra(self):
        self.gmp['tasks'].append(dict(self.gmp['tasks'][0],id=uid())); self.assertEqual(self.compare()['status'],'INVENTORY_MISMATCH')
    def test_catalog_difference(self):
        self.omit_history(); self.gmp['scan_configurations'][0]['name']='Different'; self.assertEqual(self.compare()['catalog_or_target_mismatches'],['scan_configurations']); self.assertEqual(self.compare()['status'],'INVENTORY_MISMATCH')
    def test_target_difference(self):
        self.omit_history(); self.gmp['targets'][0]['hosts']=['192.0.2.8']; self.assertEqual(self.compare()['status'],'INVENTORY_MISMATCH')
    def test_duplicates(self):
        self.sql['tasks'].append(copy.deepcopy(self.sql['tasks'][1])); self.assertRaises(VisibilityError,self.compare)
    def test_bad_trash_flag(self):
        self.sql['tasks'][1]['trashed']=2; self.assertRaises(VisibilityError,self.compare)
    def test_unknown_status(self):
        self.sql['tasks'][1]['status']='unknown'; self.assertRaises(VisibilityError,self.compare)
    def test_stale(self):
        self.gmp['observed_at']-=60; self.assertRaises(VisibilityError,self.compare)
    def test_incomplete(self):
        self.gmp['complete']=False; self.assertRaises(VisibilityError,self.compare)
    def test_unverified_sql(self):
        self.sql['global_visibility']=False; self.assertRaises(VisibilityError,self.compare)
    def test_no_mutation(self):
        self.omit_history(); before=copy.deepcopy((self.sql,self.gmp)); self.compare(); self.assertEqual((self.sql,self.gmp),before)
    def test_task_order_irrelevant(self):
        self.gmp['tasks'].reverse(); self.assertEqual(self.compare()['status'],'EXACT_MATCH')

if __name__ == '__main__': unittest.main()
