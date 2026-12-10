import unittest
from adapters.greenbone.postgresql import normalize_snapshot, SnapshotError, SQL
class SnapshotTests(unittest.TestCase):
    def test_sql_read_only(self):
        self.assertIn('READ ONLY',SQL.read_text())
        self.assertNotIn('credentials_data',SQL.read_text())
    def test_missing_snapshot(self):
        with self.assertRaises(SnapshotError): normalize_snapshot({}, {}, 100)
    def test_empty_snapshot(self):
        s=dict(read_only='on',observed_at=100,tasks=[],targets_login_data=[],targets_trash_login_data=[])
        for t in ('scanners','configs','port_lists','schedules','credentials','targets'):
            s[t]=[]; s[t+'_trash']=[]
        m=dict(locations={0:'active',1:'trash'},statuses={},alive_tests={},hidden={})
        self.assertEqual(normalize_snapshot(s,m,100)['tasks'],[])
        s['read_only']='off'
        with self.assertRaises(SnapshotError): normalize_snapshot(s,m,100)

    def test_missing_trash_catalog(self):
        s=dict(read_only='on',observed_at=100,tasks=[],targets_login_data=[],targets_trash_login_data=[])
        for t in ('scanners','configs','port_lists','schedules','credentials','targets'):
            s[t]=[]; s[t+'_trash']=[]
        del s['configs_trash']
        m=dict(locations={0:'active',1:'trash'},statuses={},alive_tests={},hidden={})
        with self.assertRaises(SnapshotError): normalize_snapshot(s,m,100)
