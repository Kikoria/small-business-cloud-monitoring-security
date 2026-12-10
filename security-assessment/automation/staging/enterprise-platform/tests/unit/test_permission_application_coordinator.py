import unittest
import tempfile
import sqlite3
import json
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4
from permission_application_state import ApplicationJournal
from permission_application_coordinator import simulate

class PermissionCoordinatorTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup)
        self.p=Path(t.name)/'authority.db'; self.uid=str(uuid4()); self.sha='a'*64
        self.scope=dict(customer_id='test',environment='test')
        self.j=ApplicationJournal(Path(t.name)/'journal.db',self.scope,create=True,clock=lambda:100); self.addCleanup(self.j.close)
        db=sqlite3.connect(self.p)
        db.executescript('CREATE TABLE permission_reviews(publication_id,document); CREATE TABLE configuration_revisions(revision,document);')
        db.execute('INSERT INTO permission_reviews VALUES (?,?)',(self.uid,json.dumps(dict(publication_sha256=self.sha,plan_sha256='b'*64,expires_at=200))))
        db.execute('INSERT INTO configuration_revisions VALUES (?,?)',('c'*64,json.dumps({'organization.json':{'organization':self.scope}}))); db.commit(); db.close()
        self.b=dict(publication_id=self.uid,publication_sha256=self.sha,plan_sha256='b'*64,generation=1,revision='c'*64,valid_until=200)
    def run_sim(self, **kw):
        return simulate(self.p,self.j,self.uid,self.sha,**kw)
    def test_verified(self):
        before=self.p.read_bytes()
        with patch('permission_application_coordinator.binding',return_value=self.b):
            r=self.run_sim(); self.assertEqual(r['state'],'VERIFIED'); self.assertFalse(r['permission_application_authorized'])
        self.assertEqual(before,self.p.read_bytes())
    def test_uncertain(self):
        with patch('permission_application_coordinator.binding',return_value=self.b):
            self.assertEqual(self.run_sim(outcome='uncertain')['state'],'SUBMISSION_UNCERTAIN')
            with self.assertRaises(sqlite3.IntegrityError): self.run_sim()
    def test_drift(self):
        with patch('permission_application_coordinator.binding',side_effect=[self.b,dict(self.b,generation=2)]):
            with self.assertRaises(ValueError): self.run_sim()
        self.assertEqual(self.j.db.execute('SELECT state FROM applications').fetchone()[0],'ABORTED_BEFORE_SUBMISSION')
    def test_invalid_review(self):
        with patch('permission_application_coordinator.binding',side_effect=ValueError('Expired')):
            with self.assertRaises(ValueError): self.run_sim()
        self.assertEqual(self.j.db.execute('SELECT count(*) FROM applications').fetchone()[0],0)
    def test_live_mode(self):
        with self.assertRaises(ValueError): self.run_sim(outcome='live')
    def test_drift_after_start(self):
        with patch('permission_application_coordinator.binding',side_effect=[self.b,self.b,ValueError('Expired')]):
            with self.assertRaises(ValueError): self.run_sim()
        self.assertEqual(self.j.db.execute('SELECT state FROM applications').fetchone()[0],'SUBMISSION_UNCERTAIN')
