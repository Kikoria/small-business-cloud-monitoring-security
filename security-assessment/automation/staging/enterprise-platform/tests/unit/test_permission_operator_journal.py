import unittest
import sqlite3
import hashlib
import json
import sys
from types import SimpleNamespace
from unittest.mock import patch
from permission_operator_journal import persist_operator_review

class OperatorJournalTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.a=SimpleNamespace(db=self.db,_transaction=lambda:self.db)
        def require(ok,msg):
            if not ok: raise ValueError(msg)
        self.digest=lambda x:hashlib.sha256(json.dumps(x,sort_keys=True).encode()).hexdigest()
        p=patch.dict(sys.modules,{'state':SimpleNamespace(require=require,digest=self.digest)})
        p.start(); self.addCleanup(p.stop)
        self.r=dict(receipt_id='receipt',publication_id='pub',durable=False,permission_application_authorized=False,assessment_execution_authorized=False)
        self.r['receipt_sha256']=self.digest(self.r)
        p=patch('permission_operator_journal.record_operator_review',side_effect=lambda *a:dict(self.r))
        self.mock=p.start(); self.addCleanup(p.stop)
    def run_record(self): return persist_operator_review(self.a,'pub','sha','credential','reason')
    def test_persist(self):
        r=self.run_record(); self.assertTrue(r['durable']); self.assertFalse(r['permission_application_authorized']); self.assertEqual(json.loads(self.db.execute('SELECT document FROM operator_review_receipts_v1').fetchone()[0]),r)
    def test_replay(self):
        self.run_record()
        with self.assertRaises(ValueError): self.run_record()
        self.assertEqual(self.db.execute('SELECT count(*) FROM operator_review_receipts_v1').fetchone()[0],1)
    def test_tamper(self):
        self.r['receipt_id']='changed'
        with self.assertRaises(ValueError): self.run_record()
    def test_executable(self):
        self.r['permission_application_authorized']=True
        with self.assertRaises(ValueError): self.run_record()
    def test_auth_failure(self):
        self.mock.side_effect=ValueError('denied')
        with self.assertRaises(ValueError): self.run_record()
        self.assertIsNone(self.db.execute("SELECT name FROM sqlite_master WHERE name='operator_review_receipts_v1'").fetchone())
