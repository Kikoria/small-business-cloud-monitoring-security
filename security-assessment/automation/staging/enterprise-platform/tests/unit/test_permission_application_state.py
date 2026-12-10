import sqlite3
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4
from permission_application_state import ApplicationJournal

class ApplicationJournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'journal.db'
        self.scope={'customer_id':'test','environment':'test'}
        self.t=100
        self.j=ApplicationJournal(self.path,self.scope,create=True,clock=lambda:self.t)
        self.addCleanup(self.j.close)
        self.b=dict(publication_id=str(uuid4()),publication_sha256='a'*64,plan_sha256='b'*64,generation=1,revision='c'*64,valid_until=200)
    def reserve(self):
        a=self.j.reserve_simulation(self.b,['d'*64]); return a,self.j.operations(a)[0]['id']
    def test_lifecycle(self):
        a,o=self.reserve()
        for s in ('SUBMISSION_STARTED','SUBMITTED','VERIFICATION_PENDING','VERIFIED'): self.j.transition_simulation(a,o,s)
        self.assertEqual(self.j.get(a)['state'],'VERIFIED')
        self.assertEqual(self.j.db.execute('SELECT count(*) FROM audit').fetchone()[0],8)
    def test_duplicate(self):
        self.reserve()
        with self.assertRaises(sqlite3.IntegrityError): self.reserve()
    def test_expired(self):
        self.t=200
        with self.assertRaises(ValueError): self.reserve()
    def test_expired_transition(self):
        a,o=self.reserve(); self.t=200
        with self.assertRaises(ValueError): self.j.transition_simulation(a,o,'SUBMISSION_STARTED')
    def test_invalid_transition(self):
        a,o=self.reserve()
        with self.assertRaises(ValueError): self.j.transition_simulation(a,o,'VERIFIED')
    def test_uncertain(self):
        a,o=self.reserve(); self.j.transition_simulation(a,o,'SUBMISSION_STARTED'); self.j.transition_simulation(a,o,'SUBMISSION_UNCERTAIN')
        with self.assertRaises(ValueError): self.j.transition_simulation(a,o,'SUBMISSION_STARTED')
        self.b['publication_id']=str(uuid4())
        with self.assertRaises(sqlite3.IntegrityError): self.j.reserve_simulation(self.b,['e'*64])
    def test_reopen(self):
        a,o=self.reserve(); other=ApplicationJournal(self.path,self.scope)
        try: self.assertEqual(other.get(a)['state'],'INTENT_RECORDED')
        finally: other.close()
    def test_scope(self):
        with self.assertRaises(ValueError): ApplicationJournal(self.path,dict(self.scope,environment='other'))
    def test_atomic_audit(self):
        a,o=self.reserve(); self.j.db.execute("CREATE TRIGGER fail_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'test'); END")
        with self.assertRaises(sqlite3.IntegrityError): self.j.transition_simulation(a,o,'SUBMISSION_STARTED')
        self.assertEqual(self.j.operations(a)[0]['state'],'INTENT_RECORDED')
    def test_abort(self):
        a,o=self.reserve(); self.j.transition_simulation(a,o,'ABORTED_BEFORE_SUBMISSION'); self.assertEqual(self.j.get(a)['state'],'ABORTED_BEFORE_SUBMISSION')
    def test_concurrent_store(self):
        self.reserve(); other=ApplicationJournal(self.path,self.scope,clock=lambda:100)
        try:
            self.b['publication_id']=str(uuid4())
            with self.assertRaises(sqlite3.IntegrityError): other.reserve_simulation(self.b,['e'*64])
        finally: other.close()
    def test_no_live_fields(self):
        self.b['permission_application_authorized']=True
        with self.assertRaises(ValueError): self.reserve()
