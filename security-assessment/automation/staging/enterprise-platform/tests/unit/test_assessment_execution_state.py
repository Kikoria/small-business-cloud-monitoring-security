import sys, tempfile, unittest
from pathlib import Path
from uuid import uuid4
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'src'))
from assessment_execution_state import ExecutionStore, ExecutionError

class ExecutionTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup)
        self.path=Path(t.name)/'state.db'; self.scope={'customer_id':'test','environment':'test'}; self.now=100
        self.s=ExecutionStore(self.path,self.scope,create=True,clock=lambda:self.now); self.addCleanup(self.s.close)
        self.policy=dict(max_active_assessments=2,max_active_assessments_per_endpoint=1,prevent_overlapping_target_scope=True)
    def request(self,n=1):
        return dict(endpoint_id=str(uuid4()),address=f'10.0.0.{n}',task_id=str(uuid4()),target_id=str(uuid4()),occurrence_id='2026-12-03',configuration_revision='a'*64,endpoint_revision=1,binding_revision=2,valid_until=200,enrollment_id='batch')
    def reserve(self,r): return self.s.reserve(r,self.policy)
    def test_capacity(self):
        self.reserve(self.request(1)); self.reserve(self.request(2))
        with self.assertRaises(ExecutionError): self.reserve(self.request(3))
    def test_overlap(self):
        self.reserve(self.request())
        with self.assertRaises(ExecutionError): self.reserve(self.request())
    def test_complete_and_duplicate(self):
        r=self.request(); i=self.reserve(r)
        self.s.transition(i,'SUBMISSION_STARTED'); self.s.transition(i,'SUBMITTED',str(uuid4())); self.s.transition(i,'ACTIVE'); self.s.transition(i,'COMPLETED')
        with self.assertRaises(ExecutionError): self.reserve(r)
        self.reserve(self.request())
    def test_abort(self):
        r=self.request(); self.s.transition(self.reserve(r),'ABORTED_BEFORE_SUBMISSION'); self.reserve(r)
    def test_uncertain(self):
        r=self.request(); i=self.reserve(r); self.s.transition(i,'SUBMISSION_STARTED'); self.s.transition(i,'SUBMISSION_UNCERTAIN')
        with self.assertRaises(ExecutionError): self.reserve(r)
    def test_expiration(self):
        i=self.reserve(self.request()); self.now=200
        with self.assertRaises(ExecutionError): self.s.transition(i,'SUBMISSION_STARTED')
    def test_independent_connection(self):
        r=self.request(); self.reserve(r); other=ExecutionStore(self.path,self.scope,clock=lambda:self.now); self.addCleanup(other.close)
        with self.assertRaises(ExecutionError): other.reserve(r,self.policy)
    def test_audit_rollback(self):
        self.s.db.execute("CREATE TRIGGER reject BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'test'); END")
        import sqlite3
        with self.assertRaises(sqlite3.IntegrityError): self.reserve(self.request())
        self.assertEqual(self.s.db.execute('SELECT count(*) FROM executions').fetchone()[0],0)
    def test_hundred(self):
        for n in range(1,101):
            i=self.reserve(self.request(n)); self.s.transition(i,'SUBMISSION_STARTED'); self.s.transition(i,'SUBMITTED',str(uuid4())); self.s.transition(i,'COMPLETED')
        self.assertEqual(self.s.db.execute('SELECT count(*) FROM executions').fetchone()[0],100)
