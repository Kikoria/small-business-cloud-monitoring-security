import sys, unittest
from pathlib import Path
from datetime import datetime
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'src'))
from assessment_scheduling import daily_occurrence
class SchedulingTests(unittest.TestCase):
    def setUp(self): self.p=dict(enabled=True,frequency='daily',provider='external',missed_occurrence_action='skip',require_fresh_enrollment_per_batch=True,timezone='America/Chicago',start_time='02:00')
    def due(self,t): return daily_occurrence(self.p,datetime.fromisoformat(t))
    def test_before(self): self.assertIsNone(self.due('2026-12-03T07:59:00+00:00'))
    def test_due(self): self.assertEqual(self.due('2026-12-03T08:00:00+00:00')['occurrence_id'],'2026-12-03')
    def test_disabled(self): self.p['enabled']=False; self.assertIsNone(self.due('2026-12-03T09:00:00+00:00'))
    def test_spring(self): self.assertIsNone(self.due('2026-03-08T12:00:00+00:00'))
    def test_fall(self):
        self.p['start_time']='01:30'; self.assertEqual(self.due('2026-11-01T08:00:00+00:00')['scheduled_at'],'2026-11-01T06:30:00+00:00')
    def test_naive(self):
        with self.assertRaises(ValueError): self.due('2026-12-03T08:00:00')
