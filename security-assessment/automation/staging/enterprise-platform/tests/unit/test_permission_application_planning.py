import unittest
from permission_application_planning import plan_application
import test_permission_review_authority as review_fixture
from test_configuration_authority import NOW

class ApplicationPlanningTests(unittest.TestCase):
    def setUp(self):
        self.f = review_fixture.PermissionReviewTests('test_lifecycle')
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
    def plan(self, sha=None, now=NOW):
        return plan_application(self.f.f.path, self.f.uid, sha or self.f.sha, now=now)
    def approve(self):
        self.f.register(); self.f.decide('approve')
    def test_approved_still_blocked(self):
        self.approve(); result=self.plan()
        self.assertFalse(result['permission_application_authorized'])
        self.assertEqual(result['executable_operations'], [])
        self.assertIn('application_policy_disabled',result['blockers'])
    def test_pending(self):
        self.f.register()
        with self.assertRaises(ValueError): self.plan()
    def test_missing(self):
        with self.assertRaises(ValueError): self.plan()
    def test_expired(self):
        self.approve()
        with self.assertRaises(ValueError): self.plan(now=NOW+901)
    def test_digest(self):
        self.approve()
        with self.assertRaises(ValueError): self.plan(sha='0'*64)
    def test_consumed(self):
        self.approve(); self.f.decide('consume','consumer')
        with self.assertRaises(ValueError): self.plan()
    def test_rejected(self):
        self.f.register(); self.f.decide('reject')
        with self.assertRaises(ValueError): self.plan()
    def test_read_only(self):
        self.approve(); before=self.f.f.path.read_bytes(); self.plan()
        self.assertEqual(before,self.f.f.path.read_bytes())
    def test_generation_drift(self):
        self.approve(); self.f.f.activate(self.f.f.approve(self.f.f.revision),generation=1)
        with self.assertRaises(ValueError): self.plan()
