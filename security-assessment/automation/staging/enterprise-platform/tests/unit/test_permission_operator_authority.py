import unittest
from unittest.mock import Mock, patch
from contextlib import nullcontext
from types import SimpleNamespace, ModuleType
import sys
import json
import hashlib
from permission_operator_authority import record_operator_review, OPERATOR_PERMISSION

class OperatorReviewTests(unittest.TestCase):
    def setUp(self):
        self.a=Mock()
        self.a._transaction.return_value=nullcontext()
        self.p=SimpleNamespace(subject='operator', expires_at=200)
        self.a._authenticate_configuration_actor.return_value=(self.p,100)
        self.a._check_expiration.return_value=101
        self.a._read_active.return_value=dict(generation=1,revision='r')
        self.row=dict(status='approved',registrant='registrar',reviewer='approver',document=json.dumps(dict(plan_sha256='p',expires_at=150)))
        self.a.db.execute.side_effect=lambda sql,*args: Mock(fetchone=Mock(return_value=('', '', '/tmp/authority.db') if sql.startswith('PRAGMA') else self.row))
        self.plan=Mock(return_value=dict(generation=1,revision='r',executable_operations=[],permission_application_authorized=False,readiness_sha256='d',blockers=['disabled']))
        def require(ok,msg):
            if not ok: raise ValueError(msg)
        modules={'permission_application_planning':SimpleNamespace(plan_application=self.plan),'state':SimpleNamespace(require=require,digest=lambda x:hashlib.sha256(json.dumps(x,sort_keys=True).encode()).hexdigest())}
        self.patch=patch.dict(sys.modules,modules); self.patch.start(); self.addCleanup(self.patch.stop)
    def run_review(self): return record_operator_review(self.a,'id','sha','credential','reason')
    def test_receipt(self):
        r=self.run_review(); self.assertFalse(r['permission_application_authorized']); self.assertFalse(r['durable']); self.assertEqual(r['plan_sha256'],'p'); self.a._authenticate_configuration_actor.assert_called_once_with('credential',OPERATOR_PERMISSION,'reason')
    def test_registrar(self):
        self.p.subject='registrar'
        with self.assertRaises(ValueError): self.run_review()
    def test_approver(self):
        self.p.subject='approver'
        with self.assertRaises(ValueError): self.run_review()
    def test_drift(self):
        self.plan.return_value['generation']=2
        with self.assertRaises(ValueError): self.run_review()
    def test_expiry(self):
        self.a._check_expiration.return_value=150
        with self.assertRaises(ValueError): self.run_review()
    def test_executable(self):
        self.plan.return_value['executable_operations']=['x']
        with self.assertRaises(ValueError): self.run_review()
    def test_auth_failure(self):
        self.a._authenticate_configuration_actor.side_effect=ValueError('denied')
        with self.assertRaises(ValueError): self.run_review()
    def test_rejected(self):
        self.row['status']='rejected'
        with self.assertRaises(ValueError): self.run_review()
