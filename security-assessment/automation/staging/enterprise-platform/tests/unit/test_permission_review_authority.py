import copy
import unittest
from pathlib import Path
from uuid import uuid4
from dataclasses import replace
from configuration import load_configuration, validate_configuration, ConfigurationError
from permission_review_authority import PermissionReviewAuthorityStore, PREFIX
import test_configuration_authority as base
from test_configuration_authority import NOW
import test_permission_publication as publication_fixture
from adapters.greenbone.permission_publication import create_publication
from state import StateError

class PermissionReviewTests(unittest.TestCase):
    def setUp(self):
        self.fixture=base.ConfigurationAuthorityTests('test_01_no_initial_active_configuration')
        self.fixture.setUpClass()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.open_store=lambda create=False: PermissionReviewAuthorityStore(self.fixture.path,self.fixture.scope,principal_provider=self.fixture.principals,identity_provider=self.fixture.identities,create=create,clock=lambda:self.fixture.now)
        self.fixture.setUp()
        self.f=self.fixture
        self.store=self.f.store
        self.configs=copy.deepcopy(self.f.configs)
        self.configs.update({'permission-policy.json':load_configuration(Path(__file__).resolve().parents[2]/'config',include_permissions=True)[0]['permission-policy.json']})
        self.policy=self.configs['permission-policy.json']
        self.rev=self.store.record_configuration(self.configs)
        self.f.activate(self.f.approve(self.rev))
        pf=publication_fixture.PermissionPublicationTests(); pf.setUp()
        self.pub=create_publication(pf.report,self.policy,now=NOW)
        self.uid=self.pub['publication_id']; self.sha=self.pub['publication_sha256']
    def actor(self, name, op):
        self.f.principals.principal=replace(self.f.approver,subject=name,permissions=frozenset({PREFIX+op}))
    def register(self):
        self.actor('registrant','register'); return self.store.register_review(self.pub,'synthetic-credential','test')
    def decide(self,op,name='reviewer',sha=None):
        self.actor(name,op); return self.store.decide_review(self.uid,sha or self.sha,op,'synthetic-credential','test')
    def test_lifecycle(self):
        self.register(); self.decide('approve'); r=self.decide('consume','consumer'); self.assertFalse(r['permission_application_authorized']); self.assertEqual(r['status'],'consumed')
    def test_duplicate(self):
        self.register()
        with self.assertRaises(StateError): self.register()
    def test_self_approval(self):
        self.register()
        with self.assertRaises(StateError): self.decide('approve','registrant')
    def test_self_consumption(self):
        self.register(); self.decide('approve')
        with self.assertRaises(StateError): self.decide('consume')
    def test_rejection(self):
        self.register(); self.decide('reject')
        with self.assertRaises(StateError): self.decide('approve')
    def test_replay(self):
        self.register(); self.decide('approve'); self.decide('consume','consumer')
        with self.assertRaises(StateError): self.decide('consume','consumer')
    def test_binding(self):
        self.register()
        with self.assertRaises(StateError): self.decide('approve',sha='0'*64)
    def test_expired(self):
        self.register(); self.f.now=NOW+901
        with self.assertRaises((StateError,ValueError)): self.decide('approve')
    def test_policy_drift(self):
        self.register(); self.f.activate(self.f.approve(self.f.revision),generation=1)
        with self.assertRaises(StateError): self.decide('approve')
    def test_invalid_policy(self):
        self.configs['permission-policy.json']['application']['enabled']=True
        with self.assertRaises(ConfigurationError): validate_configuration(self.configs)
    def test_reopen(self):
        self.register(); self.store.close(); self.store=self.f.open_store(); self.addCleanup(self.store.close); self.decide('approve')
