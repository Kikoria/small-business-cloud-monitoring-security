import tempfile
import unittest
from pathlib import Path
from authorization import Principal, PrincipalProvider, AuthorizationError
from admin_workflow import AdministrativeAuthority, DisabledIdentityProvider
from permission_review_authority import PermissionReviewAuthorityStore
from state import StateError
from bootstrap import load_bootstrap
import json

class Provider(PrincipalProvider):
    def authenticate(self, credential):
        return Principal('actor','test','dev',frozenset(),2000)

class AdminTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'state.db'
        self.kw=dict(organization={'customer_id':'test','environment':'dev'},principal_provider=Provider(),identity_provider=DisabledIdentityProvider(),clock=lambda:1000)
    def open(self,create=False,cls=AdministrativeAuthority):
        return cls(self.path,create=create,**self.kw)
    def test_create_reopen(self):
        with self.open(True): pass
        with self.open() as s: self.assertEqual(s.db.execute('SELECT count(*) FROM configuration_registrations').fetchone()[0],0)
    def test_no_overwrite(self):
        with self.open(True): pass
        with self.assertRaises(StateError): self.open(True)
    def test_old_schema(self):
        with self.open(True,PermissionReviewAuthorityStore): pass
        with self.assertRaises(StateError): self.open()
    def test_registration_requires_permission(self):
        with self.open(True) as s:
            with self.assertRaises(StateError): s.register_configuration({},'token','reason')
    def test_raw_registration_disabled(self):
        with self.open(True) as s:
            with self.assertRaises(AuthorizationError): s.record_configuration({})
    def test_endpoint_disabled(self):
        with self.open(True) as s:
            with self.assertRaises(AuthorizationError): s.authorize_active()
    def test_identity_disabled(self):
        with self.assertRaises(AuthorizationError): DisabledIdentityProvider().verify({})
    def test_missing_registration(self):
        with self.open(True) as s:
            with self.assertRaises(StateError): s.approve_configuration('missing','token','reason')
    def test_bootstrap_duplicate(self):
        p=Path(self.tmp.name)/'trust.json'; p.write_text('{"schema_version":1,"schema_version":1}')
        with self.assertRaises(ValueError): load_bootstrap(p)
    def test_bootstrap_invalid(self):
        p=Path(self.tmp.name)/'trust.json'; p.write_text('{}')
        with self.assertRaises(StateError): load_bootstrap(p)
    def test_authenticated_registration(self):
        from configuration import load_configuration
        configs,_,_=load_configuration(Path(__file__).resolve().parents[2]/'config',include_permissions=True)
        scope=configs['organization.json']['organization']
        self.kw['organization']=scope
        class Registrar(PrincipalProvider):
            def authenticate(self, credential):
                return Principal('registrar',scope['customer_id'],scope['environment'],frozenset({'configuration.register'}),2000)
        self.kw['principal_provider']=Registrar()
        with self.open(True) as s:
            result=s.register_configuration(configs,'synthetic','test registration')
            self.assertFalse(result['assessment_execution_authorized'])
            self.assertEqual(s.db.execute('SELECT count(*) FROM configuration_registrations').fetchone()[0],1)
            self.assertEqual(s.get_configuration(result['revision']),configs)

    def test_independent_registration_approval_activation(self):
        from configuration import load_configuration
        configs,_,_=load_configuration(Path(__file__).resolve().parents[2]/'config',include_permissions=True)
        scope=configs['organization.json']['organization']
        self.kw['organization']=scope
        class Actors(PrincipalProvider):
            def authenticate(self, credential):
                return Principal(credential,scope['customer_id'],scope['environment'],frozenset({'configuration.register','configuration.approve','configuration.activate','authority.read'}),2000)
        self.kw['principal_provider']=Actors()
        with self.open(True) as s:
            revision=s.register_configuration(configs,'A','register')['revision']
            with self.assertRaises(StateError): s.approve_configuration(revision,'A','self approval')
            self.assertEqual(s.db.execute('SELECT count(*) FROM configuration_approvals').fetchone()[0],0)
            approval=s.approve_configuration(revision,'B','approve')['approval_id']
            with self.assertRaises(StateError): s.activate_configuration(revision,approval,'A','activate',0)
            self.assertEqual(s.read_administrative('status','C')['generation'],0)
            s.activate_configuration(revision,approval,'C','activate',0)
            self.assertEqual(s.read_administrative('status','C')['generation'],1)
            with self.assertRaises(StateError): s.read_administrative('audit','C')
