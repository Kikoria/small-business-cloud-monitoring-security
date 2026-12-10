import copy, json, tempfile, unittest
from pathlib import Path
from uuid import uuid4
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from test_permission_exact_review import ExactTests
from test_operator_review_integration import AUDIT_PERMISSION
from state import digest,canonical_json,StateError
from configuration import validate_configuration,load_configuration,ConfigurationError
from adapters.greenbone.permission_publication import create_publication
from adapters.greenbone.permission_application import prepare_grant
import permission_exact_review as exact
import permission_execution_policy as pol
import permission_execution_authority as auth

class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.f=ExactTests(); self.f.setUp(); self.addCleanup(self.f.doCleanups); self.f.initialize()
        self.store=self.f.store; self.clock=self.f.f; self.key=Ed25519PrivateKey.generate()
        self.role=str(uuid4()); self.authorizer='oidc:'+'a'*64; self.submitter='oidc:'+'b'*64
        self.clock.actor(self.authorizer,pol.AUTHORIZE,AUDIT_PERMISSION)
        self.clock.actor(self.submitter,pol.SUBMIT)
        self.cfg=copy.deepcopy(self.store.get_active_configuration()['configuration'])
        resources=sorted([dict(resource_type=p['resource_type'],resource_uuid=p['resource_uuid']) for p in self.f.pub['plan']['proposals'] if p['operation']=='ensure_role_resource_read_permission'],key=lambda r:(r['resource_type'],r['resource_uuid']))
        self.policy=dict(schema_version=1,mode='controlled_resource_grants',enabled=True,role_uuid=self.role,owner_uuid=self.f.owner,resources=resources,authorizer_subject=self.authorizer,submitter_subject=self.submitter,evidence_public_key=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex(),max_evidence_age_seconds=60,max_authorization_age_seconds=120,automatic_permission_removal=False,automatic_role_assignment=False,assessment_execution_allowed=False)
        self.cfg[pol.NAME]=self.policy
        self.rev=self.activate(self.cfg,2)
        # Fresh publication after activating the separate execution policy.
        report=dict(schema_version=1,mode='dry_run',principal_id=str(uuid4()),evidence_sha256='a'*64,evidence_observed_at=self.clock.now-1,evidence_freshness_verified=True,permission_application_authorized=False,assessment_execution_authorized=False,mutations_performed=False,assigned_roles=['Observer'],assigned_groups=[],resource_owner_ids=[self.f.owner],explicit_commands=['authenticate','modify_setting'],super_permission_ids=[],unresolved_permission_ids=[],resources_without_explicit_read_grants=[dict(**r,owner_uuid=self.f.owner,trashed=False) for r in resources]+[dict(resource_type='task',resource_uuid=self.f.trash,owner_uuid=self.f.owner,trashed=True)],resource_grants=[])
        self.pub=create_publication(report,self.cfg['permission-policy.json'],now=self.clock.now)
        self.store.register_review(self.pub,'registrar','register new publication'); self.store.decide_review(self.pub['publication_id'],self.pub['publication_sha256'],'approve','approver','approve new publication')
        self.uid=self.pub['publication_id']; self.sha=self.pub['publication_sha256']
        self.ids=[digest(p) for p in self.pub['plan']['proposals'] if p['operation']=='ensure_role_resource_read_permission']
        self.selection=exact.preview(self.store,self.uid,self.sha,self.ids,'reader')
        role=dict(role_name=self.cfg['permission-policy.json']['inventory']['role_name'],role_uuid=self.role,owner_uuid=self.f.owner,owner_name='synthetic owner',member_count=0,active_grants_to_role=0,trashed_grants_to_role=0,empty_role_verified=True)
        ops=[]
        for item in self.selection['selected']:
            p=item['proposal']; op=dict(command=p['command'],resource_type=p['resource_type'],resource_id=p['resource_uuid'],subject_type='role',subject_id=self.role)
            ops.append(dict(proposal_sha256=item['proposal_sha256'],operation=op,prepared_gmp_arguments=prepare_grant(op),operation_sha256=digest(op)))
        self.manifest=dict(schema_version=1,mode='role_bound_review_only',selection=self.selection,role=role,operations=ops,sql_inventory_sha256='d'*64,evidence_authenticity_verified=False,executable=False,permission_application_authorized=False,assessment_execution_authorized=False)
        self.manifest['manifest_sha256']=digest(self.manifest)
        self.record=exact.record(self.store,self.uid,self.sha,self.ids,self.selection['selection_sha256'],'operator','Role-bound resource review only; manifest SHA256 '+self.manifest['manifest_sha256'])
        self.clock.now+=1
        self.evidence=dict(schema_version=1,organization=self.store.organization,generation=3,revision=self.rev,manifest_sha256=self.manifest['manifest_sha256'],nonce=str(uuid4()),observed_at=self.clock.now,sql_inventory_sha256='d'*64,role=role,resources=[dict(**r,owner_uuid=self.f.owner,trashed=False) for r in resources])
        auth.initialize(self.store,'migration','execution schema')
    def activate(self, cfg, generation):
        rev=self.store.register_configuration(cfg,'registrar','register policy')['revision']; approval=self.store.approve_configuration(rev,'approver','approve policy'); self.store.activate_configuration(rev,approval['approval_id'],'activator','activate policy',generation); return rev
    def envelope(self, doc=None,key=None):
        doc=self.evidence if doc is None else doc; key=self.key if key is None else key
        return dict(document=doc,signature=key.sign(canonical_json(doc).encode()).hex())
    def grant(self, *, credential=None, manifest=None, envelope=None):
        return auth.authorize(self.store,self.uid,self.manifest if manifest is None else manifest,self.envelope() if envelope is None else envelope,credential or self.authorizer,'separate execution authorization')
    def count(self):return self.store.db.execute('SELECT count(*) FROM '+auth.TABLE).fetchone()[0]
    def test_authorization_durable(self):
        r=self.grant();self.assertTrue(r['authorization_recorded']);self.assertFalse(r['live_submission_enabled']);self.assertEqual(len(r['operations']),17);self.assertEqual(self.count(),1);self.assertEqual(json.loads(self.store.db.execute('SELECT document FROM '+auth.TABLE).fetchone()[0]),r)
    def test_replay(self):
        self.grant()
        with self.assertRaises(StateError): self.grant()
        self.assertEqual(self.count(),1)
    def test_wrong_actor(self):
        self.clock.actor('other',pol.AUTHORIZE,AUDIT_PERMISSION)
        with self.assertRaises(StateError):self.grant(credential='other')
        self.assertEqual(self.count(),0)
    def test_review_operator_cannot_authorize(self):
        self.clock.actor('operator',pol.AUTHORIZE,AUDIT_PERMISSION)
        with self.assertRaises(StateError):self.grant(credential='operator')
    def test_wrong_key(self):
        with self.assertRaises(ValueError):self.grant(envelope=self.envelope(key=Ed25519PrivateKey.generate()))
        self.assertEqual(self.count(),0)
    def test_changed_evidence(self):
        env=self.envelope(copy.deepcopy(self.evidence));env['document']['resources'][0]['trashed']=True
        with self.assertRaises(ValueError):self.grant(envelope=env)
    def test_signed_role_drift(self):
        doc=copy.deepcopy(self.evidence);doc['role']['member_count']=1
        with self.assertRaises(ValueError):self.grant(envelope=self.envelope(doc))
    def test_signed_inventory_drift(self):
        doc=copy.deepcopy(self.evidence);doc['sql_inventory_sha256']='c'*64
        with self.assertRaises(ValueError):self.grant(envelope=self.envelope(doc))
    def test_expired_evidence(self):
        self.clock.now+=61
        with self.assertRaises(ValueError):self.grant()
        self.assertEqual(self.count(),0)
    def test_future_evidence(self):
        doc=copy.deepcopy(self.evidence);doc['observed_at']+=1
        with self.assertRaises(ValueError):self.grant(envelope=self.envelope(doc))
    def test_manifest_tamper(self):
        doc=copy.deepcopy(self.manifest);doc['operations'][0]['operation']['command']='get_tasks'
        with self.assertRaises(ValueError):self.grant(manifest=doc)
    def test_manifest_rehash_does_not_replace_receipt_commitment(self):
        doc=copy.deepcopy(self.manifest);doc['sql_inventory_sha256']='c'*64;doc.pop('manifest_sha256');doc['manifest_sha256']=digest(doc)
        with self.assertRaises(StateError):self.grant(manifest=doc)
    def test_signed_wrong_generation(self):
        doc=copy.deepcopy(self.evidence);doc['generation']=2
        with self.assertRaises(ValueError):self.grant(envelope=self.envelope(doc))
    def test_active_revision_drift(self):
        cfg=copy.deepcopy(self.cfg);cfg['assessment-policy.json']['scheduling']['start_time']='03:00';self.activate(cfg,3)
        with self.assertRaises(StateError):self.grant()
    def test_policy_drift(self):
        cfg=copy.deepcopy(self.cfg);cfg[pol.NAME]['enabled']=False;self.activate(cfg,3)
        with self.assertRaises(StateError):self.grant()
        self.assertEqual(self.count(),0)
    def test_legacy_configuration_valid(self):
        cfg=copy.deepcopy(self.cfg);del cfg[pol.NAME];cfg["assessment-policy.json"]["scheduling"]["start_time"]="03:00";validate_configuration(cfg)
        self.activate(cfg,3)
        with self.assertRaises(StateError):self.grant()
    def test_policy_invalid_fields(self):
        for k,value in [('automatic_role_assignment',True),('automatic_permission_removal',True),('assessment_execution_allowed',True),('submitter_subject',self.authorizer),('max_evidence_age_seconds',61),('evidence_public_key','0'*64),('owner_uuid',str(uuid4()))]:
            cfg=copy.deepcopy(self.cfg);cfg[pol.NAME][k]=value
            with self.subTest(k=k),self.assertRaises(ConfigurationError):validate_configuration(cfg)
    def test_policy_excludes_resource(self):
        cfg=copy.deepcopy(self.cfg);cfg[pol.NAME]['resources'][0]['resource_type']='task'
        with self.assertRaises(ConfigurationError):validate_configuration(cfg)
    def test_loader(self):
        with tempfile.TemporaryDirectory() as tmp:
            for k,v in self.cfg.items():Path(tmp,k).write_text(json.dumps(v))
            cfg,_,_=load_configuration(tmp,include_permissions=True);self.assertEqual(cfg,self.cfg)
    def test_missing_audit_scope(self):
        self.clock.actor(self.authorizer,pol.AUTHORIZE)
        with self.assertRaises(StateError):self.grant()
    def test_expiry_before_commit(self):
        real=auth.verify_evidence
        def expire(*a,**kw):
            r=real(*a,**kw);self.clock.now+=61;return r
        with patch.object(auth,'verify_evidence',side_effect=expire),self.assertRaises(StateError):self.grant()
        self.assertEqual(self.count(),0)
if __name__=='__main__':unittest.main(defaultTest='ExecutionTests')
