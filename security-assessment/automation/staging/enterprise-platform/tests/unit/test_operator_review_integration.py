"""Integration tests with real SQLite authority, synthetic configuration and principals.
No operational database, credentials, network or Greenbone transport.
"""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4
from unittest.mock import Mock, patch

from admin_workflow import AdministrativeAuthority, DisabledIdentityProvider
from admin_cli import parser, dispatch
from authorization import Principal, PrincipalProvider, AuthorizationError
from configuration import validate_configuration
from state import StateError, digest, canonical_json
from operator_review_integration import INIT_PERMISSION, AUDIT_PERMISSION, KEY, RECEIPTS, INITIALIZATION
from permission_operator_authority import OPERATOR_PERMISSION
from adapters.greenbone.permissions import SUPPORTED_COMMANDS
from adapters.greenbone.permission_publication import create_publication

NOW = 1800000000
SCOPE = {"customer_id":"synthetic", "environment":"test"}

def synthetic_configs():
    """Independent valid, non-operational fixture, not production configuration."""
    ref = lambda name: dict(provider="environment", reference=name)
    return {
        "deployment.json": dict(schema_version=1,
            paths=dict(state="state",output="output",logs="logs",audit="audit"),
            grafana=dict(query_url=None, authentication=ref("TEST_GRAFANA"),timeout_seconds=10),
            greenbone=dict(connection=dict(transport="unix_socket",socket_path="/test/socket",timeout_seconds=10),
                credentials={key:ref("TEST_"+key.upper()) for key in ("inventory","provisioning","assessment","reporting")}),
            runtime=dict(adapter="docker_compose",compose_project_directory="/test",tools_service="test"),
            logging=dict(level="INFO",redact_secrets=True,structured_output=True)),
        "organization.json": dict(schema_version=1,organization=dict(SCOPE),
            inventory=dict(scope_labels=dict(SCOPE),identity_metric="endpoint_network_info",
                collection_timestamp_metric="endpoint_network_observed_timestamp_seconds",
                identity_labels=dict(endpoint_id="endpoint_id",hostname="hostname",address="ip",operating_system="os"))),
        "enrollment-policy.json": dict(schema_version=1,
            discovery=dict(enabled=True,supported_operating_systems=["windows","linux"],address_families=["ipv4"]),
            identity=dict(require_stable_endpoint_id=True,require_unique_endpoint_id=True,
                require_unique_address_within_scope=True,require_hostname=True,require_operating_system=True,
                address_change_action="require_revalidation",identity_conflict_action="quarantine"),
            networks=dict(approved=["192.0.2.0/24"]),
            authorization=dict(mode="manual",automatic_approval_enabled=False,default_scan_authorized=False,
                require_approved_network=True,explicit_denial_overrides_approval=True,
                pending_exception_overrides_automatic_approval=True),
            freshness=dict(max_sample_age_seconds=30,max_collection_age_seconds=60,max_enrollment_age_seconds=120),
            failure_handling=dict(stale_endpoint="withhold_endpoint",conflicting_endpoint="quarantine_endpoint",
                invalid_global_configuration="abort_workflow",unavailable_inventory="abort_workflow")),
        "assessment-policy.json": dict(schema_version=1,
            execution=dict(enabled=False,mode="dry_run",require_fresh_enrollment=True,require_scan_authorization=True,
                require_exact_target_scope=True,require_valid_resource_binding=True,require_audit_intent=True,
                prevent_duplicate_submission=True,retry_uncertain_submission=False),
            provisioning=dict(enabled=False,automatic_targets=False,automatic_tasks=False,automatic_deletion=False,
                adopt_existing_resources=False,require_managed_resource_ownership=True),
            scheduling=dict(enabled=False,provider="external",timezone="UTC",frequency="daily",
                start_time="02:00",missed_occurrence_action="skip",require_fresh_enrollment_per_batch=True),
            concurrency=dict(max_active_assessments=2,max_active_assessments_per_endpoint=1,prevent_overlapping_target_scope=True),
            inventory=dict(require_global_visibility=True,unmanaged_resource_action="evaluate_conflicts",
                unknown_resource_ownership_action="withhold_affected_assessment"),
            failure_handling=dict(endpoint_failure="continue_independent_endpoints",uncertain_submission="withhold_affected_scope",
                invalid_policy="abort_workflow",unavailable_audit="abort_workflow",untrusted_global_inventory="abort_workflow"),
            profile_selection=dict(default_profile="test",operating_system_overrides={})),
        "scan-profiles.json": dict(schema_version=1,profiles=[dict(profile_id="test",enabled=True,description="Synthetic",
            supported_operating_systems=["windows","linux"],scanner=dict(name="test",resolution="unique_inventory_match"),
            scan_configuration=dict(name="test",resolution="unique_inventory_match"),target=dict(port_list="test",
                alive_test="test",max_hosts_per_target=1,allow_excluded_hosts=False),
            authentication=dict(enabled=False,credential_reference=None),native_schedule_enabled=False)]),
        "permission-policy.json": dict(schema_version=1,mode="dry_run",
            inventory=dict(credential_reference_source="deployment.greenbone.credentials.inventory",
                role_name="Synthetic inventory role",allowed_commands=sorted(SUPPORTED_COMMANDS),
                ownership_scope=dict(strategy="explicit_owner_approval",approved_owner_ids=[],
                    automatic_owner_approval=False,global_super_allowed=False),
                require_independent_inventory=True,require_effective_access_validation=True),
            application=dict(enabled=False,require_explicit_approval=True,automatic_permission_removal=False,
                automatic_privilege_elevation=False))
    }


class SyntheticProvider(PrincipalProvider):
    def __init__(self):
        self.principals = {}
    def authenticate(self, credential):
        if credential not in self.principals:
            raise AuthorizationError("Unknown synthetic credential")
        return self.principals[credential]


class OperatorIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"authority.sqlite3"
        self.now=NOW
        self.provider=SyntheticProvider()
        self.kw=dict(organization=dict(SCOPE),principal_provider=self.provider,
                     identity_provider=DisabledIdentityProvider(),clock=lambda:self.now)
        self.store=self.open(create=True)
        self.addCleanup(lambda:self.store.close())
        self.actor("registrar","configuration.register","greenbone.permission.review.register")
        self.actor("approver","configuration.approve","greenbone.permission.review.approve")
        self.actor("activator","configuration.activate")
        self.actor("migration",INIT_PERMISSION)
        self.actor("operator",OPERATOR_PERMISSION)
        self.actor("auditor",AUDIT_PERMISSION)
        self.actor("other",OPERATOR_PERMISSION)
        self.actor("unprivileged")
        self.configs=synthetic_configs()
        validate_configuration(self.configs)
        self.revision=self.store.register_configuration(self.configs,"registrar","synthetic register")["revision"]
        approval=self.store.approve_configuration(self.revision,"approver","synthetic approval")
        self.store.activate_configuration(self.revision,approval["approval_id"],"activator","synthetic activate",0)
        report=dict(schema_version=1,mode="dry_run",principal_id=str(uuid4()),evidence_sha256="a"*64,
            evidence_observed_at=NOW-1,evidence_freshness_verified=True,permission_application_authorized=False,
            assessment_execution_authorized=False,mutations_performed=False,assigned_roles=["Synthetic role"],
            assigned_groups=[],resource_owner_ids=[],explicit_commands=["authenticate"],super_permission_ids=[],
            unresolved_permission_ids=[],resources_without_explicit_read_grants=[],resource_grants=[])
        self.publication=create_publication(report,self.configs["permission-policy.json"],now=NOW)
        self.uid=self.publication["publication_id"]
        self.sha=self.publication["publication_sha256"]
    def open(self,create=False):
        return AdministrativeAuthority(self.path,create=create,**self.kw)
    def actor(self,subject,*permissions,expires=NOW+300,scope=SCOPE):
        self.provider.principals[subject]=Principal(subject=subject,**scope,
             permissions=frozenset(permissions),expires_at=expires)
    def init(self,credential="migration"):
        return self.store.initialize_operator_journal(credential,"synthetic schema initialization")
    def approve(self):
        self.store.register_review(self.publication,"registrar","synthetic review register")
        self.store.decide_review(self.uid,self.sha,"approve","approver","synthetic review approval")
    def record(self,credential="operator",sha=None):
        return self.store.record_operator_review(self.uid,sha or self.sha,credential,"synthetic operator review")
    def count(self):
        return self.store.db.execute("SELECT count(*) FROM "+RECEIPTS).fetchone()[0]
    def test_explicit_initialization_required(self):
        self.approve()
        with self.assertRaises(StateError): self.record()
        self.assertIsNone(self.store.db.execute("SELECT value FROM metadata WHERE key=?",(KEY,)).fetchone())
    def test_migration_permission_and_rollback(self):
        with self.assertRaises(StateError): self.init("operator")
        self.assertIsNone(self.store.db.execute("SELECT name FROM sqlite_master WHERE name=?",(RECEIPTS,)).fetchone())
        self.assertTrue(self.init()["initialized"])
        with self.assertRaises(StateError): self.init()
    def test_migration_preserves_active_configuration(self):
        before=self.store.get_active_configuration()
        self.init()
        self.assertEqual(before,self.store.get_active_configuration())
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM "+INITIALIZATION).fetchone()[0],1)
    def test_reopen_and_record_actual_authority(self):
        self.init(); self.approve()
        self.store.close(); self.store=self.open()
        r=self.record()
        self.assertTrue(r["durable"])
        self.assertFalse(r["permission_application_authorized"])
        self.assertFalse(r["assessment_execution_authorized"])
        self.assertEqual(r["operator"],"operator")
        self.assertEqual(self.count(),1)
        self.assertEqual(self.store.read_operator_review(self.uid,"auditor"),r)
    def test_unapproved_publication(self):
        self.init()
        self.store.register_review(self.publication,"registrar","pending")
        with self.assertRaises(StateError): self.record()
        self.assertEqual(self.count(),0)
    def test_replay(self):
        self.init(); self.approve(); first=self.record()
        with self.assertRaises(StateError): self.record("other")
        self.assertEqual(self.count(),1)
        self.assertEqual(self.store.read_operator_review(self.uid,"auditor"),first)
    def test_independence(self):
        self.init(); self.approve()
        for subject in ("registrar","approver"):
            old=self.provider.principals[subject]
            self.actor(subject,*old.permissions,OPERATOR_PERMISSION)
            with self.assertRaises(StateError): self.record(subject)
        self.assertEqual(self.count(),0)
    def test_wrong_scope_and_missing_permission(self):
        self.init(); self.approve()
        self.actor("wrongscope",OPERATOR_PERMISSION,scope=dict(customer_id="other",environment="test"))
        for subject in ("wrongscope","unprivileged","invalid"):
            with self.assertRaises(StateError): self.record(subject)
        self.assertEqual(self.count(),0)
    def test_wrong_digest(self):
        self.init(); self.approve()
        with self.assertRaises(ValueError): self.record(sha="0"*64)
        self.assertEqual(self.count(),0)
    def test_expired_credential_and_review(self):
        self.init(); self.approve()
        self.actor("operator",OPERATOR_PERMISSION,expires=NOW)
        with self.assertRaises(StateError): self.record()
        self.now=NOW+901
        self.actor("operator",OPERATOR_PERMISSION,expires=self.now+300)
        with self.assertRaises(ValueError): self.record()
        self.assertEqual(self.count(),0)
    def test_audit_requires_independent_permission(self):
        self.init(); self.approve(); self.record()
        with self.assertRaises(StateError): self.store.read_operator_review(self.uid,"operator")
    def test_audit_rejects_tampering(self):
        self.init(); self.approve(); r=self.record()
        r["operator"]="changed"
        self.store.db.execute("UPDATE "+RECEIPTS+" SET document=?",(canonical_json(r),))
        with self.assertRaises(StateError): self.store.read_operator_review(self.uid,"auditor")
    def test_schema_mismatch_fails_reopen(self):
        self.init()
        self.store.db.execute("UPDATE metadata SET value='99' WHERE key=?",(KEY,))
        self.store.close()
        with self.assertRaises(StateError): self.open()
    def test_legacy_journal_refused_without_mutation(self):
        self.store.db.execute("CREATE TABLE operator_review_receipts_v1(publication_id TEXT)")
        with self.assertRaises(StateError): self.init()
        self.assertIsNone(self.store.db.execute("SELECT name FROM sqlite_master WHERE name=?",(RECEIPTS,)).fetchone())
    def test_configuration_drift(self):
        self.init(); self.approve()
        alternative=copy.deepcopy(self.configs)
        alternative["assessment-policy.json"]["scheduling"]["start_time"]="03:00"
        revision=self.store.register_configuration(alternative,"registrar","new config")["revision"]
        approval=self.store.approve_configuration(revision,"approver","new approval")
        self.store.activate_configuration(revision,approval["approval_id"],"activator","new activation",1)
        with self.assertRaises(ValueError): self.record()
        self.assertEqual(self.count(),0)
    def test_expiry_before_outer_commit_rolls_back(self):
        self.init(); self.approve()
        from operator_review_integration import record_operator_review
        def expire_after_receipt(*args):
            r=record_operator_review(*args)
            self.now=r["expires_at"]
            return r
        with patch("operator_review_integration.record_operator_review",side_effect=expire_after_receipt):
            with self.assertRaises(StateError): self.record()
        self.assertEqual(self.count(),0)
    def test_cli_dispatch(self):
        prefix=["--bootstrap","unused","--bootstrap-sha256","a"*64,"--database","unused"]
        store=Mock()
        commands=[
            (["operator-journal-initialize","--reason","test"],"initialize_operator_journal",("token","test")),
            (["operator-review-record","--publication-id","p","--publication-sha256","h","--reason","test"],
                "record_operator_review",("p","h","token","test")),
            (["operator-review-show","--publication-id","p"],"read_operator_review",("p","token")),
        ]
        for command,method,args in commands:
            dispatch(store,parser().parse_args(prefix+command),"token")
            getattr(store,method).assert_called_once_with(*args)
