import copy
import json
import unittest

from pathlib import Path
from uuid import uuid4

from adapters.greenbone.permission_initialization import digest

from adapters.greenbone.permission_publication import (
    PublicationError,
    create_publication,
    validate_publication,
)


class PermissionPublicationTests(unittest.TestCase):

    def setUp(self):
        root = Path(__file__).resolve().parents[2]

        self.policy = json.loads(
            (root / "config" / "permission-policy.json")
            .read_text(encoding="utf-8")
        )

        self.now = 1800000000

        self.report = {
            "schema_version": 1,
            "mode": "dry_run",
            "principal_id": str(uuid4()),
            "evidence_sha256": "a" * 64,
            "evidence_observed_at": self.now - 1,
            "evidence_freshness_verified": True,
            "permission_application_authorized": False,
            "assessment_execution_authorized": False,
            "mutations_performed": False,
            "assigned_roles": ["Existing role"],
            "assigned_groups": [],
            "resource_owner_ids": [],
            "explicit_commands": ["authenticate"],
            "super_permission_ids": [],
            "unresolved_permission_ids": [],
            "resources_without_explicit_read_grants": [],
            "resource_grants": [],
        }

    def create(self, **kwargs):
        return create_publication(
            self.report,
            self.policy,
            now=self.now,
            **kwargs,
        )

    def validate(self, publication, now=None):
        return validate_publication(
            publication,
            self.policy,
            now=self.now if now is None else now,
        )

    def rehash(self, publication):
        publication.pop("publication_sha256", None)

        publication["publication_sha256"] = digest(
            publication
        )

    def test_valid_publication(self):
        result = self.validate(self.create())

        self.assertTrue(result["review_valid"])
        self.assertTrue(result["integrity_verified"])

    def test_unique_publication_identity(self):
        self.assertNotEqual(
            self.create()["publication_id"],
            self.create()["publication_id"],
        )

    def test_stale_evidence(self):
        self.report["evidence_observed_at"] = self.now - 61

        with self.assertRaises(PublicationError):
            self.create()

    def test_future_evidence(self):
        self.report["evidence_observed_at"] = self.now + 1

        with self.assertRaises(PublicationError):
            self.create()

    def test_missing_timestamp(self):
        del self.report["evidence_observed_at"]

        with self.assertRaises(PublicationError):
            self.create()

    def test_boolean_timestamp(self):
        self.report["evidence_observed_at"] = True

        with self.assertRaises(PublicationError):
            self.create()

    def test_invalid_lifetime(self):
        with self.assertRaises(PublicationError):
            self.create(lifetime=3601)

    def test_invalid_age_limit(self):
        with self.assertRaises(PublicationError):
            self.create(evidence_max_age=301)

    def test_expired_publication(self):
        publication = self.create(lifetime=60)

        with self.assertRaises(PublicationError):
            self.validate(publication, self.now + 60)

    def test_valid_before_expiration(self):
        publication = self.create(lifetime=60)

        self.assertTrue(
            self.validate(
                publication,
                self.now + 59,
            )["review_valid"]
        )

    def test_future_publication(self):
        with self.assertRaises(PublicationError):
            self.validate(self.create(), self.now - 1)

    def test_policy_change(self):
        publication = self.create()

        self.policy["inventory"]["ownership_scope"][
            "approved_owner_ids"
        ] = [str(uuid4())]

        with self.assertRaises(PublicationError):
            self.validate(publication)

    def test_tampered_publication(self):
        publication = self.create()
        publication["publication_sha256"] = "0" * 64

        with self.assertRaises(PublicationError):
            self.validate(publication)

    def test_tampered_embedded_plan(self):
        publication = self.create()
        publication["plan"]["proposals"] = []

        self.rehash(publication)

        with self.assertRaises(PublicationError):
            self.validate(publication)

    def test_rehashed_approval_rejected(self):
        publication = self.create()
        publication["approval_granted"] = True

        self.rehash(publication)

        with self.assertRaises(PublicationError):
            self.validate(publication)

    def test_rehashed_execution_rejected(self):
        publication = self.create()
        publication["executable"] = True

        self.rehash(publication)

        with self.assertRaises(PublicationError):
            self.validate(publication)

    def test_rehashed_embedded_authorization_rejected(self):
        publication = self.create()
        plan = publication["plan"]

        plan["permission_application_authorized"] = True
        plan.pop("plan_sha256")
        plan["plan_sha256"] = digest(plan)

        publication["plan_sha256"] = plan["plan_sha256"]

        self.rehash(publication)

        with self.assertRaises(PublicationError):
            self.validate(publication)

    def test_evidence_binding(self):
        publication = self.create()
        publication["source_evidence_sha256"] = "b" * 64

        self.rehash(publication)

        with self.assertRaises(PublicationError):
            self.validate(publication)

    def test_no_authenticity_claim(self):
        result = self.validate(self.create())

        self.assertFalse(result["authenticity_verified"])
        self.assertFalse(
            result["permission_application_authorized"]
        )

    def test_input_integrity(self):
        report = copy.deepcopy(self.report)
        policy = copy.deepcopy(self.policy)

        self.create()

        self.assertEqual(report, self.report)
        self.assertEqual(policy, self.policy)


if __name__ == "__main__":
    unittest.main()