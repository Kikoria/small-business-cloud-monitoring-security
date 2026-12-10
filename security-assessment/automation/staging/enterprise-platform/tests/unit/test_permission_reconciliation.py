import copy
import hashlib
import json
import unittest

from pathlib import Path
from uuid import uuid4

from adapters.greenbone.permission_reconciliation import (
    ReconciliationError,
    reconcile,
)


class PermissionReconciliationTests(unittest.TestCase):

    def setUp(self):
        root = Path(__file__).resolve().parents[2]

        self.policy = json.loads(
            (root / "config" / "permission-policy.json")
            .read_text(encoding="utf-8")
        )

        self.now = 1800000000

        self.snapshot = {
            "schema_version": 1,
            "read_only": "on",
            "observed_at": self.now - 1,
            "users": [{
                "id": 1,
                "uuid": str(uuid4()),
                "name": "inventory-service",
                "owner": None,
            }],
            "roles": [],
            "groups": [],
            "role_memberships": [],
            "group_memberships": [],
            "permissions": [],
            "permissions_trash": [],
            "resources": [],
            "tasks": [],
        }

    def raw(self):
        return json.dumps(self.snapshot).encode("utf-8")

    def run_reconciliation(self, **kwargs):
        return reconcile(
            self.raw(),
            "inventory-service",
            self.policy,
            now=self.now,
            **kwargs,
        )

    def test_valid_fresh_evidence(self):
        result = self.run_reconciliation()

        self.assertTrue(result["evidence_freshness_verified"])
        self.assertEqual(result["evidence_age_seconds"], 1)

    def test_evidence_digest(self):
        result = self.run_reconciliation()

        self.assertEqual(
            result["evidence_sha256"],
            hashlib.sha256(self.raw()).hexdigest(),
        )

    def test_expired_evidence(self):
        self.snapshot["observed_at"] = self.now - 61

        with self.assertRaises(ReconciliationError):
            self.run_reconciliation()

    def test_future_evidence(self):
        self.snapshot["observed_at"] = self.now + 1

        with self.assertRaises(ReconciliationError):
            self.run_reconciliation()

    def test_boolean_timestamp(self):
        self.snapshot["observed_at"] = True

        with self.assertRaises(ReconciliationError):
            self.run_reconciliation()

    def test_missing_collection(self):
        del self.snapshot["permissions_trash"]

        with self.assertRaises(ReconciliationError):
            self.run_reconciliation()

    def test_unexpected_collection(self):
        self.snapshot["unexpected"] = []

        with self.assertRaises(ReconciliationError):
            self.run_reconciliation()

    def test_invalid_trash_collection(self):
        self.snapshot["permissions_trash"] = {}

        with self.assertRaises(ReconciliationError):
            self.run_reconciliation()

    def test_duplicate_json_key(self):
        with self.assertRaises(ReconciliationError):
            reconcile(
                b'{"schema_version":1,"schema_version":1}',
                "inventory-service",
                self.policy,
                now=self.now,
            )

    def test_nonfinite_json(self):
        with self.assertRaises(ReconciliationError):
            reconcile(
                b'{"observed_at":NaN}',
                "inventory-service",
                self.policy,
                now=self.now,
            )

    def test_invalid_age_limit(self):
        with self.assertRaises(ReconciliationError):
            self.run_reconciliation(max_age=301)

    def test_dedicated_role_missing(self):
        result = self.run_reconciliation()

        self.assertIn(
            "dedicated_role_not_assigned",
            result["blockers"],
        )

    def test_dedicated_role_present(self):
        self.snapshot["roles"] = [{
            "id": 1,
            "uuid": str(uuid4()),
            "name": self.policy["inventory"]["role_name"],
        }]

        self.snapshot["role_memberships"] = [
            {"role": 1, "user": 1}
        ]

        self.assertNotIn(
            "dedicated_role_not_assigned",
            self.run_reconciliation()["blockers"],
        )

    def test_missing_explicit_commands(self):
        self.assertIn(
            "desired_commands_require_validation",
            self.run_reconciliation()["blockers"],
        )

    def test_uncovered_resources(self):
        self.snapshot["resources"] = [{
            "id": 1,
            "uuid": str(uuid4()),
            "owner": None,
            "resource_type": "scanner",
            "trashed": False,
        }]

        self.assertIn(
            "resource_visibility_requires_validation",
            self.run_reconciliation()["blockers"],
        )

    def test_no_authorization(self):
        result = self.run_reconciliation()

        for key in (
            "evidence_authenticity_verified",
            "effective_access_verified",
            "permission_application_authorized",
            "assessment_execution_authorized",
            "mutations_performed",
            "policy_matches_evidence",
        ):
            self.assertFalse(result[key])

    def test_policy_integrity(self):
        before = copy.deepcopy(self.policy)

        self.run_reconciliation()

        self.assertEqual(before, self.policy)


if __name__ == "__main__":
    unittest.main()