import copy
import json
import unittest

from pathlib import Path
from uuid import uuid4

from adapters.greenbone.permissions import (
    PermissionPolicyError,
    plan_permissions,
    validate_policy,
)


class PermissionPlanningTests(unittest.TestCase):

    def setUp(self):
        root = Path(__file__).resolve().parents[2]

        self.policy = json.loads(
            (root / "config" / "permission-policy.json")
            .read_text(encoding="utf-8")
        )

        self.owner = str(uuid4())

        self.policy["inventory"]["ownership_scope"][
            "approved_owner_ids"
        ] = [self.owner]

        self.observed = {
            "complete": True,
            "principal_id": str(uuid4()),
            "role_exists": True,
            "effective_commands": list(
                self.policy["inventory"]["allowed_commands"]
            ),
            "owner_grants": [self.owner],
            "resource_owner_ids": [self.owner],
            "global_super": False,
        }

    def plan(self):
        return plan_permissions(self.policy, self.observed)

    def test_valid_policy(self):
        self.assertTrue(validate_policy(self.policy))

    def test_matching_policy_never_authorizes_execution(self):
        result = self.plan()
        self.assertTrue(result["policy_matches_evidence"])
        self.assertFalse(result["effective_access_verified"])
        self.assertFalse(result["permission_application_authorized"])
        self.assertFalse(result["assessment_execution_authorized"])
        self.assertFalse(result["mutations_performed"])

    def test_missing_command(self):
        self.observed["effective_commands"].remove("get_configs")
        self.assertEqual(
            self.plan()["missing_commands"], ["get_configs"]
        )

    def test_excessive_command(self):
        self.observed["effective_commands"].append("start_task")
        self.assertEqual(
            self.plan()["excessive_commands"], ["start_task"]
        )

    def test_observer_setting_write_detected(self):
        self.observed["effective_commands"].append("modify_setting")
        self.assertFalse(self.plan()["policy_matches_evidence"])

    def test_unapproved_owner(self):
        owner = str(uuid4())
        self.observed["resource_owner_ids"].append(owner)
        self.assertEqual(
            self.plan()["unapproved_owner_ids"], [owner]
        )

    def test_missing_owner_grant(self):
        self.observed["owner_grants"] = []
        self.assertEqual(
            self.plan()["missing_owner_grants"], [self.owner]
        )

    def test_excessive_owner_grant(self):
        owner = str(uuid4())
        self.observed["owner_grants"].append(owner)
        self.assertEqual(
            self.plan()["excessive_owner_grants"], [owner]
        )

    def test_global_super(self):
        self.observed["global_super"] = True
        self.assertIn(
            "global_super_present", self.plan()["blockers"]
        )

    def test_missing_role(self):
        self.observed["role_exists"] = False
        self.assertIn(
            "dedicated_role_missing", self.plan()["blockers"]
        )

    def test_incomplete_evidence(self):
        self.observed["complete"] = False
        with self.assertRaises(PermissionPolicyError):
            self.plan()

    def test_invalid_identifier(self):
        self.observed["principal_id"] = "invalid"
        with self.assertRaises(PermissionPolicyError):
            self.plan()

    def test_duplicate_grants(self):
        self.observed["owner_grants"].append(self.owner)
        with self.assertRaises(PermissionPolicyError):
            self.plan()

    def test_automatic_owner_approval_rejected(self):
        self.policy["inventory"]["ownership_scope"][
            "automatic_owner_approval"
        ] = True
        with self.assertRaises(PermissionPolicyError):
            self.plan()

    def test_application_enabled_rejected(self):
        self.policy["application"]["enabled"] = True
        with self.assertRaises(PermissionPolicyError):
            self.plan()

    def test_independent_inventory_required(self):
        self.policy["inventory"][
            "require_independent_inventory"
        ] = False
        with self.assertRaises(PermissionPolicyError):
            self.plan()

    def test_write_command_in_policy_rejected(self):
        self.policy["inventory"]["allowed_commands"].append(
            "create_task"
        )
        with self.assertRaises(PermissionPolicyError):
            self.plan()

    def test_many_owners(self):
        owners = [str(uuid4()) for _ in range(100)]

        self.policy["inventory"]["ownership_scope"][
            "approved_owner_ids"
        ] = owners

        self.observed["owner_grants"] = owners[:]
        self.observed["resource_owner_ids"] = owners[:]

        self.assertTrue(self.plan()["policy_matches_evidence"])

    def test_planning_does_not_modify_inputs(self):
        before_policy = copy.deepcopy(self.policy)
        before_observed = copy.deepcopy(self.observed)

        self.plan()

        self.assertEqual(before_policy, self.policy)
        self.assertEqual(before_observed, self.observed)


if __name__ == "__main__":
    unittest.main()