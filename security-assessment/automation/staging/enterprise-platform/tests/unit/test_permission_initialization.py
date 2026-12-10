import copy
import json
import unittest

from pathlib import Path
from uuid import uuid4

from adapters.greenbone.permission_initialization import (
    InitializationError,
    build_initialization_plan,
    digest,
)


class PermissionInitializationTests(unittest.TestCase):

    def setUp(self):
        root = Path(__file__).resolve().parents[2]

        self.policy = json.loads(
            (root / "config" / "permission-policy.json")
            .read_text(encoding="utf-8")
        )

        self.owner = str(uuid4())

        self.report = {
            "schema_version": 1,
            "mode": "dry_run",
            "principal_id": str(uuid4()),
            "evidence_sha256": "a" * 64,
            "evidence_freshness_verified": True,
            "permission_application_authorized": False,
            "assessment_execution_authorized": False,
            "mutations_performed": False,
            "assigned_roles": ["Existing role"],
            "assigned_groups": [],
            "resource_owner_ids": [self.owner],
            "explicit_commands": [
                "authenticate",
                "get_targets",
                "modify_setting",
            ],
            "super_permission_ids": [],
            "unresolved_permission_ids": [],
            "resources_without_explicit_read_grants": [],
            "resource_grants": [],
        }

    def plan(self):
        return build_initialization_plan(
            self.report, self.policy
        )

    def operations(self):
        return [
            item["operation"]
            for item in self.plan()["proposals"]
        ]

    def add_resource(self, kind="target", trashed=False):
        resource = {
            "resource_type": kind,
            "resource_uuid": str(uuid4()),
            "owner_uuid": self.owner,
            "trashed": trashed,
        }

        self.report[
            "resources_without_explicit_read_grants"
        ].append(resource)

        return resource

    def approve_owner(self):
        self.policy["inventory"]["ownership_scope"][
            "approved_owner_ids"
        ] = [self.owner]

    def test_dedicated_role_proposal(self):
        self.assertIn(
            "resolve_or_create_dedicated_role",
            self.operations(),
        )

    def test_existing_role_review(self):
        self.assertIn(
            "review_principal_role_removal",
            self.operations(),
        )

    def test_existing_dedicated_role(self):
        self.report["assigned_roles"] = [
            self.policy["inventory"]["role_name"]
        ]

        self.assertNotIn(
            "resolve_or_create_dedicated_role",
            self.operations(),
        )

    def test_complete_desired_commands(self):
        result = self.plan()

        commands = {
            item["command"]
            for item in result["proposals"]
            if item["operation"]
            == "ensure_role_command_permission"
        }

        self.assertEqual(
            commands,
            set(self.policy["inventory"]["allowed_commands"])
            - {"get_version"},
        )

    def test_version_protocol_validation(self):
        self.assertIn(
            "verify_protocol_operation",
            self.operations(),
        )

    def test_excessive_commands(self):
        self.assertEqual(
            self.plan()["additional_commands"],
            ["modify_setting"],
        )

    def test_unapproved_owner(self):
        self.add_resource()

        self.assertEqual(
            self.plan()["withheld_resources"][0]["reason"],
            "resource_owner_not_approved",
        )

    def test_approved_owner(self):
        self.approve_owner()
        self.add_resource()

        self.assertIn(
            "ensure_role_resource_read_permission",
            self.operations(),
        )

    def test_trash_withheld(self):
        self.approve_owner()
        self.add_resource(trashed=True)

        self.assertEqual(
            self.plan()["withheld_resources"][0]["reason"],
            "trash_access_requires_validation",
        )

    def test_ownerless_resource(self):
        resource = self.add_resource()
        resource["owner_uuid"] = None

        self.assertEqual(
            self.plan()["withheld_resources"][0]["reason"],
            "ownerless_resource_requires_validation",
        )

    def test_unapproved_command(self):
        self.approve_owner()
        self.add_resource(kind="credential")

        self.assertEqual(
            self.plan()["withheld_resources"][0]["reason"],
            "resource_command_not_in_policy",
        )

    def test_unknown_owner(self):
        resource = self.add_resource()
        resource["owner_uuid"] = str(uuid4())

        with self.assertRaises(InitializationError):
            self.plan()

    def test_duplicate_resource(self):
        resource = self.add_resource()

        self.report[
            "resources_without_explicit_read_grants"
        ].append(resource.copy())

        with self.assertRaises(InitializationError):
            self.plan()

    def test_super_review(self):
        self.report["super_permission_ids"] = [
            str(uuid4())
        ]

        self.assertIn(
            "super_permissions_require_review",
            self.plan()["blockers"],
        )

    def test_group_review(self):
        self.report["assigned_groups"] = ["Existing group"]

        self.assertIn(
            "inherited_group_access_requires_review",
            self.plan()["blockers"],
        )

    def test_existing_inventory_grant(self):
        self.report["resource_grants"] = [{
            "inventory_resource": True,
            "resource_type": "scanner",
            "resource_uuid": str(uuid4()),
            "permission": "get_scanners",
            "subject_type": "role",
        }]

        self.assertIn(
            "review_existing_inventory_grant",
            self.operations(),
        )

    def test_administrative_grant(self):
        self.report["resource_grants"] = [{
            "inventory_resource": False,
            "resource_type": "user",
            "resource_uuid": str(uuid4()),
            "permission": "get_users",
            "subject_type": "user",
        }]

        self.assertIn(
            "review_administrative_resource_grant",
            self.operations(),
        )

    def test_freshness_required(self):
        self.report["evidence_freshness_verified"] = False

        with self.assertRaises(InitializationError):
            self.plan()

    def test_no_authorization(self):
        result = self.plan()

        for key in (
            "executable",
            "permission_application_authorized",
            "assessment_execution_authorized",
            "mutations_performed",
        ):
            self.assertFalse(result[key])

    def test_plan_digest(self):
        result = self.plan()
        expected = result.pop("plan_sha256")

        self.assertEqual(expected, digest(result))

    def test_policy_binding(self):
        first = self.plan()["plan_sha256"]

        self.approve_owner()

        self.assertNotEqual(
            first, self.plan()["plan_sha256"]
        )

    def test_deterministic_plan(self):
        self.assertEqual(self.plan(), self.plan())

    def test_input_integrity(self):
        before_report = copy.deepcopy(self.report)
        before_policy = copy.deepcopy(self.policy)

        self.plan()

        self.assertEqual(before_report, self.report)
        self.assertEqual(before_policy, self.policy)

    def test_many_resources(self):
        self.approve_owner()

        for _ in range(100):
            self.add_resource()

        operations = self.operations()

        self.assertEqual(
            operations.count(
                "ensure_role_resource_read_permission"
            ),
            100,
        )


if __name__ == "__main__":
    unittest.main()