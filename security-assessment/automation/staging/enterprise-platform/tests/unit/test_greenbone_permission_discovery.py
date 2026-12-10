import copy
import json
import unittest

from pathlib import Path
from uuid import uuid4

from adapters.greenbone.permission_discovery import (
    DiscoveryError,
    normalize_permissions,
)


def entity(internal_id, name):
    return {
        "id": internal_id,
        "uuid": str(uuid4()),
        "name": name,
    }


class PermissionDiscoveryTests(unittest.TestCase):

    def setUp(self):
        root = Path(__file__).resolve().parents[2]

        self.policy = json.loads(
            (root / "config" / "permission-policy.json")
            .read_text(encoding="utf-8")
        )

        self.owner = entity(1, "owner")
        self.reader = entity(2, "reader")
        self.role = entity(1, "inventory-role")
        self.group = entity(1, "inventory-group")

        self.target = {
            "id": 1,
            "uuid": str(uuid4()),
            "owner": 1,
            "resource_type": "target",
            "trashed": False,
        }

        self.snapshot = {
            "schema_version": 1,
            "read_only": "on",
            "users": [self.owner, self.reader],
            "roles": [self.role],
            "groups": [self.group],
            "role_memberships": [{"role": 1, "user": 2}],
            "group_memberships": [{"group": 1, "user": 2}],
            "resources": [self.target],
            "tasks": [],
            "permissions": [],
        }

    def permission(self, name, subject_type="role", **kwargs):
        record = {
            "uuid": str(uuid4()),
            "name": name,
            "subject_type": subject_type,
            "subject": 2 if subject_type == "user" else 1,
            "subject_location": 0,
            "resource_type": "",
            "resource": 0,
            "resource_uuid": "",
            "resource_location": 0,
        }

        record.update(kwargs)
        self.snapshot["permissions"].append(record)
        return record

    def discover(self):
        return normalize_permissions(
            self.snapshot, "reader", self.policy
        )

    def target_grant(self, name="get_targets"):
        return self.permission(
            name,
            "user",
            resource_type="target",
            resource=1,
            resource_uuid=self.target["uuid"],
        )

    def test_role_command(self):
        self.permission("get_targets")
        self.assertEqual(
            self.discover()["explicit_commands"],
            ["get_targets"],
        )

    def test_group_command(self):
        self.permission("get_tasks", "group")
        self.assertIn(
            "get_tasks", self.discover()["explicit_commands"]
        )

    def test_direct_command(self):
        self.permission("get_configs", "user")
        self.assertIn(
            "get_configs", self.discover()["explicit_commands"]
        )

    def test_unrelated_subject(self):
        self.permission("start_task", "user", subject=1)
        self.assertEqual(
            self.discover()["explicit_commands"], []
        )

    def test_resource_grant_not_command(self):
        self.target_grant()
        result = self.discover()
        self.assertEqual(result["explicit_commands"], [])
        self.assertEqual(
            result["resources_without_explicit_read_grants"], []
        )

    def test_resource_write(self):
        self.target_grant("modify_target")
        self.assertIn(
            "unexpected_resource_grants",
            self.discover()["blockers"],
        )

    def test_additional_read(self):
        self.permission("get_reports")
        self.assertEqual(
            self.discover()["additional_read_command_names"],
            ["get_reports"],
        )

    def test_additional_nonread(self):
        self.permission("modify_setting")
        self.assertIn(
            "additional_nonread_commands",
            self.discover()["blockers"],
        )

    def test_super_withheld(self):
        self.permission("Super")
        self.assertIn(
            "unverified_super_assignments",
            self.discover()["blockers"],
        )

    def test_unapproved_owner(self):
        self.assertEqual(
            self.discover()["unapproved_owner_ids"],
            [self.owner["uuid"]],
        )

    def test_approved_owner(self):
        self.policy["inventory"]["ownership_scope"][
            "approved_owner_ids"
        ] = [self.owner["uuid"]]

        self.assertEqual(
            self.discover()["unapproved_owner_ids"], []
        )

    def test_ownerless_resource(self):
        self.target["owner"] = None
        self.assertEqual(
            self.discover()["ownerless_resource_count"], 1
        )

    def test_unknown_owner(self):
        self.target["owner"] = 999
        with self.assertRaises(DiscoveryError):
            self.discover()

    def test_duplicate_resource(self):
        self.snapshot["resources"].append(self.target.copy())
        with self.assertRaises(DiscoveryError):
            self.discover()

    def test_duplicate_membership(self):
        self.snapshot["role_memberships"].append(
            {"role": 1, "user": 2}
        )
        with self.assertRaises(DiscoveryError):
            self.discover()

    def test_unknown_subject(self):
        self.permission("get_targets", subject_type="unknown")
        with self.assertRaises(DiscoveryError):
            self.discover()

    def test_unknown_subject_location(self):
        self.permission("get_targets", subject_location=1)
        with self.assertRaises(DiscoveryError):
            self.discover()

    def test_resource_uuid_mismatch(self):
        grant = self.target_grant()
        grant["resource_uuid"] = str(uuid4())
        self.assertIn(
            "unresolved_resource_grants",
            self.discover()["blockers"],
        )

    def test_task_trash(self):
        self.snapshot["tasks"].append({
            "id": 1,
            "uuid": str(uuid4()),
            "owner": 1,
            "hidden": 2,
        })

        self.assertEqual(
            self.discover()["resource_counts"]["task"], 1
        )

    def test_unknown_task_state(self):
        self.snapshot["tasks"].append({
            "id": 1,
            "uuid": str(uuid4()),
            "owner": 1,
            "hidden": 99,
        })

        with self.assertRaises(DiscoveryError):
            self.discover()

    def test_administrative_read_grant(self):
        self.permission(
            "get_roles",
            resource_type="role",
            resource=1,
            resource_uuid=self.role["uuid"],
        )

        result = self.discover()
        self.assertEqual(result["explicit_commands"], [])
        self.assertFalse(
            result["resource_grants"][0]["inventory_resource"]
        )

    def test_read_only_required(self):
        self.snapshot["read_only"] = "off"
        with self.assertRaises(DiscoveryError):
            self.discover()

    def test_no_authorization(self):
        result = self.discover()

        for key in (
            "complete_effective_evidence",
            "effective_access_verified",
            "permission_application_authorized",
            "assessment_execution_authorized",
            "mutations_performed",
        ):
            self.assertFalse(result[key])

    def test_input_integrity(self):
        before = copy.deepcopy(self.snapshot)
        self.discover()
        self.assertEqual(before, self.snapshot)

    def test_many_resources(self):
        for internal_id in range(2, 102):
            self.snapshot["resources"].append({
                "id": internal_id,
                "uuid": str(uuid4()),
                "owner": 1,
                "resource_type": "target",
                "trashed": False,
            })

        self.assertEqual(
            self.discover()["resource_count"], 101
        )


if __name__ == "__main__":
    unittest.main()