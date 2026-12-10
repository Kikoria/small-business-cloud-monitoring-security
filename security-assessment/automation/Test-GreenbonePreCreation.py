import copy
import importlib.util
import unittest

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch


candidate_path = Path(__file__).with_name(
    "create_greenbone_targets.py"
)

spec = importlib.util.spec_from_file_location(
    "provisioning_candidate",
    candidate_path,
)

engine = importlib.util.module_from_spec(spec)
spec.loader.exec_module(engine)


class PreCreationTests(unittest.TestCase):

    def setUp(self):
        now = datetime.now(timezone.utc).timestamp()

        self.endpoint = {
            "Hostname": "Synthetic-Endpoint",
            "IP": "192.0.2.10",
            "OS": "windows",
            "EnrollmentStatus": "APPROVED",
            "GreenboneStatus": "TARGET_MISSING",
            "TargetName": "",
            "TargetID": "",
        }

        self.enrollment = [{
            "Hostname": "Synthetic-Endpoint",
            "IP": "192.0.2.10",
            "OS": "windows",
            "EnrollmentStatus": "APPROVED",
            "ScanAuthorized": "True",
            "IdentityValue": "1",
            "SampleTimestamp": str(now - 15),
            "CollectionTimestamp": str(now - 60),
            "CollectionSampleTimestamp": str(now - 15),
        }]

        self.registry = {
            "approved_networks": ["192.0.2.0/24"],
            "pending_exceptions": [],
            "approved_endpoints": [{
                "name": "Synthetic-Endpoint",
                "ip": "192.0.2.10",
                "os": "windows",
                "scan_authorized": True,
            }],
        }

        self.endpoints = [copy.deepcopy(self.endpoint)]
        self.reference_targets = []
        self.live_targets = []

        self.gmp = MagicMock()

        self.now = now

    def load_json(self, path):
        if path == engine.REGISTRY_PATH:
            return copy.deepcopy(self.registry)

        return {
            "targets": copy.deepcopy(self.reference_targets)
        }

    def load_csv(self, path):
        if path == engine.ENROLLMENT_PATH:
            return copy.deepcopy(self.enrollment)

        return copy.deepcopy(self.endpoints)

    def revalidate(self):
        with (
            patch.object(engine, "validate_freshness"),
            patch.object(
                engine,
                "load_json",
                side_effect=self.load_json,
            ),
            patch.object(
                engine,
                "load_csv",
                side_effect=self.load_csv,
            ),
            patch(
                "greenbone_target_inventory.get_live_targets",
                return_value=copy.deepcopy(self.live_targets),
            ),
        ):
            return engine.revalidate_creation_candidate(
                self.endpoint,
                self.gmp,
            )

    def assert_decision(self, expected, reason_fragment):
        status, reason = self.revalidate()

        self.assertEqual(status, expected)
        self.assertIn(reason_fragment, reason)

    def make_target(self, target_id, name):
        return {
            "target_id": target_id,
            "name": name,
            "hosts": ["192.0.2.10"],
        }

    def test_valid_candidate(self):
        self.assert_decision(
            "CANDIDATE",
            "Pre-creation revalidation passed",
        )

    def test_authorization_revoked(self):
        self.registry["approved_endpoints"][0][
            "scan_authorized"
        ] = False

        self.assert_decision(
            "REJECTED",
            "Scan authorization missing",
        )

    def test_approval_removed(self):
        self.registry["approved_endpoints"] = []

        self.assert_decision(
            "REJECTED",
            "Missing or conflicting approval",
        )

    def test_pending_exception_added(self):
        self.registry["pending_exceptions"].append({
            "name": "Synthetic-Endpoint",
            "ip": "192.0.2.10",
        })

        self.assert_decision(
            "REJECTED",
            "Pending approval exception",
        )

    def test_approved_network_changed(self):
        self.registry["approved_networks"] = [
            "198.51.100.0/24"
        ]

        self.assert_decision(
            "REJECTED",
            "Outside approved host range",
        )

    def test_no_approved_networks(self):
        self.registry["approved_networks"] = []

        with self.assertRaisesRegex(
            RuntimeError,
            "No approved networks",
        ):
            self.revalidate()

    def test_registry_identity_changed(self):
        self.registry["approved_endpoints"][0][
            "os"
        ] = "linux"

        self.assert_decision(
            "REJECTED",
            "Registry identity mismatch",
        )

    def test_enrollment_authorization_revoked(self):
        self.enrollment[0]["ScanAuthorized"] = "False"

        self.assert_decision(
            "REJECTED",
            "Enrollment identity mismatch",
        )

    def test_reconciliation_candidate_changed(self):
        self.endpoints[0]["GreenboneStatus"] = "TARGET_EXISTS"

        self.assert_decision(
            "REJECTED",
            "Reconciliation candidate changed",
        )

    def test_duplicate_endpoint_identity(self):
        self.endpoints.append(
            copy.deepcopy(self.endpoint)
        )

        self.assert_decision(
            "REJECTED",
            "Pre-creation identity conflict",
        )

    def test_expired_identity_sample(self):
        self.enrollment[0]["SampleTimestamp"] = str(
            self.now - 121
        )

        with self.assertRaisesRegex(
            RuntimeError,
            "Stale endpoint sample",
        ):
            self.revalidate()

    def test_expired_collection(self):
        self.enrollment[0]["CollectionTimestamp"] = str(
            self.now - 601
        )

        with self.assertRaisesRegex(
            RuntimeError,
            "Stale endpoint collection",
        ):
            self.revalidate()

    def test_expired_collection_sample(self):
        self.enrollment[0]["CollectionSampleTimestamp"] = str(
            self.now - 121
        )

        with self.assertRaisesRegex(
            RuntimeError,
            "Stale collection sample",
        ):
            self.revalidate()

    def test_invalid_identity_value(self):
        self.enrollment[0]["IdentityValue"] = "0"

        with self.assertRaisesRegex(
            RuntimeError,
            "Invalid endpoint identity value",
        ):
            self.revalidate()

    def test_target_appeared(self):
        self.live_targets = [
            self.make_target(
                "synthetic-target-1",
                "Existing-Synthetic-Target",
            )
        ]

        self.assert_decision(
            "SKIPPED",
            "Target appeared before creation",
        )

    def test_duplicate_live_targets(self):
        self.live_targets = [
            self.make_target(
                "synthetic-target-1",
                "Duplicate-One",
            ),
            self.make_target(
                "synthetic-target-2",
                "Duplicate-Two",
            ),
        ]

        self.assert_decision(
            "REJECTED",
            "Pre-creation duplicate target coverage",
        )

    def test_incomplete_inventory_visibility(self):
        self.reference_targets = [
            self.make_target(
                "synthetic-hidden-target",
                "Hidden-Reference-Target",
            )
        ]

        with self.assertRaisesRegex(
            RuntimeError,
            "Incomplete target visibility",
        ):
            self.revalidate()

    def test_expiration_during_revalidation(self):
        original_validator = (
            engine.validate_observation_freshness
        )

        calls = []

        def simulated_validator(enrollment):
            calls.append(1)

            if len(calls) == 2:
                enrollment[0]["SampleTimestamp"] = str(
                    self.now - 121
                )

            original_validator(enrollment)

        with patch.object(
            engine,
            "validate_observation_freshness",
            side_effect=simulated_validator,
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "Stale endpoint sample",
            ):
                self.revalidate()

        self.assertEqual(len(calls), 2)

    def tearDown(self):
        self.gmp.create_target.assert_not_called()
        self.gmp.create_task.assert_not_called()
        self.gmp.start_task.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)