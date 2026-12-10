import copy
import importlib.util
import unittest
import ipaddress
import json
import hashlib

from collections import Counter
from datetime import timedelta
from types import MappingProxyType
from greenbone_run_reference import VerifiedRun

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch


candidate_path = (
    Path(__file__).parent
    / "staging"
    / "production-current-run"
    / "create_greenbone_targets.py"
)

expected_hash = (
    "39BC024D4B5CD61AD7C8A73F14D43B485"
    "810BAFFCB412949ABB10564B808814D"
)

if hashlib.sha256(
    candidate_path.read_bytes()
).hexdigest().upper() != expected_hash:
    raise RuntimeError("Unexpected staged provisioner checksum")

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
        self.completed_at = datetime.fromtimestamp(
            now, timezone.utc
        ) - timedelta(seconds=1)

    def make_verified_run(self):
        registry_bytes = json.dumps(
            self.registry
        ).encode("utf-8")

        return VerifiedRun(
            run_id="20261129-120000-000",
            completed_at=self.completed_at,
            manifest_sha256="0" * 64,
            registry_sha256=hashlib.sha256(
                registry_bytes
            ).hexdigest(),
            publication_bytes=b"",
            manifest_bytes=b"",
            registry_bytes=registry_bytes,
            audit_files=MappingProxyType({}),
        )

    def revalidate(self):
        verified = self.make_verified_run()

        networks = [
            ipaddress.IPv4Network(network, strict=True)
            for network in self.registry["approved_networks"]
        ]

        ip_counts = Counter(
            item["IP"].strip()
            for item in self.endpoints
        )

        name_counts = Counter(
            engine.normalize_name(item["Hostname"])
            for item in self.endpoints
        )

        with (
            patch.object(
                engine,
                "load_json",
                side_effect=AssertionError(
                    "Unexpected mutable JSON reload"
                ),
            ),
            patch.object(
                engine,
                "load_csv",
                side_effect=AssertionError(
                    "Unexpected mutable CSV reload"
                ),
            ),
            patch(
                "greenbone_target_inventory.get_live_targets",
                return_value=copy.deepcopy(self.live_targets),
            ),
        ):
            return engine.revalidate_creation_candidate(
                self.endpoint,
                self.gmp,
                verified,
                self.registry,
                self.enrollment,
                self.endpoints,
                self.reference_targets,
                networks,
                ip_counts,
                name_counts,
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

    def test_no_approved_networks_revalidation(self):
        self.registry["approved_networks"] = []

        self.assert_decision(
            "REJECTED",
            "Outside approved host range",
        )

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
            "Verified reconciliation candidate changed",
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

    def test_expired_verified_run(self):
        self.completed_at = (
            datetime.now(timezone.utc)
            - timedelta(seconds=3601)
        )

        with self.assertRaisesRegex(
            RuntimeError,
            "Verified enrollment run expired",
        ):
            self.revalidate()

    def test_future_verified_run(self):
        self.completed_at = (
            datetime.now(timezone.utc)
            + timedelta(seconds=60)
        )

        with self.assertRaisesRegex(
            RuntimeError,
            "Verified enrollment run expired",
        ):
            self.revalidate()

    def test_empty_verified_enrollment(self):
        self.enrollment = []

        with self.assertRaisesRegex(
            RuntimeError,
            "Verified pre-creation inventory is empty",
        ):
            self.revalidate()

    def test_empty_verified_reconciliation(self):
        self.endpoints = []

        with self.assertRaisesRegex(
            RuntimeError,
            "Verified pre-creation inventory is empty",
        ):
            self.revalidate()

    def tearDown(self):
        self.gmp.create_target.assert_not_called()
        self.gmp.create_task.assert_not_called()
        self.gmp.start_task.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)