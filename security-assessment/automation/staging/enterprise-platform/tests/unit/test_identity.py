"""Identity and authorization regression tests."""

import copy
import sys
import unittest

from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(0, str(ROOT / "src"))

from configuration import load_configuration
from identity import evaluate_inventory, IdentityError


NOW = 1800000000


class IdentityTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.baseline, _, _ = load_configuration(
            ROOT / "config"
        )

    def setUp(self):
        self.configs = copy.deepcopy(self.baseline)

        self.configs["enrollment-policy.json"][
            "networks"
        ]["approved"] = ["10.20.0.0/16"]

        self.organization = self.configs[
            "organization.json"
        ]["organization"]

        self.observations = []
        self.registry = []

    def add_endpoint(
        self,
        address="10.20.1.10",
        operating_system="windows",
        authorization="approved",
        verified=True,
        registered=True,
    ):
        endpoint_id = str(uuid4())

        observation = {
            "endpoint_id": endpoint_id,
            **self.organization,
            "hostname": f"endpoint-{len(self.observations)}",
            "address": address,
            "operating_system": operating_system,
            "identity_value": 1,
            "sample_timestamp": NOW - 10,
            "collection_timestamp": NOW - 20,
            "collection_sample_timestamp": NOW - 10,
        }

        self.observations.append(observation)

        if registered:
            self.registry.append({
                "endpoint_id": endpoint_id,
                **self.organization,
                "approved_address": address,
                "operating_system": operating_system,
                "identity_verified": verified,
                "authorization": authorization,
            })

        return observation

    def evaluate(self):
        return evaluate_inventory(
            self.observations,
            self.registry,
            self.configs,
            evaluation_time=NOW,
        )

    def assert_status(self, expected):
        result = self.evaluate()

        self.assertEqual(
            result["decisions"][0]["status"],
            expected,
        )

        self.assertFalse(
            result["assessment_execution_authorized"]
        )

    def test_01_empty_inventory(self):
        result = self.evaluate()
        self.assertEqual(result["observed_count"], 0)
        self.assertEqual(result["eligible_count"], 0)

    def test_02_windows_endpoint(self):
        self.add_endpoint()
        self.assert_status("ELIGIBLE")

    def test_03_linux_endpoint(self):
        self.add_endpoint(operating_system="linux")
        self.assert_status("ELIGIBLE")

    def test_04_mixed_inventory_100_endpoints(self):
        for index in range(1, 101):
            self.add_endpoint(
                address=f"10.20.1.{index}",
                operating_system=(
                    "windows" if index % 2 else "linux"
                ),
            )

        result = self.evaluate()

        self.assertEqual(result["observed_count"], 100)
        self.assertEqual(result["eligible_count"], 100)
        self.assertEqual(result["withheld_count"], 0)

    def test_05_pending_approval(self):
        self.add_endpoint(authorization="pending")
        self.assert_status("PENDING_APPROVAL")

    def test_06_denied_endpoint(self):
        self.add_endpoint(authorization="denied")
        self.assert_status("DENIED")

    def test_07_revoked_endpoint(self):
        self.add_endpoint(authorization="revoked")
        self.assert_status("REVOKED")

    def test_08_unverified_identity(self):
        self.add_endpoint(verified=False)
        self.assert_status("PENDING_IDENTITY_VERIFICATION")

    def test_09_unknown_endpoint(self):
        self.add_endpoint(registered=False)
        self.assert_status("PENDING_IDENTITY_VERIFICATION")

    def test_10_duplicate_identity(self):
        first = self.add_endpoint()

        second = copy.deepcopy(first)
        second["address"] = "10.20.1.11"

        self.observations.append(second)

        result = self.evaluate()

        self.assertEqual(result["eligible_count"], 0)

        self.assertEqual(
            result["status_counts"]["IDENTITY_CONFLICT"],
            2,
        )

    def test_11_duplicate_address(self):
        self.add_endpoint()
        self.add_endpoint()

        result = self.evaluate()

        self.assertEqual(result["eligible_count"], 0)

        self.assertEqual(
            result["status_counts"]["ADDRESS_CONFLICT"],
            2,
        )

    def test_12_duplicate_hostname(self):
        first = self.add_endpoint()

        second = self.add_endpoint(
            address="10.20.1.11",
            operating_system="linux",
        )

        second["hostname"] = first["hostname"]

        self.assertEqual(
            self.evaluate()["eligible_count"], 2
        )

    def test_13_hostname_change(self):
        observation = self.add_endpoint()
        observation["hostname"] = "renamed-endpoint"

        self.assert_status("ELIGIBLE")

    def test_14_address_change(self):
        observation = self.add_endpoint()
        observation["address"] = "10.20.1.50"

        self.assert_status("ADDRESS_CHANGE_REVALIDATION")

    def test_15_operating_system_change(self):
        observation = self.add_endpoint()
        observation["operating_system"] = "linux"

        self.assert_status("OS_CHANGE_REVALIDATION")

    def test_16_unauthorized_network(self):
        self.add_endpoint(address="10.30.1.10")
        self.assert_status("NETWORK_NOT_APPROVED")

    def test_17_invalid_address(self):
        observation = self.add_endpoint()
        observation["address"] = "invalid-address"

        self.assert_status("INVALID_ADDRESS")

    def test_18_invalid_uuid(self):
        observation = self.add_endpoint()
        observation["endpoint_id"] = "invalid-id"

        self.assert_status("INVALID_ENDPOINT_ID")

    def test_19_missing_identity(self):
        observation = self.add_endpoint()
        del observation["endpoint_id"]

        self.assert_status("INVALID_OBSERVATION")

    def test_20_unsupported_os(self):
        self.add_endpoint(operating_system="unsupported")

        self.assert_status("UNSUPPORTED_OS")

    def test_21_scope_mismatch(self):
        observation = self.add_endpoint()
        observation["customer_id"] = "another-organization"

        self.assert_status("SCOPE_MISMATCH")

    def test_22_stale_identity_sample(self):
        observation = self.add_endpoint()

        observation["sample_timestamp"] = NOW - 99999

        self.assert_status("STALE_OBSERVATION")

    def test_23_stale_collection(self):
        observation = self.add_endpoint()

        observation["collection_timestamp"] = NOW - 99999

        self.assert_status("STALE_OBSERVATION")

    def test_24_future_timestamp(self):
        observation = self.add_endpoint()

        observation["sample_timestamp"] = NOW + 60

        self.assert_status("FUTURE_TIMESTAMP")

    def test_25_invalid_identity_value(self):
        observation = self.add_endpoint()
        observation["identity_value"] = 0

        self.assert_status("INVALID_IDENTITY_VALUE")

    def test_26_discovery_only(self):
        self.add_endpoint()

        self.configs["enrollment-policy.json"][
            "authorization"
        ]["mode"] = "discovery_only"

        self.assert_status("DISCOVERY_ONLY")

    def test_27_automatic_mode_unverified_endpoint(self):
        self.add_endpoint(registered=False)

        authorization = self.configs[
            "enrollment-policy.json"
        ]["authorization"]

        authorization["mode"] = "automatic"
        authorization["automatic_approval_enabled"] = True

        self.assert_status("PENDING_IDENTITY_VERIFICATION")

    def test_28_automatic_mode_pending_exception(self):
        self.add_endpoint(authorization="pending")

        authorization = self.configs[
            "enrollment-policy.json"
        ]["authorization"]

        authorization["mode"] = "automatic"
        authorization["automatic_approval_enabled"] = True

        self.assert_status("PENDING_APPROVAL")

    def test_29_fault_isolation(self):
        for index in range(1, 101):
            self.add_endpoint(
                address=f"10.20.1.{index}",
                operating_system=(
                    "windows" if index % 2 else "linux"
                ),
            )

        self.observations[0]["sample_timestamp"] = (
            NOW - 99999
        )

        result = self.evaluate()

        self.assertEqual(result["eligible_count"], 99)
        self.assertEqual(result["withheld_count"], 1)

    def test_30_registry_unchanged(self):
        self.add_endpoint()

        original = copy.deepcopy(self.registry)

        self.evaluate()

        self.assertEqual(self.registry, original)

    def test_31_duplicate_registry_identity(self):
        self.add_endpoint()

        self.registry.append(
            copy.deepcopy(self.registry[0])
        )

        with self.assertRaisesRegex(
            IdentityError,
            "Duplicate registry endpoint identifier",
        ):
            self.evaluate()

    def test_32_invalid_registry_scope(self):
        self.add_endpoint()

        self.registry[0]["environment"] = "different"

        with self.assertRaisesRegex(
            IdentityError,
            "Registry organization scope mismatch",
        ):
            self.evaluate()

    def test_33_alternative_organization(self):
        self.organization.update({
            "customer_id": "synthetic-company",
            "environment": "production",
        })

        self.configs["organization.json"][
            "inventory"
        ]["scope_labels"].update(self.organization)

        self.add_endpoint(operating_system="linux")

        self.assert_status("ELIGIBLE")

    def test_34_non_object_observation(self):
        self.observations.append(None)
        self.assert_status("INVALID_OBSERVATION")

    def test_35_stale_collection_sample(self):
        observation = self.add_endpoint()

        observation["collection_timestamp"] = NOW - 200
        observation["collection_sample_timestamp"] = NOW - 180

        self.assert_status("STALE_OBSERVATION")

    def test_36_invalid_timestamp_order(self):
        observation = self.add_endpoint()

        observation["collection_timestamp"] = NOW - 5
        observation["collection_sample_timestamp"] = NOW - 10

        self.assert_status("INVALID_TIMESTAMP_ORDER")

    def test_37_boolean_identity_value(self):
        observation = self.add_endpoint()
        observation["identity_value"] = True

        self.assert_status("INVALID_IDENTITY_VALUE")

    def test_38_additional_os_identifier(self):
        self.configs["enrollment-policy.json"][
            "discovery"
        ]["supported_operating_systems"].append("freebsd")

        self.configs["scan-profiles.json"][
            "profiles"
        ][0]["supported_operating_systems"].append("freebsd")

        self.add_endpoint(operating_system="freebsd")

        self.assert_status("ELIGIBLE")

    def test_39_no_execution_authorization(self):
        self.add_endpoint()

        result = self.evaluate()

        self.assertEqual(result["eligible_count"], 1)

        self.assertFalse(
            result["assessment_execution_authorized"]
        )

        self.assertFalse(result["registry_modified"])

    def test_40_denial_overrides_automatic_mode(self):
        self.add_endpoint(authorization="denied")

        authorization = self.configs[
            "enrollment-policy.json"
        ]["authorization"]

        authorization["mode"] = "automatic"
        authorization["automatic_approval_enabled"] = True

        self.assert_status("DENIED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
