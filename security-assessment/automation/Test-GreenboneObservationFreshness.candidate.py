import unittest
from datetime import datetime, timezone

from create_greenbone_targets import (
    validate_observation_freshness,
)


class ObservationIntegrityTests(unittest.TestCase):

    def setUp(self):
        self.now = datetime.now(timezone.utc).timestamp()

        self.endpoint = {
            "Hostname": "Synthetic-Test-Endpoint",
            "IP": "192.0.2.10",
            "OS": "windows",
            "IdentityValue": "1",
            "SampleTimestamp": str(self.now - 15),
            "CollectionTimestamp": str(self.now - 60),
            "CollectionSampleTimestamp": str(self.now - 15),
            "SampleAgeSeconds": "15",
            "CollectionAgeSeconds": "60",
            "CollectionSampleAgeSeconds": "15",
        }

    def assert_rejected(self, field, value, message):
        endpoint = dict(self.endpoint)
        endpoint[field] = value

        with self.assertRaisesRegex(RuntimeError, message):
            validate_observation_freshness([endpoint])

    def test_valid_observation(self):
        validate_observation_freshness([self.endpoint])

    def test_multiple_valid_endpoints(self):
        second = dict(self.endpoint)
        second["Hostname"] = "Synthetic-Second-Endpoint"
        second["IP"] = "192.0.2.11"

        validate_observation_freshness(
            [self.endpoint, second]
        )

    def test_empty_inventory(self):
        with self.assertRaisesRegex(
            RuntimeError, "inventory is empty"
        ):
            validate_observation_freshness([])

    def test_invalid_identity_values(self):
        for value in ["0", "2", "-1", "0.5"]:
            with self.subTest(value=value):
                self.assert_rejected(
                    "IdentityValue",
                    value,
                    "Invalid endpoint identity value",
                )

    def test_missing_required_fields(self):
        for field in [
            "IdentityValue",
            "SampleTimestamp",
            "CollectionTimestamp",
            "CollectionSampleTimestamp",
        ]:
            with self.subTest(field=field):
                endpoint = dict(self.endpoint)
                del endpoint[field]

                with self.assertRaisesRegex(
                    RuntimeError, "Missing or invalid"
                ):
                    validate_observation_freshness([endpoint])

    def test_malformed_numeric_values(self):
        for field in [
            "IdentityValue",
            "SampleTimestamp",
            "CollectionTimestamp",
            "CollectionSampleTimestamp",
        ]:
            for value in ["invalid", "", None]:
                with self.subTest(field=field, value=value):
                    self.assert_rejected(
                        field, value, "Missing or invalid"
                    )

    def test_nonfinite_numeric_values(self):
        for field in [
            "IdentityValue",
            "SampleTimestamp",
            "CollectionTimestamp",
            "CollectionSampleTimestamp",
        ]:
            for value in ["nan", "inf", "-inf"]:
                with self.subTest(field=field, value=value):
                    self.assert_rejected(
                        field, value, "Invalid"
                    )

    def test_nonpositive_timestamps(self):
        for field in [
            "SampleTimestamp",
            "CollectionTimestamp",
            "CollectionSampleTimestamp",
        ]:
            for value in ["0", "-1"]:
                with self.subTest(field=field, value=value):
                    self.assert_rejected(
                        field, value, "Invalid"
                    )

    def test_future_timestamps(self):
        for field in [
            "SampleTimestamp",
            "CollectionTimestamp",
            "CollectionSampleTimestamp",
        ]:
            with self.subTest(field=field):
                self.assert_rejected(
                    field,
                    str(self.now + 60),
                    "Future",
                )

    def test_stale_identity_sample(self):
        self.assert_rejected(
            "SampleTimestamp",
            str(self.now - 121),
            "Stale endpoint sample",
        )

    def test_stale_endpoint_collection(self):
        self.assert_rejected(
            "CollectionTimestamp",
            str(self.now - 601),
            "Stale endpoint collection",
        )

    def test_stale_collection_sample(self):
        self.assert_rejected(
            "CollectionSampleTimestamp",
            str(self.now - 121),
            "Stale collection sample",
        )

    def test_all_timestamps_stale(self):
        endpoint = dict(self.endpoint)

        endpoint["SampleTimestamp"] = str(self.now - 121)
        endpoint["CollectionTimestamp"] = str(self.now - 601)
        endpoint["CollectionSampleTimestamp"] = str(
            self.now - 121
        )

        with self.assertRaisesRegex(RuntimeError, "Stale"):
            validate_observation_freshness([endpoint])

    def test_mixed_valid_and_invalid_endpoints(self):
        invalid_fields = {
            "IdentityValue": "0",
            "SampleTimestamp": str(self.now - 121),
            "CollectionTimestamp": str(self.now - 601),
            "CollectionSampleTimestamp": str(self.now - 121),
        }

        for field, value in invalid_fields.items():
            with self.subTest(field=field):
                second = dict(self.endpoint)
                second["Hostname"] = "Synthetic-Invalid-Endpoint"
                second[field] = value

                with self.assertRaises(RuntimeError):
                    validate_observation_freshness(
                        [self.endpoint, second]
                    )

    def test_misleading_fresh_age_fields(self):
        cases = [
            ("SampleTimestamp", "SampleAgeSeconds", 121),
            ("CollectionTimestamp", "CollectionAgeSeconds", 601),
            (
                "CollectionSampleTimestamp",
                "CollectionSampleAgeSeconds",
                121,
            ),
        ]

        for timestamp_field, age_field, age in cases:
            with self.subTest(field=timestamp_field):
                endpoint = dict(self.endpoint)

                endpoint[timestamp_field] = str(self.now - age)
                endpoint[age_field] = "0"

                with self.assertRaisesRegex(
                    RuntimeError, "Stale"
                ):
                    validate_observation_freshness([endpoint])

    def test_reported_ages_are_informational(self):
        endpoint = dict(self.endpoint)

        endpoint["SampleAgeSeconds"] = "99999"
        endpoint["CollectionAgeSeconds"] = "99999"
        endpoint["CollectionSampleAgeSeconds"] = "99999"

        validate_observation_freshness([endpoint])

    def test_missing_reported_ages(self):
        endpoint = dict(self.endpoint)

        del endpoint["SampleAgeSeconds"]
        del endpoint["CollectionAgeSeconds"]
        del endpoint["CollectionSampleAgeSeconds"]

        validate_observation_freshness([endpoint])

    def test_observations_near_allowed_limits(self):
        endpoint = dict(self.endpoint)

        endpoint["SampleTimestamp"] = str(self.now - 115)
        endpoint["CollectionTimestamp"] = str(self.now - 595)
        endpoint["CollectionSampleTimestamp"] = str(
            self.now - 115
        )

        validate_observation_freshness([endpoint])


if __name__ == "__main__":
    unittest.main(verbosity=2)