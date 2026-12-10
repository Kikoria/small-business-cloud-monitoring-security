"""Configuration regression tests."""

import copy
import sys
import unittest

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(0, str(ROOT / "src"))

from configuration import (
    ConfigurationError,
    load_configuration,
    validate_configuration,
    strict_json_pairs,
    reject_constant,
)


class ConfigurationTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.baseline, _, cls.revision = load_configuration(
            ROOT / "config"
        )

    def setUp(self):
        self.config = copy.deepcopy(self.baseline)

        self.deployment = self.config["deployment.json"]
        self.organization = self.config["organization.json"]
        self.enrollment = self.config["enrollment-policy.json"]
        self.assessment = self.config["assessment-policy.json"]
        self.profiles = self.config["scan-profiles.json"]

    def validate(self, operational=False):
        validate_configuration(
            self.config,
            operational=operational,
        )

    def reject(self, message):
        with self.assertRaisesRegex(
            ConfigurationError,
            message,
        ):
            self.validate()

    # Valid configurations

    def test_01_existing_configuration(self):
        self.validate()

    def test_02_alternative_organization(self):
        values = {
            "customer_id": "synthetic-enterprise",
            "environment": "production",
        }

        self.organization["organization"].update(values)

        self.organization["inventory"]["scope_labels"].update(
            values
        )

        self.validate()

    def test_03_alternative_networks(self):
        self.enrollment["networks"]["approved"] = [
            "10.10.0.0/16",
            "10.20.0.0/16",
            "172.16.10.0/24",
        ]

        self.validate()

    def test_04_linux_installation_directory(self):
        self.deployment["runtime"][
            "compose_project_directory"
        ] = "/opt/enterprise-monitoring"

        self.validate()

    def test_05_alternative_windows_directory(self):
        self.deployment["runtime"][
            "compose_project_directory"
        ] = r"D:\Enterprise\Monitoring"

        self.validate()

    def test_06_alternative_secret_provider_reference(self):
        self.deployment["grafana"]["authentication"] = {
            "provider": "enterprise_secret_provider",
            "reference": "monitoring/grafana/inventory",
        }

        self.validate()

    def test_07_windows_only(self):
        self.enrollment["discovery"][
            "supported_operating_systems"
        ] = ["windows"]

        self.profiles["profiles"][0][
            "supported_operating_systems"
        ] = ["windows"]

        self.validate()

    def test_08_linux_only(self):
        self.enrollment["discovery"][
            "supported_operating_systems"
        ] = ["linux"]

        self.profiles["profiles"][0][
            "supported_operating_systems"
        ] = ["linux"]

        self.validate()

    def test_09_additional_operating_system(self):
        self.enrollment["discovery"][
            "supported_operating_systems"
        ].append("freebsd")

        self.profiles["profiles"][0][
            "supported_operating_systems"
        ].append("freebsd")

        self.validate()

    def test_10_multiple_scan_profiles(self):
        profile = copy.deepcopy(
            self.profiles["profiles"][0]
        )

        profile["profile_id"] = "linux-specific-profile"

        profile["supported_operating_systems"] = [
            "linux"
        ]

        self.profiles["profiles"].append(profile)

        self.assessment["profile_selection"][
            "operating_system_overrides"
        ]["linux"] = profile["profile_id"]

        self.validate()

    def test_11_automatic_approval(self):
        authorization = self.enrollment["authorization"]

        authorization["mode"] = "automatic"
        authorization["automatic_approval_enabled"] = True

        self.validate()

    def test_12_discovery_only(self):
        self.enrollment["authorization"][
            "mode"
        ] = "discovery_only"

        self.validate()

    def test_13_alternative_concurrency(self):
        self.assessment["concurrency"][
            "max_active_assessments"
        ] = 20

        self.validate()

    def test_14_alternative_schedule(self):
        self.assessment["scheduling"]["timezone"] = (
            "Europe/London"
        )

        self.assessment["scheduling"]["start_time"] = (
            "04:30"
        )

        self.validate()

    def test_15_valid_operational_fields(self):
        self.deployment["grafana"]["query_url"] = (
            "https://metrics.example.invalid/api/v1/query"
        )

        self.validate(operational=True)

    def test_16_live_policy_structure(self):
        self.assessment["execution"]["enabled"] = True
        self.assessment["execution"]["mode"] = "live"

        self.assessment["scheduling"]["enabled"] = True

        self.validate()

    # Invalid configurations

    def test_17_unknown_property(self):
        self.deployment["unexpected_property"] = True

        self.reject("unknown=")

    def test_18_missing_property(self):
        del self.deployment["logging"]

        self.reject("missing=")

    def test_19_invalid_schema_version(self):
        self.deployment["schema_version"] = 99

        self.reject("invalid schema version")

    def test_20_boolean_schema_version(self):
        self.deployment["schema_version"] = True

        self.reject("invalid schema version")

    def test_21_organization_scope_mismatch(self):
        self.organization["inventory"]["scope_labels"][
            "customer_id"
        ] = "different-organization"

        self.reject("Inventory scope mismatch")

    def test_22_invalid_network(self):
        self.enrollment["networks"]["approved"] = [
            "not-a-network"
        ]

        self.reject("Invalid approved network")

    def test_23_unrestricted_network(self):
        self.enrollment["networks"]["approved"] = [
            "0.0.0.0/0"
        ]

        self.reject("Unrestricted network scope")

    def test_24_duplicate_network(self):
        networks = self.enrollment["networks"]["approved"]

        networks.append(networks[0])

        self.reject("duplicate values")

    def test_25_invalid_freshness(self):
        self.enrollment["freshness"][
            "max_sample_age_seconds"
        ] = 999999

        self.reject("Inconsistent freshness thresholds")

    def test_26_automatic_approval_mismatch(self):
        self.enrollment["authorization"][
            "automatic_approval_enabled"
        ] = True

        self.reject("Automatic approval mode mismatch")

    def test_27_unsafe_default_authorization(self):
        self.enrollment["authorization"][
            "default_scan_authorized"
        ] = True

        self.reject("Unvalidated endpoints")

    def test_28_disabled_network_authorization(self):
        self.enrollment["authorization"][
            "require_approved_network"
        ] = False

        self.reject("Authorization safeguard required")

    def test_29_disabled_stable_identity(self):
        self.enrollment["identity"][
            "require_stable_endpoint_id"
        ] = False

        self.reject("Identity safeguard required")

    def test_30_live_mode_mismatch(self):
        self.assessment["execution"]["mode"] = "live"

        self.reject("Execution mode and enablement disagree")

    def test_31_disabled_fresh_enrollment(self):
        self.assessment["execution"][
            "require_fresh_enrollment"
        ] = False

        self.reject("Execution safeguard required")

    def test_32_uncertain_submission_retry(self):
        self.assessment["execution"][
            "retry_uncertain_submission"
        ] = True

        self.reject("Uncertain submissions")

    def test_33_automatic_deletion(self):
        self.assessment["provisioning"][
            "automatic_deletion"
        ] = True

        self.reject("Automatic resource deletion")

    def test_34_disabled_provisioning_mutation(self):
        self.assessment["provisioning"][
            "automatic_targets"
        ] = True

        self.reject("Disabled provisioning")

    def test_35_invalid_concurrency(self):
        self.assessment["concurrency"][
            "max_active_assessments"
        ] = 0

        self.reject("expected integer")

    def test_36_boolean_concurrency(self):
        self.assessment["concurrency"][
            "max_active_assessments"
        ] = True

        self.reject("expected integer")

    def test_37_excessive_endpoint_concurrency(self):
        self.assessment["concurrency"][
            "max_active_assessments_per_endpoint"
        ] = 2

        self.reject("Per-endpoint concurrency")

    def test_38_disabled_global_visibility(self):
        self.assessment["inventory"][
            "require_global_visibility"
        ] = False

        self.reject("Global inventory visibility")

    def test_39_invalid_schedule_time(self):
        self.assessment["scheduling"][
            "start_time"
        ] = "25:00"

        self.reject("Invalid schedule time")

    def test_40_invalid_timezone(self):
        self.assessment["scheduling"][
            "timezone"
        ] = "Invalid/Timezone"

        self.reject("Time zone is invalid")

    def test_41_schedule_without_live_execution(self):
        self.assessment["scheduling"]["enabled"] = True

        self.reject("Scheduling requires live execution")

    def test_42_missing_profile(self):
        self.assessment["profile_selection"][
            "default_profile"
        ] = "missing-profile"

        self.reject("Default scan profile")

    def test_43_duplicate_profile(self):
        self.profiles["profiles"].append(
            copy.deepcopy(self.profiles["profiles"][0])
        )

        self.reject("Duplicate scan profile")

    def test_44_incompatible_profile(self):
        self.profiles["profiles"][0][
            "supported_operating_systems"
        ] = ["windows"]

        self.reject("No applicable enabled profile")

    def test_45_native_schedule(self):
        self.profiles["profiles"][0][
            "native_schedule_enabled"
        ] = True

        self.reject("Native scheduling conflicts")

    def test_46_unsupported_authenticated_scan(self):
        self.profiles["profiles"][0][
            "authentication"
        ]["enabled"] = True

        self.reject("Authenticated scanning is not implemented")

    def test_47_path_traversal(self):
        self.deployment["paths"]["state"] = "../state"

        self.reject("expected safe relative path")

    def test_48_insecure_grafana_url(self):
        self.deployment["grafana"]["query_url"] = (
            "http://metrics.example.invalid"
        )

        self.reject("Grafana query URL must be HTTPS")

    def test_49_credentials_in_url(self):
        self.deployment["grafana"]["query_url"] = (
            "https://synthetic:placeholder@example.invalid"
        )

        self.reject("Grafana query URL must be HTTPS")

    def test_50_missing_operational_url(self):
        self.deployment["grafana"]["query_url"] = None

        with self.assertRaisesRegex(
            ConfigurationError,
            "Grafana query URL is required",
        ):
            self.validate(operational=True)

    def test_51_duplicate_json_properties(self):
        with self.assertRaisesRegex(
            ConfigurationError,
            "Duplicate JSON property",
        ):
            strict_json_pairs([
                ("enabled", True),
                ("enabled", False),
            ])

    def test_52_invalid_json_constant(self):
        with self.assertRaisesRegex(
            ConfigurationError,
            "Invalid JSON constant",
        ):
            reject_constant("NaN")

    def test_53_configuration_revision_unchanged(self):
        _, _, revision = load_configuration(
            ROOT / "config"
        )

        self.assertEqual(revision, self.revision)


if __name__ == "__main__":
    unittest.main(verbosity=2)
