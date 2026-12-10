"""Provisioning journal regression tests using temporary databases."""

import copy
import sqlite3
import sys
import tempfile
import unittest

from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from provisioning_state import (
    ProvisioningStore,
    ProvisioningStateError,
)

from greenbone_reconciliation import (
    validate_bindings,
    ReconciliationError,
)

from state import digest


NOW = 1800000000


class ProvisioningStateTests(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

        self.path = Path(self.directory.name) / "provisioning.db"

        self.scope = {
            "customer_id": "synthetic-organization",
            "environment": "test",
        }

        self.now = NOW

        self.store = ProvisioningStore(
            self.path,
            self.scope,
            create=True,
            clock=lambda: self.now,
        )

        self.addCleanup(self.store.close)

    def target_request(self, index=1):
        address = f"10.70.1.{index}"

        return {
            "endpoint_id": str(uuid4()),
            "endpoint_revision": 1,
            "address": address,
            "profile_digest": "a" * 64,
            "configuration_generation": 1,
            "configuration_revision": "b" * 64,
            "reconciliation_digest": "c" * 64,
            "valid_until": NOW + 60,
            "resource_kind": "target",
            "expected_binding_revision": 0,
            "resource_specification": {
                "hosts": [address],
                "excluded_hosts": [],
                "port_list_id": str(uuid4()),
                "alive_test": "Synthetic alive test",
                "credential_ids": [],
            },
        }

    def reserve(self, request=None):
        if request is None:
            request = self.target_request()

        return self.store.reserve(request)

    def complete_target(self, request=None):
        operation = self.reserve(request)

        self.store.mark_submission_started(
            operation["operation_id"]
        )

        resource_id = str(uuid4())

        self.store.record_verified(
            operation["operation_id"],
            resource_id,
            operation["request"]["resource_specification"],
        )

        return operation["request"], resource_id

    def task_request(self):
        request, target_id = self.complete_target()

        request["resource_kind"] = "task"
        request["expected_binding_revision"] = 1

        request["resource_specification"] = {
            "target_id": target_id,
            "scanner_id": str(uuid4()),
            "scan_configuration_id": str(uuid4()),
            "schedule_id": None,
        }

        return request

    def test_01_empty_store(self):
        self.assertEqual(self.store.bindings(), [])
        self.assertEqual(self.store.unresolved_operations(), [])

    def test_02_reserve_intent(self):
        operation = self.reserve()

        self.assertEqual(
            operation["state"],
            "INTENT_RECORDED",
        )

    def test_03_intent_audit(self):
        operation = self.reserve()

        events = self.store.audit_events(
            operation["operation_id"]
        )

        self.assertEqual(len(events), 1)

        self.assertEqual(
            events[0]["event_type"],
            "INTENT_RECORDED",
        )

    def test_04_duplicate_endpoint_reservation(self):
        request = self.target_request()

        self.reserve(request)

        with self.assertRaises(ProvisioningStateError):
            self.reserve(request)

    def test_05_duplicate_address_reservation(self):
        self.reserve(self.target_request(1))

        with self.assertRaises(ProvisioningStateError):
            self.reserve(self.target_request(1))

    def test_06_independent_endpoint(self):
        self.reserve(self.target_request(1))
        self.reserve(self.target_request(2))

        self.assertEqual(
            len(self.store.unresolved_operations()),
            2,
        )

    def test_07_expired_request(self):
        request = self.target_request()
        request["valid_until"] = NOW

        with self.assertRaises(ProvisioningStateError):
            self.reserve(request)

    def test_08_submission_boundary(self):
        operation = self.reserve()

        result = self.store.mark_submission_started(
            operation["operation_id"]
        )

        self.assertEqual(
            result["state"],
            "SUBMISSION_STARTED",
        )

    def test_09_duplicate_submission_boundary(self):
        operation = self.reserve()
        operation_id = operation["operation_id"]

        self.store.mark_submission_started(operation_id)

        with self.assertRaises(ProvisioningStateError):
            self.store.mark_submission_started(operation_id)

    def test_10_abort_before_submission(self):
        operation = self.reserve()

        result = self.store.abort_before_submission(
            operation["operation_id"],
            "Synthetic authorization change",
        )

        self.assertEqual(
            result["state"],
            "ABORTED_BEFORE_SUBMISSION",
        )

        self.assertEqual(
            self.store.unresolved_operations(),
            [],
        )

    def test_11_abort_after_submission_rejected(self):
        operation = self.reserve()
        operation_id = operation["operation_id"]

        self.store.mark_submission_started(operation_id)

        with self.assertRaises(ProvisioningStateError):
            self.store.abort_before_submission(
                operation_id,
                "Invalid abort",
            )

    def test_12_uncertain_outcome(self):
        operation = self.reserve()
        operation_id = operation["operation_id"]

        self.store.mark_submission_started(operation_id)

        result = self.store.mark_uncertain(
            operation_id,
            "Synthetic connection loss",
        )

        self.assertEqual(
            result["state"],
            "OUTCOME_UNCERTAIN",
        )

    def test_13_uncertain_retry_rejected(self):
        operation = self.reserve()
        operation_id = operation["operation_id"]

        self.store.mark_submission_started(operation_id)

        self.store.mark_uncertain(
            operation_id,
            "Synthetic response loss",
        )

        with self.assertRaises(ProvisioningStateError):
            self.reserve(operation["request"])

    def test_14_verified_target_binding(self):
        request, resource_id = self.complete_target()

        binding = self.store.bindings()[0]

        self.assertEqual(
            binding["endpoint_id"],
            request["endpoint_id"],
        )

        self.assertEqual(binding["target_id"], resource_id)
        self.assertIsNone(binding["task_id"])
        self.assertEqual(binding["revision"], 1)

    def test_15_duplicate_target_creation_rejected(self):
        request, _ = self.complete_target()

        with self.assertRaises(ProvisioningStateError):
            self.reserve(request)

    def test_16_verified_task_binding(self):
        request = self.task_request()

        operation = self.reserve(request)
        operation_id = operation["operation_id"]

        self.store.mark_submission_started(operation_id)

        task_id = str(uuid4())

        self.store.record_verified(
            operation_id,
            task_id,
            request["resource_specification"],
        )

        binding = self.store.bindings()[0]

        self.assertEqual(binding["task_id"], task_id)
        self.assertEqual(binding["revision"], 2)

    def test_17_task_without_target_rejected(self):
        request = self.task_request()

        request["endpoint_id"] = str(uuid4())

        with self.assertRaises(ProvisioningStateError):
            self.reserve(request)

    def test_18_stale_binding_revision(self):
        request = self.task_request()

        request["expected_binding_revision"] = 2

        with self.assertRaises(ProvisioningStateError):
            self.reserve(request)

    def test_19_endpoint_revision_mismatch(self):
        request = self.task_request()

        request["endpoint_revision"] = 2

        with self.assertRaises(ProvisioningStateError):
            self.reserve(request)

    def test_20_profile_digest_mismatch(self):
        request = self.task_request()

        request["profile_digest"] = "d" * 64

        with self.assertRaises(ProvisioningStateError):
            self.reserve(request)

    def test_21_task_target_mismatch(self):
        request = self.task_request()

        request["resource_specification"]["target_id"] = str(uuid4())

        with self.assertRaises(ProvisioningStateError):
            self.reserve(request)

    def test_22_native_schedule_rejected(self):
        request = self.task_request()

        request["resource_specification"]["schedule_id"] = str(uuid4())

        with self.assertRaises(ProvisioningStateError):
            self.reserve(request)

    def test_23_broad_target_scope_rejected(self):
        request = self.target_request()

        request["resource_specification"]["hosts"] = [
            "10.70.0.0/16"
        ]

        with self.assertRaises(ProvisioningStateError):
            self.reserve(request)

    def test_24_target_credentials_rejected(self):
        request = self.target_request()

        request["resource_specification"]["credential_ids"] = [
            str(uuid4())
        ]

        with self.assertRaises(ProvisioningStateError):
            self.reserve(request)

    def test_25_verified_specification_mismatch(self):
        operation = self.reserve()
        operation_id = operation["operation_id"]

        self.store.mark_submission_started(operation_id)

        specification = copy.deepcopy(
            operation["request"]["resource_specification"]
        )

        specification["alive_test"] = "Different configuration"

        with self.assertRaises(ProvisioningStateError):
            self.store.record_verified(
                operation_id,
                str(uuid4()),
                specification,
            )

        self.assertEqual(self.store.bindings(), [])

    def test_26_duplicate_resource_ownership(self):
        _, resource_id = self.complete_target(
            self.target_request(1)
        )

        operation = self.reserve(self.target_request(2))
        operation_id = operation["operation_id"]

        self.store.mark_submission_started(operation_id)

        with self.assertRaises(sqlite3.IntegrityError):
            self.store.record_verified(
                operation_id,
                resource_id,
                operation["request"]["resource_specification"],
            )

        self.assertEqual(len(self.store.bindings()), 1)

    def test_27_persistence_after_reopen(self):
        self.complete_target()

        before = self.store.bindings()

        self.store.close()

        reopened = ProvisioningStore(
            self.path,
            self.scope,
            clock=lambda: self.now,
        )

        self.addCleanup(reopened.close)

        self.assertEqual(reopened.bindings(), before)

    def test_28_interrupted_submission_persists(self):
        operation = self.reserve()
        operation_id = operation["operation_id"]

        self.store.mark_submission_started(operation_id)

        self.store.close()

        reopened = ProvisioningStore(
            self.path,
            self.scope,
            clock=lambda: self.now,
        )

        self.addCleanup(reopened.close)

        self.assertEqual(
            reopened.operation(operation_id)["state"],
            "SUBMISSION_STARTED",
        )

        with self.assertRaises(ProvisioningStateError):
            reopened.reserve(operation["request"])

    def test_29_wrong_organization_rejected(self):
        with self.assertRaises(ProvisioningStateError):
            ProvisioningStore(
                self.path,
                {
                    "customer_id": "different-organization",
                    "environment": "test",
                },
            )

    def test_30_existing_store_not_overwritten(self):
        with self.assertRaises(FileExistsError):
            ProvisioningStore(
                self.path,
                self.scope,
                create=True,
            )

    def test_31_missing_store_not_recreated(self):
        missing = self.path.parent / "missing.db"

        with self.assertRaises(ProvisioningStateError):
            ProvisioningStore(missing, self.scope)

        self.assertFalse(missing.exists())

    def test_32_intent_audit_failure_rolls_back(self):
        self.store.connection.execute("""
            CREATE TRIGGER reject_audit
            BEFORE INSERT ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'Synthetic audit failure');
            END
        """)

        with self.assertRaises(sqlite3.IntegrityError):
            self.reserve()

        self.assertEqual(
            self.store.unresolved_operations(),
            [],
        )

    def test_33_binding_audit_failure_rolls_back(self):
        operation = self.reserve()
        operation_id = operation["operation_id"]

        self.store.mark_submission_started(operation_id)

        self.store.connection.execute("""
            CREATE TRIGGER reject_verified_audit
            BEFORE INSERT ON audit_events
            WHEN NEW.event_type = 'VERIFIED'
            BEGIN
                SELECT RAISE(ABORT, 'Synthetic audit failure');
            END
        """)

        with self.assertRaises(sqlite3.IntegrityError):
            self.store.record_verified(
                operation_id,
                str(uuid4()),
                operation["request"]["resource_specification"],
            )

        self.assertEqual(self.store.bindings(), [])

        self.assertEqual(
            self.store.operation(operation_id)["state"],
            "SUBMISSION_STARTED",
        )

    def test_34_request_tampering_rejected(self):
        operation = self.reserve()

        self.store.connection.execute(
            """
            UPDATE operations
            SET request_digest = ?
            WHERE operation_id = ?
            """,
            ("d" * 64, operation["operation_id"]),
        )

        with self.assertRaises(ProvisioningStateError):
            self.store.operation(operation["operation_id"])

    def test_35_independent_connection_conflict(self):
        request = self.target_request()

        self.reserve(request)

        other = ProvisioningStore(
            self.path,
            self.scope,
            clock=lambda: self.now,
        )

        self.addCleanup(other.close)

        with self.assertRaises(ProvisioningStateError):
            other.reserve(request)

    def test_36_expiration_before_submission(self):
        operation = self.reserve()

        self.now = NOW + 60

        with self.assertRaises(ProvisioningStateError):
            self.store.mark_submission_started(
                operation["operation_id"]
            )

    def test_37_completion_after_expiration_preserved(self):
        operation = self.reserve()
        operation_id = operation["operation_id"]

        self.store.mark_submission_started(operation_id)

        self.now = NOW + 100

        self.store.record_verified(
            operation_id,
            str(uuid4()),
            operation["request"]["resource_specification"],
        )

        self.assertEqual(len(self.store.bindings()), 1)

    def test_38_partial_completion_preserved(self):
        request = self.task_request()

        operation = self.reserve(request)
        operation_id = operation["operation_id"]

        self.store.mark_submission_started(operation_id)

        self.store.mark_uncertain(
            operation_id,
            "Synthetic task response loss",
        )

        binding = self.store.bindings()[0]

        self.assertIsNone(binding["task_id"])
        self.assertEqual(binding["revision"], 1)

    def test_39_reconciliation_binding_compatibility(self):
        self.complete_target()

        result = validate_bindings(
            self.store.bindings()
        )

        self.assertEqual(len(result), 1)

    def test_40_no_operational_authorization(self):
        summary = self.store.summary()

        self.assertIs(
            summary["external_mutations_performed"],
            False,
        )

        self.assertIs(
            summary["provisioning_authorized"],
            False,
        )

        self.assertIs(
            summary["assessment_execution_authorized"],
            False,
        )

    def test_41_hundred_independent_endpoints(self):
        for index in range(1, 101):
            self.complete_target(
                self.target_request(index)
            )

        self.assertEqual(
            len(self.store.bindings()),
            100,
        )

    def test_42_uncertain_completion_rejected(self):
        operation = self.reserve()
        operation_id = operation["operation_id"]

        self.store.mark_submission_started(operation_id)

        self.store.mark_uncertain(
            operation_id,
            "Synthetic uncertain response",
        )

        with self.assertRaises(ProvisioningStateError):
            self.store.record_verified(
                operation_id,
                str(uuid4()),
                operation["request"]["resource_specification"],
            )

    def test_43_boolean_revision_rejected(self):
        request = self.target_request()
        request["endpoint_revision"] = True

        with self.assertRaises(ProvisioningStateError):
            self.reserve(request)

    def test_44_request_digest_binding(self):
        request = self.target_request()
        operation = self.reserve(request)

        self.assertEqual(
            operation["request_digest"],
            digest(request),
        )

    def test_45_unknown_schema_rejected(self):
        self.store.connection.execute("""
            UPDATE metadata
            SET value = '999'
            WHERE key = 'schema_version'
        """)

        with self.assertRaises(ProvisioningStateError):
            ProvisioningStore(
                self.path,
                self.scope,
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
