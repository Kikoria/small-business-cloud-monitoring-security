"""Persistent state storage regression tests."""

import copy
import sqlite3
import sys
import tempfile
import unittest

from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(0, str(ROOT / "src"))

from configuration import load_configuration
from identity import evaluate_inventory
from state import (
    SQLiteStateStore,
    StateError,
    RevisionConflict,
)


class StateTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.baseline, _, _ = load_configuration(
            ROOT / "config"
        )

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.path = Path(self.temp.name) / "state.sqlite3"

        self.configs = copy.deepcopy(self.baseline)

        self.organization = self.configs[
            "organization.json"
        ]["organization"]

        self.store = SQLiteStateStore(
            self.path,
            self.organization,
            create=True,
        )

        self.addCleanup(self.store.close)

    def record(self, address="10.20.1.10", os="windows"):
        return {
            "endpoint_id": str(uuid4()),
            **self.organization,
            "approved_address": address,
            "operating_system": os,
            "identity_verified": False,
            "authorization": "pending",
        }

    def register(self, record=None):
        if record is None:
            record = self.record()

        return self.store.register_endpoint(
            record,
            "synthetic-test-operator",
            "Synthetic registration test",
        )

    def update(self, record, revision):
        return self.store.update_pending_endpoint(
            record,
            revision,
            "synthetic-test-operator",
            "Synthetic update test",
        )

    def test_01_empty_registry(self):
        self.assertEqual(self.store.list_registry(), [])

    def test_02_register_endpoint(self):
        record = self.record()
        current = self.register(record)

        self.assertEqual(current["revision"], 1)
        self.assertEqual(current["authorization"], "pending")
        self.assertFalse(current["identity_verified"])

        self.assertEqual(
            self.store.list_registry(),
            [record],
        )

    def test_03_persistence_after_reopen(self):
        current = self.register()

        self.store.close()

        with SQLiteStateStore(
            self.path,
            self.organization,
        ) as reopened:
            self.assertEqual(
                reopened.get_endpoint(
                    current["endpoint_id"]
                ),
                current,
            )

    def test_04_duplicate_registration(self):
        record = self.record()
        self.register(record)

        with self.assertRaisesRegex(
            StateError,
            "already registered",
        ):
            self.register(record)

        self.assertEqual(
            len(self.store.list_registry()), 1
        )

    def test_05_approved_registration_rejected(self):
        record = self.record()
        record["authorization"] = "approved"

        with self.assertRaisesRegex(
            StateError,
            "pending and unverified",
        ):
            self.register(record)

    def test_06_verified_registration_rejected(self):
        record = self.record()
        record["identity_verified"] = True

        with self.assertRaisesRegex(
            StateError,
            "pending and unverified",
        ):
            self.register(record)

    def test_07_registration_audit(self):
        current = self.register()

        events = self.store.list_events(
            current["endpoint_id"]
        )

        self.assertEqual(len(events), 1)
        self.assertEqual(
            events[0]["event_type"],
            "registered",
        )
        self.assertIsNone(
            events[0]["previous_record"]
        )
        self.assertEqual(
            events[0]["current_record"],
            current,
        )

    def test_08_pending_record_update(self):
        record = self.record()
        self.register(record)

        record["approved_address"] = "10.20.1.50"

        current = self.update(record, 1)

        self.assertEqual(current["revision"], 2)
        self.assertEqual(
            current["approved_address"],
            "10.20.1.50",
        )

    def test_09_update_audit(self):
        record = self.record()
        previous = self.register(record)

        record["operating_system"] = "linux"
        current = self.update(record, 1)

        events = self.store.list_events(
            record["endpoint_id"]
        )

        self.assertEqual(len(events), 2)
        self.assertEqual(
            events[1]["previous_record"],
            previous,
        )
        self.assertEqual(
            events[1]["current_record"],
            current,
        )

    def test_10_stale_revision(self):
        record = self.record()
        self.register(record)

        record["approved_address"] = "10.20.1.50"
        self.update(record, 1)

        record["approved_address"] = "10.20.1.60"

        with self.assertRaises(RevisionConflict):
            self.update(record, 1)

        self.assertEqual(
            len(self.store.list_events(
                record["endpoint_id"]
            )),
            2,
        )

    def test_11_idempotent_pending_update(self):
        record = self.record()
        previous = self.register(record)

        current = self.update(record, 1)

        self.assertEqual(previous, current)

        self.assertEqual(
            len(self.store.list_events(
                record["endpoint_id"]
            )),
            1,
        )

    def test_12_boolean_revision_rejected(self):
        record = self.record()
        self.register(record)

        with self.assertRaisesRegex(
            StateError,
            "Invalid expected revision",
        ):
            self.update(record, True)

    def test_13_untrusted_approval_rejected(self):
        record = self.record()
        self.register(record)

        record["authorization"] = "approved"

        with self.assertRaisesRegex(
            StateError,
            "Trusted authorization transition",
        ):
            self.update(record, 1)

    def test_14_untrusted_verification_rejected(self):
        record = self.record()
        self.register(record)

        record["identity_verified"] = True

        with self.assertRaisesRegex(
            StateError,
            "Trusted authorization transition",
        ):
            self.update(record, 1)

    def test_15_missing_actor(self):
        with self.assertRaisesRegex(
            StateError,
            "Actor attribution",
        ):
            self.store.register_endpoint(
                self.record(),
                "",
                "Test reason",
            )

    def test_16_missing_reason(self):
        with self.assertRaisesRegex(
            StateError,
            "Change reason",
        ):
            self.store.register_endpoint(
                self.record(),
                "synthetic-operator",
                "",
            )

    def test_17_wrong_database_organization(self):
        with self.assertRaisesRegex(
            StateError,
            "organization scope mismatch",
        ):
            SQLiteStateStore(
                self.path,
                {
                    "customer_id": "another-company",
                    "environment": "production",
                },
            )

    def test_18_existing_database_not_overwritten(self):
        with self.assertRaisesRegex(
            StateError,
            "already exists",
        ):
            SQLiteStateStore(
                self.path,
                self.organization,
                create=True,
            )

    def test_19_missing_database_not_recreated(self):
        missing = self.path.parent / "missing.sqlite3"

        with self.assertRaisesRegex(
            StateError,
            "does not exist",
        ):
            SQLiteStateStore(
                missing,
                self.organization,
            )

        self.assertFalse(missing.exists())

    def test_20_unknown_schema_version(self):
        self.store.db.execute(
            "PRAGMA user_version = 99"
        )

        self.store.close()

        with self.assertRaisesRegex(
            StateError,
            "Unsupported state schema version",
        ):
            SQLiteStateStore(
                self.path,
                self.organization,
            )

    def test_21_configuration_snapshot(self):
        revision = self.store.record_configuration(
            self.configs
        )

        self.assertEqual(len(revision), 64)

        self.assertEqual(
            self.store.get_configuration(revision),
            self.configs,
        )

    def test_22_configuration_idempotency(self):
        first = self.store.record_configuration(
            self.configs
        )

        second = self.store.record_configuration(
            self.configs
        )

        self.assertEqual(first, second)

        count = self.store.db.execute(
            "SELECT COUNT(*) FROM configuration_revisions"
        ).fetchone()[0]

        self.assertEqual(count, 1)

    def test_23_configuration_revision_history(self):
        first = self.store.record_configuration(
            self.configs
        )

        revised = copy.deepcopy(self.configs)

        revised["assessment-policy.json"][
            "concurrency"
        ]["max_active_assessments"] = 20

        second = self.store.record_configuration(
            revised
        )

        self.assertNotEqual(first, second)

        self.assertEqual(
            self.store.get_configuration(first),
            self.configs,
        )

        self.assertEqual(
            self.store.get_configuration(second),
            revised,
        )

    def test_24_configuration_tampering(self):
        revision = self.store.record_configuration(
            self.configs
        )

        self.store.db.execute(
            """
            UPDATE configuration_revisions
            SET document = ?
            WHERE revision = ?
            """,
            ("{}", revision),
        )

        with self.assertRaisesRegex(
            StateError,
            "integrity failure",
        ):
            self.store.get_configuration(revision)

    def test_25_registration_audit_failure_rollback(self):
        record = self.record()

        self.store.db.execute("""
            CREATE TRIGGER reject_audit
            BEFORE INSERT ON authorization_events
            BEGIN
                SELECT RAISE(ABORT, 'synthetic failure');
            END
        """)

        with self.assertRaises(sqlite3.IntegrityError):
            self.register(record)

        self.assertEqual(
            self.store.list_registry(), []
        )

    def test_26_update_audit_failure_rollback(self):
        record = self.record()
        previous = self.register(record)

        self.store.db.execute("""
            CREATE TRIGGER reject_audit
            BEFORE INSERT ON authorization_events
            BEGIN
                SELECT RAISE(ABORT, 'synthetic failure');
            END
        """)

        record["approved_address"] = "10.20.1.50"

        with self.assertRaises(sqlite3.IntegrityError):
            self.update(record, 1)

        self.assertEqual(
            self.store.get_endpoint(
                record["endpoint_id"]
            ),
            previous,
        )

        self.assertEqual(
            len(self.store.list_events(
                record["endpoint_id"]
            )),
            1,
        )

    def test_27_independent_connection_revision_conflict(self):
        record = self.record()
        self.register(record)

        with SQLiteStateStore(
            self.path,
            self.organization,
        ) as second:

            previous = second.get_endpoint(
                record["endpoint_id"]
            )

            record["approved_address"] = "10.20.1.50"

            self.update(record, 1)

            with self.assertRaises(RevisionConflict):
                second.update_pending_endpoint(
                    record,
                    previous["revision"],
                    "synthetic-operator",
                    "Stale revision test",
                )

    def test_28_mixed_os_registry_100_endpoints(self):
        for index in range(1, 101):
            self.register(
                self.record(
                    address=f"10.20.1.{index}",
                    os=(
                        "windows"
                        if index % 2
                        else "linux"
                    ),
                )
            )

        records = self.store.list_registry()

        self.assertEqual(len(records), 100)

        self.assertEqual(
            sum(
                record["operating_system"] == "windows"
                for record in records
            ),
            50,
        )

        self.assertTrue(
            all(
                record["authorization"] == "pending"
                and not record["identity_verified"]
                for record in records
            )
        )

    def test_29_identity_engine_integration(self):
        self.configs["enrollment-policy.json"][
            "networks"
        ]["approved"] = ["10.20.0.0/16"]

        observations = []
        now = 1800000000

        for index in range(1, 101):
            record = self.record(
                address=f"10.20.1.{index}",
                os="windows" if index % 2 else "linux",
            )

            self.register(record)

            observations.append({
                "endpoint_id": record["endpoint_id"],
                **self.organization,
                "hostname": f"synthetic-{index}",
                "address": record["approved_address"],
                "operating_system": record["operating_system"],
                "identity_value": 1,
                "sample_timestamp": now - 10,
                "collection_timestamp": now - 20,
                "collection_sample_timestamp": now - 10,
            })

        result = evaluate_inventory(
            observations,
            self.store.list_registry(),
            self.configs,
            evaluation_time=now,
        )

        self.assertEqual(result["observed_count"], 100)
        self.assertEqual(result["eligible_count"], 0)
        self.assertEqual(result["withheld_count"], 100)

        self.assertEqual(
            result["status_counts"],
            {"PENDING_IDENTITY_VERIFICATION": 100},
        )

        self.assertFalse(
            result["assessment_execution_authorized"]
        )

    def test_30_configuration_scope_isolation(self):
        revised = copy.deepcopy(self.configs)

        scope = {
            "customer_id": "another-company",
            "environment": "production",
        }

        revised["organization.json"][
            "organization"
        ].update(scope)

        revised["organization.json"][
            "inventory"
        ]["scope_labels"].update(scope)

        with self.assertRaisesRegex(
            StateError,
            "organization scope mismatch",
        ):
            self.store.record_configuration(revised)

    def test_31_database_write_lock(self):
        with SQLiteStateStore(
            self.path,
            self.organization,
            timeout=0.1,
        ) as second:

            self.store.db.execute("BEGIN IMMEDIATE")

            try:
                with self.assertRaises(
                    sqlite3.OperationalError
                ):
                    second.register_endpoint(
                        self.record(),
                        "synthetic-operator",
                        "Concurrent writer test",
                    )
            finally:
                self.store.db.rollback()

        self.assertEqual(
            self.store.list_registry(), []
        )

    def test_32_configuration_persistence(self):
        revision = self.store.record_configuration(
            self.configs
        )

        self.store.close()

        with SQLiteStateStore(
            self.path,
            self.organization,
        ) as reopened:

            self.assertEqual(
                reopened.get_configuration(revision),
                self.configs,
            )

    def test_33_invalid_endpoint_not_registered(self):
        record = self.record()
        record["endpoint_id"] = "invalid"

        from identity import IdentityError

        with self.assertRaises(IdentityError):
            self.register(record)

        self.assertEqual(
            self.store.list_registry(), []
        )

    def test_34_unknown_endpoint(self):
        with self.assertRaisesRegex(
            StateError,
            "Endpoint not found",
        ):
            self.store.get_endpoint(str(uuid4()))

    def test_35_unknown_configuration_revision(self):
        with self.assertRaisesRegex(
            StateError,
            "revision not found",
        ):
            self.store.get_configuration("0" * 64)


if __name__ == "__main__":
    unittest.main(verbosity=2)
