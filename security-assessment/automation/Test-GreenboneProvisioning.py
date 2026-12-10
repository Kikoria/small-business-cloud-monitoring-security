import unittest
import ipaddress

from collections import Counter
from copy import deepcopy

from create_greenbone_targets import evaluate_endpoint


class ProvisioningTests(unittest.TestCase):

    def setUp(self):
        self.registry = {
            "approved_networks": ["192.168.86.0/24"],
            "pending_exceptions": [
                {
                    "name": "Ubuntu-Test",
                    "ip": "192.168.86.39"
                },
                {
                    "name": "ubuntu-loaner",
                    "ip": "192.168.86.248"
                }
            ],
            "approved_endpoints": [
                {
                    "name": "Synthetic-Test",
                    "ip": "192.168.86.250",
                    "os": "windows",
                    "scan_authorized": True
                }
            ]
        }

        self.endpoint = {
            "Hostname": "Synthetic-Test",
            "IP": "192.168.86.250",
            "OS": "windows",
            "EnrollmentStatus": "AUTO_APPROVED",
            "GreenboneStatus": "TARGET_MISSING"
        }

        self.enrollment = [
            {
                **self.endpoint,
                "ScanAuthorized": "True"
            }
        ]

        self.networks = [
            ipaddress.IPv4Network("192.168.86.0/24")
        ]

    def evaluate(self, ip_count=1, name_count=1):
        return evaluate_endpoint(
            self.endpoint,
            self.registry,
            self.enrollment,
            self.networks,
            Counter({
                self.endpoint["IP"]: ip_count
            }),
            Counter({
                self.endpoint["Hostname"].casefold(): name_count
            })
        )

    def test_authorized_missing_target(self):
        self.assertEqual(
            self.evaluate()[0],
            "CANDIDATE"
        )

    def test_existing_target(self):
        self.endpoint["GreenboneStatus"] = "TARGET_EXISTS"

        self.assertEqual(
            self.evaluate()[0],
            "SKIPPED"
        )

    def test_pending_ubuntu_exceptions(self):
        for exception in self.registry["pending_exceptions"]:
            with self.subTest(endpoint=exception["name"]):
                self.endpoint["Hostname"] = exception["name"]
                self.endpoint["IP"] = exception["ip"]

                self.assertEqual(
                    self.evaluate(),
                    ("SKIPPED", "Pending approval exception")
                )

    def test_missing_scan_authorization(self):
        self.registry["approved_endpoints"][0][
            "scan_authorized"
        ] = False

        self.assertEqual(
            self.evaluate()[0],
            "REJECTED"
        )

    def test_outside_approved_network(self):
        self.endpoint["IP"] = "192.168.1.250"

        self.assertEqual(
            self.evaluate()[0],
            "REJECTED"
        )

    def test_duplicate_ip(self):
        self.assertEqual(
            self.evaluate(ip_count=2)[0],
            "REJECTED"
        )

    def test_duplicate_hostname(self):
        self.assertEqual(
            self.evaluate(name_count=2)[0],
            "REJECTED"
        )

    def test_registry_identity_mismatch(self):
        self.registry["approved_endpoints"][0][
            "os"
        ] = "linux"

        self.assertEqual(
            self.evaluate()[0],
            "REJECTED"
        )

    def test_duplicate_greenbone_targets(self):
        self.endpoint["GreenboneStatus"] = "DUPLICATE_TARGETS"

        self.assertEqual(
            self.evaluate()[0],
            "REJECTED"
        )

    def test_missing_enrollment(self):
        self.enrollment = []

        self.assertEqual(
            self.evaluate()[0],
            "REJECTED"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
