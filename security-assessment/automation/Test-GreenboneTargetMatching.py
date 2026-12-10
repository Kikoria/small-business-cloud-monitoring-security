import unittest

from greenbone_target_inventory import (
    host_spec_contains,
    find_matching_targets
)


class TargetMatchingTests(unittest.TestCase):

    def test_exact_ip(self):
        self.assertTrue(
            host_spec_contains(
                "192.168.86.225",
                "192.168.86.225"
            )
        )

    def test_different_ip(self):
        self.assertFalse(
            host_spec_contains(
                "192.168.86.225",
                "192.168.86.226"
            )
        )

    def test_cidr_match(self):
        self.assertTrue(
            host_spec_contains(
                "192.168.86.0/24",
                "192.168.86.225"
            )
        )

    def test_cidr_no_match(self):
        self.assertFalse(
            host_spec_contains(
                "192.168.1.0/24",
                "192.168.86.225"
            )
        )

    def test_full_ip_range(self):
        self.assertTrue(
            host_spec_contains(
                "192.168.86.200-192.168.86.250",
                "192.168.86.225"
            )
        )

    def test_short_ip_range(self):
        self.assertTrue(
            host_spec_contains(
                "192.168.86.200-250",
                "192.168.86.225"
            )
        )

    def test_range_no_match(self):
        self.assertFalse(
            host_spec_contains(
                "192.168.86.1-100",
                "192.168.86.225"
            )
        )

    def test_unsupported_hostname(self):
        with self.assertRaises(RuntimeError):
            host_spec_contains(
                "unknown-host.local",
                "192.168.86.225"
            )

    def test_multiple_matching_targets(self):
        targets = [
            {
                "name": "Individual-Target",
                "hosts": ["192.168.86.225"]
            },
            {
                "name": "Network-Target",
                "hosts": ["192.168.86.0/24"]
            }
        ]

        self.assertEqual(
            len(find_matching_targets(
                targets,
                "192.168.86.225"
            )),
            2
        )

    def test_multiple_hosts(self):
        targets = [
            {
                "name": "Multiple-Hosts",
                "hosts": [
                    "192.168.86.100",
                    "192.168.86.225"
                ]
            }
        ]

        self.assertEqual(
            len(find_matching_targets(
                targets,
                "192.168.86.225"
            )),
            1
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
