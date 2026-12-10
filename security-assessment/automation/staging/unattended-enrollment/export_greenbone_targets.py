import argparse
import getpass
import json
import os
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import Gmp

from greenbone_target_inventory import get_live_targets


EXPECTED_USERNAME = "greenbone-inventory-reader"
OUTPUT_PATH = Path("/output/greenbone-targets.json")


def get_credentials(non_interactive):
    if non_interactive:
        credentials = json.load(sys.stdin)

        if not isinstance(credentials, dict):
            raise ValueError("Invalid credential structure")

        if set(credentials) != {"username", "password"}:
            raise ValueError("Invalid credential fields")

        username = credentials["username"]
        password = credentials["password"]

        if username != EXPECTED_USERNAME:
            raise ValueError("Unexpected inventory account")

        if not isinstance(password, str) or not password:
            raise ValueError("Missing inventory password")

        return username, password

    username = input("Greenbone username: ").strip()
    password = getpass.getpass("Greenbone password: ")

    if not username or not password:
        raise ValueError("Missing Greenbone credentials")

    return username, password


def write_inventory(inventory):
    temporary_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=OUTPUT_PATH.parent,
            prefix=".greenbone-targets-",
            suffix=".tmp",
            delete=False,
        ) as temporary_file:

            temporary_path = Path(temporary_file.name)

            json.dump(
                inventory,
                temporary_file,
                indent=2,
                ensure_ascii=False,
            )

            temporary_file.write("\n")
            temporary_file.flush()
            os.fsync(temporary_file.fileno())

        os.replace(temporary_path, OUTPUT_PATH)
        temporary_path = None

    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(
        description="Read-only Greenbone target inventory exporter"
    )

    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Read authentication JSON from stdin",
    )

    args = parser.parse_args()

    username = None
    password = None

    try:
        username, password = get_credentials(
            args.non_interactive
        )

        connection = UnixSocketConnection(
            path="/run/gvmd/gvmd.sock"
        )

        with Gmp(connection) as gmp:
            auth_response = gmp.authenticate(username, password)
            password = None

            auth_root = (
                ET.fromstring(auth_response)
                if isinstance(auth_response, (str, bytes))
                else auth_response
            )

            if auth_root.get("status") != "200":
                raise RuntimeError("Greenbone authentication rejected")

            print("PASS: Greenbone authentication verified")

            targets = get_live_targets(gmp)

        inventory = {"targets": targets}

        write_inventory(inventory)

        print("GREENBONE_JSON_BEGIN")
        print(json.dumps(inventory, indent=2))
        print("GREENBONE_JSON_END")

        print("Greenbone inventory exported successfully.")
        print(f"Visible targets exported: {len(targets)}")

        return 0

    except Exception as error:
        print(
            f"ERROR: Inventory export failed ({type(error).__name__})",
            file=sys.stderr,
        )
        return 1

    finally:
        username = None
        password = None


if __name__ == "__main__":
    sys.exit(main())