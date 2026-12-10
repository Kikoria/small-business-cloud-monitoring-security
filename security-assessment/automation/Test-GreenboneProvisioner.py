import json
import sys
import xml.etree.ElementTree as ET

from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import Gmp


def validate_response(response, operation):
    root = ET.fromstring(response)
    status = root.get("status")
    status_text = root.get("status_text")

    print(f"{operation}: {status} {status_text}")

    if status != "200":
        raise RuntimeError(f"{operation} failed")

    return root


def main():
    credentials = json.load(sys.stdin)

    connection = UnixSocketConnection(
        path="/run/gvmd/gvmd.sock"
    )

    with Gmp(connection=connection) as gmp:
        validate_response(
            gmp.authenticate(
                credentials["username"],
                credentials["password"]
            ),
            "Authentication"
        )

        targets = validate_response(
            gmp.get_targets(filter_string="rows=-1"),
            "Get targets"
        )

        target_list = targets.findall("target")

        print(f"\nVisible targets: {len(target_list)}")

        for target in target_list:
            print(
                f"Name: {target.findtext('name')} | "
                f"Hosts: {target.findtext('hosts')} | "
                f"ID: {target.get('id')}"
            )

        port_lists = validate_response(
            gmp.get_port_lists(filter_string="rows=-1"),
            "Get port lists"
        )

        port_list = port_lists.findall("port_list")

        print(f"\nVisible port lists: {len(port_list)}")

        for item in port_list:
            print(
                f"Name: {item.findtext('name')} | "
                f"ID: {item.get('id')}"
            )

    print("\nRead-only provisioning validation completed.")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(
            f"Validation failed: {type(error).__name__}",
            file=sys.stderr
        )
        sys.exit(1)
