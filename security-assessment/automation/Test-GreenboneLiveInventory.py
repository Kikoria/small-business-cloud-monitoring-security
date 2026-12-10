import json
import sys

from pathlib import Path
from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import Gmp

from greenbone_target_inventory import (
    validate_response,
    get_live_targets,
    verify_inventory_visibility
)

from create_greenbone_targets import validate_freshness


REFERENCE_PATH = Path(
    "/automation/output/greenbone-targets.json"
)


def main():
    print("GREENBONE LIVE INVENTORY VALIDATION")

    validate_freshness(REFERENCE_PATH)

    with REFERENCE_PATH.open(
        encoding="utf-8-sig"
    ) as handle:
        reference_targets = json.load(handle)["targets"]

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

        print("Authentication: PASSED")

        live_targets = get_live_targets(gmp)

        print("\n===== LIVE TARGET INVENTORY =====")

        for target in live_targets:
            print(
                f"Name: {target['name']} | "
                f"Hosts: {', '.join(target['hosts'])} | "
                f"ID: {target['target_id']}"
            )

        verify_inventory_visibility(
            live_targets,
            reference_targets
        )

        print("\n===== VALIDATION SUMMARY =====")
        print(f"Reference targets: {len(reference_targets)}")
        print(f"Live targets: {len(live_targets)}")
        print("Reference target visibility: PASSED")
        print("Targets created: 0")
        print("Scans started: 0")

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(
            f"Inventory validation failed: {error}",
            file=sys.stderr
        )
        sys.exit(1)
