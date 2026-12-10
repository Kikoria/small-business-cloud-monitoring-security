
import getpass
import inspect
import sys
import xml.etree.ElementTree as ET

from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import Gmp

REPORT_ID = "c4277bc6-525a-4028-b6d4-a65391a50838"

username = input("Greenbone username: ")
password = getpass.getpass("Greenbone password: ")

try:
    connection = UnixSocketConnection(
        path="/run/gvmd/gvmd.sock"
    )

    with Gmp(connection) as gmp:
        gmp.authenticate(username, password)

        print("\n===== GMP REPORT METHOD =====")
        print(inspect.signature(gmp.get_report))

        response = gmp.get_report(
            report_id=REPORT_ID,
            details=True,
            filter_string="rows=-1 min_qod=70 apply_overrides=0"
        )

        root = (
            ET.fromstring(response)
            if isinstance(response, (str, bytes))
            else response
        )

        if root.get("status") != "200":
            raise RuntimeError(
                f"Report retrieval failed: "
                f"status={root.get('status')}, "
                f"status_text={root.get('status_text')}"
    )

        print("\n===== REPORT HOSTS =====")

        for host in root.findall(".//report/host"):
            print({
                "ip": host.findtext("ip"),
                "hostname": host.findtext("hostname")
            })

        print("\n===== PER-HOST FINDINGS =====")

        for result in root.findall(".//results/result"):
            print({
                "host": result.findtext("host"),
                "severity": result.findtext("severity"),
                "threat": result.findtext("threat"),
                "qod": result.findtext("qod/value")
            })

        print("\nHost extraction test completed.")

except Exception as error:
    print(f"ERROR: {error}", file=sys.stderr)
    sys.exit(1)

finally:
    password = None
