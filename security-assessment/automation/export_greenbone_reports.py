
import getpass
import json
import sys
import xml.etree.ElementTree as ET

from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import Gmp

username = input("Greenbone username: ")
password = getpass.getpass("Greenbone password: ")

try:
    connection = UnixSocketConnection(
        path="/run/gvmd/gvmd.sock"
    )

    with Gmp(connection) as gmp:
        gmp.authenticate(username, password)

        response = gmp.get_reports(
            filter_string="rows=-1 min_qod=70 apply_overrides=0"
        )

        root = (
            ET.fromstring(response)
            if isinstance(response, (str, bytes))
            else response
        )

        if root.get("status") != "200":
            raise RuntimeError(
                "Greenbone report retrieval failed"
            )

        reports = []

        for report in root.findall("report"):
            details = report.find("report")

            if details is None:
                details = report

            reports.append({
                "report_id": report.get("id"),
                "task_id": report.findtext("task/@id")
                    if False else (
                        report.find("task").get("id")
                        if report.find("task") is not None
                        else None
                    ),
                "task_name": report.findtext("task/name"),
                "creation_time": report.findtext(
                    "creation_time"
                ),
                "scan_status": details.findtext(
                    "scan_run_status"
                ),
                "scan_start": details.findtext(
                    "scan_start"
                ),
                "scan_end": details.findtext(
                    "scan_end"
                ),
                "severity": (
    			details.findtext("severity/filtered")
    			or details.findtext("severity/full")
    			or details.findtext("severity")
   			or report.findtext("severity")
    			or None
		),
                "result_counts": {
                    category: details.findtext(
                        f"result_count/{category}/filtered"
                    )
                    for category in [
                        "critical",
                        "high",
                        "medium",
                        "low",
                        "log",
                        "false_positive"
                    ]
                }
            })

        inventory = {"reports": reports}

        print("GREENBONE_REPORTS_JSON_BEGIN")
        print(json.dumps(inventory, indent=2))
        print("GREENBONE_REPORTS_JSON_END")

        with open(
            "/output/greenbone-reports.json",
            "w",
            encoding="utf-8"
        ) as file:
            json.dump(inventory, file, indent=2)

        print("Greenbone reports exported successfully.")

except Exception as error:
    print(f"ERROR: {error}", file=sys.stderr)
    sys.exit(1)

finally:
    password = None
