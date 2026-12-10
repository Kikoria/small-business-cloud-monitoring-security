
import getpass
import ipaddress
import argparse
import json
import sys
import os
import xml.etree.ElementTree as ET

from datetime import datetime, timezone
from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import Gmp

REGISTRY_PATH = "/automation/approved-endpoints.json"
OUTPUT_PATH = "/output/greenbone-machine-reports.json"

REPORT_FILTER = "rows=-1 min_qod=70 apply_overrides=0"

CATEGORIES = [
    "critical",
    "high",
    "medium",
    "low",
    "log",
    "false_positive"
]


def parse_response(response):
    root = (
        ET.fromstring(response)
        if isinstance(response, (str, bytes))
        else response
    )

    if root.get("status") != "200":
        raise RuntimeError(
            f"Greenbone request failed: "
            f"operation={root.tag}, "
            f"status={root.get('status')}, "
            f"status_text={root.get('status_text')}"
        )

    return root


def parse_time(value):
    return datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )


def normalize_ip(value):
    return str(ipaddress.ip_address(value.strip()))


def load_registry():
    with open(REGISTRY_PATH, encoding="utf-8-sig") as file:
        registry = json.load(file)

    identities = {}

    for endpoint in registry["approved_endpoints"]:
        ip = normalize_ip(endpoint["ip"])

        if ip in identities:
            raise RuntimeError(
                f"Duplicate registered IP: {ip}"
            )

        identities[ip] = endpoint

    return identities


def classify_result(result):
    threat = (
        result.findtext("threat") or ""
    ).strip().lower()

    if threat == "false positive":
        return "false_positive", 0.0

    score = float(result.findtext("severity"))

    if not 0 <= score <= 10:
        raise RuntimeError(
            f"Invalid severity: {score}"
        )

    if score >= 9:
        return "critical", score
    if score >= 7:
        return "high", score
    if score >= 4:
        return "medium", score
    if score > 0:
        return "low", score

    return "log", score



def get_credentials():
    parser = argparse.ArgumentParser(
        description="Export Greenbone machine reports"
    )

    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Read authentication credentials from stdin"
    )

    args = parser.parse_args()

    if args.non_interactive:
        try:
            credentials = json.load(sys.stdin)

            username = credentials.get("username")
            password = credentials.get("password")

            if not isinstance(username, str) or not username.strip():
                raise ValueError("Missing username")

            if not isinstance(password, str) or not password:
                raise ValueError("Missing password")

            return username, password

        except Exception:
            print(
                "ERROR: Invalid authentication input",
                file=sys.stderr
            )
            sys.exit(1)

    return (
        input("Greenbone username: "),
        getpass.getpass("Greenbone password: ")
    )


username, password = get_credentials()


try:
    identities = load_registry()

    connection = UnixSocketConnection(
        path="/run/gvmd/gvmd.sock"
    )

    latest_tasks = {}
    machines = {}

    with Gmp(connection) as gmp:
        auth_response = gmp.authenticate(username, password)

        auth_root = (
            ET.fromstring(auth_response)
            if isinstance(auth_response, (str, bytes))
            else auth_response
        )

        print(
            f"Authentication status: {auth_root.get('status')}"
        )

        print(
            f"Authentication response: {auth_root.get('status_text')}"
        )

        if auth_root.get("status") != "200":
            raise RuntimeError("Greenbone authentication failed")

        print("Greenbone authentication successful.")

        root = parse_response(
            gmp.get_reports(
                filter_string=REPORT_FILTER
            )
        )

        for report in root.findall("report"):
            details = report.find("report")
            task = report.find("task")

            if details is None or task is None:
                continue

            if details.findtext("scan_run_status") != "Done":
                continue

            task_id = task.get("id")
            scan_end = details.findtext("scan_end")

            if not task_id or not scan_end:
                continue

            candidate = {
                "report_id": report.get("id"),
                "task_id": task_id,
                "task_name": task.findtext("name"),
                "scan_start": details.findtext("scan_start"),
                "scan_end": scan_end
            }

            previous = latest_tasks.get(task_id)

            if previous is None or (
                parse_time(scan_end)
                > parse_time(previous["scan_end"])
            ):
                latest_tasks[task_id] = candidate

        for report in latest_tasks.values():

            print(
                f"Retrieving report: {report['task_name']}"
            )

            root = parse_response(
                gmp.get_report(
                    report_id=report["report_id"],
                    details=True,
                    ignore_pagination=True,
                    filter_string=REPORT_FILTER
                )
            )

            hosts = {}

            for host in root.findall(".//report/host"):
                raw_ip = host.findtext("ip")

                if not raw_ip:
                    continue

                ip = normalize_ip(raw_ip)

                hosts[ip] = {
                    "result_counts": {
                        category: 0
                        for category in CATEGORIES
                    },
                    "max_cvss": 0.0,
                    "result_count": 0
                }

            for result in root.findall(".//results/result"):
                raw_ip = result.findtext("host")

                if not raw_ip:
                    raise RuntimeError(
                        "Finding has no host IP"
                    )

                ip = normalize_ip(raw_ip)

                if ip not in hosts:
                    raise RuntimeError(
                        f"Finding host missing from report: {ip}"
                    )

                category, score = classify_result(result)

                hosts[ip]["result_counts"][category] += 1
                hosts[ip]["result_count"] += 1

                hosts[ip]["max_cvss"] = max(
                    hosts[ip]["max_cvss"],
                    score
                )

            for ip, findings in hosts.items():

                # Avoid interpreting hosts without
                # returned findings as vulnerability-free.
                if findings["result_count"] == 0:
                    print(
                        f"WARNING: No results for {ip}",
                        file=sys.stderr
                    )
                    continue

                identity = identities.get(ip)

                machine = {
                    "hostname": (
                        identity["name"]
                        if identity else ip
                    ),
                    "ip": ip,
                    "os": (
                        identity["os"]
                        if identity else "unknown"
                    ),
                    "identity_status": (
                        "registry_ip_match"
                        if identity else "unregistered"
                    ),
                    **report,
                    **findings
                }

                previous = machines.get(ip)

                if previous is None or (
                    parse_time(machine["scan_end"])
                    > parse_time(previous["scan_end"])
                ):
                    machines[ip] = machine

    if not machines:
        raise RuntimeError(
            "No machine-level scan results found"
        )

    output = {
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "machines": list(machines.values())
    }

    temp_path = OUTPUT_PATH + ".tmp"

    with open(temp_path, "w", encoding="utf-8") as file:
        json.dump(output, file, indent=2)

    os.replace(temp_path, OUTPUT_PATH)

    print("\nGREENBONE_MACHINE_REPORTS_JSON_BEGIN")
    print(json.dumps(output, indent=2))
    print("GREENBONE_MACHINE_REPORTS_JSON_END")

    print("\nMachine reports exported successfully.")

except Exception as error:
    print(f"ERROR: {error}", file=sys.stderr)
    sys.exit(1)

finally:
    password = None
