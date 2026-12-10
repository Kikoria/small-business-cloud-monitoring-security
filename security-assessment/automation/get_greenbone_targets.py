import sys
import json
import getpass
import xml.etree.ElementTree as ET


import ipaddress

if len(sys.argv) > 1:
    try:
        endpoint_ip = ipaddress.ip_address(sys.argv[1])
    except ValueError:
        print(f"ERROR: Invalid IP address: {sys.argv[1]}")
        sys.exit(1)

    if endpoint_ip.version != 4:
        print("ERROR: Only IPv4 addresses are supported for now.")
        sys.exit(1)

    print(f"Validated endpoint IP: {endpoint_ip}")


    # Network eligibility check (not scan authorization)
    
    # Load approved networks and endpoints.
    with open("/automation/approved-endpoints.json", "r") as file:
        allowlist = json.load(file)

    approved_networks = [
        ipaddress.ip_network(network)
        for network in allowlist["approved_networks"]
    ]

    if not any(endpoint_ip in network for network in approved_networks):
        print(f"BLOCKED: {endpoint_ip} is outside approved networks")
        sys.exit(1)

    print(f"Network scope check passed: {endpoint_ip}")

    approved_endpoint = next(
        (
            endpoint
            for endpoint in allowlist["approved_endpoints"]
            if endpoint["ip"] == str(endpoint_ip)
            and endpoint.get("scan_authorized") is True
        ),
        None
    )

    if approved_endpoint is None:
        print(f"BLOCKED: {endpoint_ip} is not an authorized endpoint")
        sys.exit(1)

    print(f"Endpoint authorized: {approved_endpoint['name']}")


from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import Gmp

username = input("Greenbone username: ")
password = getpass.getpass("Greenbone password: ")

connection = UnixSocketConnection(
    path="/run/gvmd/gvmd.sock"
)

with Gmp(connection) as gmp:
    gmp.authenticate(username, password)

    response = gmp.get_targets()
    root = ET.fromstring(response) if isinstance(response, str) else response

    if root.get("status") != "200":
        raise RuntimeError("Failed to retrieve Greenbone targets")

    print("\nGreenbone Targets")
    print("-" * 60)

    for target in root.findall("target"):
        name = target.findtext("name")
        hosts = target.findtext("hosts")
        target_id = target.get("id")

        print(f"Name: {name}")
        print(f"Hosts: {hosts}")
        print(f"Target ID: {target_id}")
        print("-" * 60)


    # Read-only duplicate detection
    search_ip = sys.argv[1] if len(sys.argv) > 1 else "192.168.86.225"

    existing_targets = [
        target
        for target in root.findall("target")
        if search_ip in [
            host.strip()
            for host in (target.findtext("hosts") or "").split(",")
        ]
    ]

    if existing_targets:
        print(f"\nDUPLICATE DETECTED: {search_ip}")
        for target in existing_targets:
            print(f"Existing target: {target.findtext('name')}")
            print(f"Target ID: {target.get('id')}")
    else:
        print(f"\nNo existing target found for {search_ip}")
