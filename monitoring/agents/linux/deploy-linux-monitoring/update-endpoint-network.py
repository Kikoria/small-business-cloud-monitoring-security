
#!/usr/bin/env python3

import ipaddress
import os
import re
import socket
import subprocess
import tempfile

METRIC_DIR = "/var/lib/prometheus/node-exporter-textfile"
METRIC_FILE = os.path.join(METRIC_DIR, "endpoint_network.prom")

def remove_stale_metric():
    try:
        os.unlink(METRIC_FILE)
    except FileNotFoundError:
        pass

def main():
    route = subprocess.run(
        ["ip", "-4", "route", "get", "1.1.1.1"],
        capture_output=True,
        text=True,
        check=False,
    )

    if route.returncode != 0:
        remove_stale_metric()
        raise RuntimeError("No usable IPv4 default route")

    match = re.search(r"\bsrc\s+(\S+)", route.stdout)

    if not match:
        remove_stale_metric()
        raise RuntimeError("Could not determine IPv4 address")

    address = ipaddress.ip_address(match.group(1))

    if address.version != 4 or (
        address.is_loopback
        or address.is_link_local
        or address.is_unspecified
        or address.is_multicast
    ):
        remove_stale_metric()
        raise RuntimeError("No usable endpoint IPv4 address")

    hostname = socket.gethostname()

    def escape(value):
        return (
            value.replace("\\", "\\\\")
            .replace("\n", "\\n")
            .replace('"', '\\"')
        )

    metric = (
        "endpoint_network_info{"
        f'hostname="{escape(hostname)}",'
        f'ip="{address}",'
        'os="linux"} 1\n'
    )

    fd, temporary = tempfile.mkstemp(
        prefix=".endpoint-network-",
        suffix=".tmp",
        dir=METRIC_DIR,
    )

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            output.write(metric)

        os.chmod(temporary, 0o644)
        os.replace(temporary, METRIC_FILE)

    except Exception:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise

    print(metric, end="")

if __name__ == "__main__":
    main()
