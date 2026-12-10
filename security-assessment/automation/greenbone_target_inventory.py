import xml.etree.ElementTree as ET

from uuid import UUID


def validate_response(response, operation, expected="200"):
    root = (
        response
        if hasattr(response, "tag")
        else ET.fromstring(response)
    )

    status = root.get("status")

    if status != expected:
        raise RuntimeError(
            f"{operation} failed: "
            f"{status} {root.get('status_text')}"
        )

    return root


def get_live_targets(gmp):
    root = validate_response(
        gmp.get_targets(filter_string="rows=-1"),
        "Live target inventory"
    )

    targets = []
    seen_ids = set()

    for item in root.findall("target"):
        target_id = str(UUID(item.get("id")))
        name = (item.findtext("name") or "").strip()
        hosts = (item.findtext("hosts") or "").strip()

        if not name or not hosts:
            raise RuntimeError(
                "Incomplete Greenbone target record"
            )

        if target_id in seen_ids:
            raise RuntimeError(
                "Duplicate target ID in inventory"
            )

        seen_ids.add(target_id)

        targets.append({
            "target_id": target_id,
            "name": name,
            "hosts": [
                host.strip()
                for host in hosts.split(",")
                if host.strip()
            ]
        })

    return targets


def verify_inventory_visibility(live_targets, reference_targets):
    live_ids = {
        item["target_id"]
        for item in live_targets
    }

    reference_ids = {
        item["target_id"]
        for item in reference_targets
    }

    missing_ids = reference_ids - live_ids

    if missing_ids:
        raise RuntimeError(
            "Incomplete target visibility: "
            f"{len(missing_ids)} reference targets "
            "are not visible"
        )

    return True


def host_spec_contains(host_spec, endpoint_ip):
    import ipaddress

    address = ipaddress.IPv4Address(endpoint_ip)
    host_spec = host_spec.strip()

    if not host_spec:
        raise RuntimeError("Empty target host specification")

    try:
        if "/" in host_spec:
            network = ipaddress.IPv4Network(
                host_spec,
                strict=False
            )
            return address in network

        if "-" in host_spec:
            start, end = host_spec.split("-", 1)

            start_address = ipaddress.IPv4Address(start.strip())

            end = end.strip()

            if end.isdigit():
                end = (
                    str(start_address).rsplit(".", 1)[0]
                    + "." + end
                )

            end_address = ipaddress.IPv4Address(end)

            if start_address > end_address:
                raise ValueError("Invalid IP range")

            return start_address <= address <= end_address

        return address == ipaddress.IPv4Address(host_spec)

    except ValueError as error:
        raise RuntimeError(
            f"Unsupported target host specification: {host_spec}"
        ) from error


def find_matching_targets(live_targets, endpoint_ip):
    matches = []

    for target in live_targets:
        host_matches = [
            host_spec_contains(host, endpoint_ip)
            for host in target["hosts"]
        ]

        if any(host_matches):
            matches.append(target)

    return matches
