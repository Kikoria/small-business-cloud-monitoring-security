"""Policy-scoped endpoint collector. No authentication or scan authorization.

Use preview before provisioning. This module never changes legacy producer or
exporter configuration. Collection is only supported in explicitly provided
identity and metric directories; never point a first run at legacy metrics.
"""
import argparse
import ipaddress
import json
from pathlib import Path
import sys

import endpoint_identity_collector as collector


def validate_scope(settings):
    collector.require(type(settings) is dict and set(settings) == {
        'schema_version', 'customer_id', 'environment', 'networks', 'hostname_case'
    }, 'Invalid scope settings fields')
    collector.require(type(settings['schema_version']) is int and settings['schema_version'] == 1,
                      'Unsupported scope settings schema')
    for key in ('customer_id', 'environment'):
        collector.escape_label(settings[key])
    collector.require(settings['hostname_case'] in ('preserve', 'upper'), 'Invalid hostname case mode')
    values = settings['networks']
    collector.require(type(values) is list and 0 < len(values) <= 1024, 'Explicit discovery networks required')
    result = []
    for value in values:
        collector.require(type(value) is str and '/' in value, 'Explicit CIDR required')
        try:
            net = ipaddress.ip_network(value, strict=True)
        except (ValueError, TypeError) as exc:
            raise collector.CollectionError('Invalid discovery network') from exc
        collector.require(net.version == 4 and net.prefixlen > 0 and str(net) == value,
                          'Canonical restricted IPv4 CIDR required')
        collector.require(net not in result, 'Duplicate discovery network')
        result.append(net)
    return tuple(result)


def read_json(path):
    with Path(path).open('rb') as stream:
        data = stream.read(1024 * 1024 + 1)
    collector.require(len(data) <= 1024 * 1024, 'Settings file too large')
    try:
        return json.loads(data.decode('utf-8-sig'), object_pairs_hook=collector.strict_pairs)
    except (UnicodeError, ValueError) as exc:
        raise collector.CollectionError('Malformed settings JSON') from exc


def from_configuration(organization, enrollment, hostname_case='upper'):
    """Extract portable discovery settings; does not approve the configuration."""
    try:
        collector.require(type(organization['schema_version']) is int and organization['schema_version'] == 1
                          and type(enrollment['schema_version']) is int and enrollment['schema_version'] == 1,
                          'Unsupported configuration schema')
        org = organization['organization']
        inventory = organization['inventory']
        scope = inventory['scope_labels']
        collector.require(scope == {k: org[k] for k in ('customer_id', 'environment')},
                          'Inventory scope requires additional label mapping or has a scope mismatch')
        collector.require(inventory['identity_metric'] == 'endpoint_network_info'
                          and inventory['collection_timestamp_metric'] == 'endpoint_network_observed_timestamp_seconds'
                          and inventory['identity_labels'] == {'endpoint_id': 'endpoint_id', 'hostname': 'hostname',
                          'address': 'ip', 'operating_system': 'os'}, 'Inventory metric or label mapping mismatch')
        collector.require(enrollment['discovery']['enabled'] is True and
                          'ipv4' in enrollment['discovery']['address_families'], 'IPv4 discovery disabled')
        collector.require(enrollment['authorization']['require_approved_network'] is True,
                          'Approved network requirement must be enabled')
        approved = enrollment['networks']['approved']
        collector.require(type(approved) is list and approved, 'Approved networks required')
        networks = []
        for value in approved:
            collector.require(type(value) is str and '/' in value, 'Explicit CIDR required')
            net = ipaddress.ip_network(value, strict=True)
            collector.require(net.prefixlen > 0 and str(net) == value, 'Invalid approved network')
            if net.version == 4:
                networks.append(value)
        settings = dict(schema_version=1, customer_id=org['customer_id'], environment=org['environment'],
                        networks=networks, hostname_case=hostname_case)
        validate_scope(settings)
        return settings
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise collector.CollectionError('Invalid organization or enrollment configuration') from exc


def inspect_observation(settings, observation):
    networks = validate_scope(settings)
    hostname, os_name, addresses, at = observation
    collector.require(os_name in ('windows', 'linux'), 'Unsupported operating system')
    collector.escape_label(hostname)
    if settings['hostname_case'] == 'upper':
        hostname = hostname.upper()
    collector.escape_label(hostname)
    raw = collector.eligible_addresses(addresses)
    selected = []
    for value in raw:
        address = ipaddress.IPv4Address(value)
        if any(address in net and (net.prefixlen >= 31 or address not in
                (net.network_address, net.broadcast_address)) for net in networks):
            selected.append(value)
    return dict(hostname=hostname, operating_system=os_name, discovered_addresses=raw,
                selected_addresses=selected, excluded_addresses=[a for a in raw if a not in selected],
                observation_timestamp=at,
                status='READY' if len(selected) == 1 else ('NO_MATCH' if not selected else 'AMBIGUOUS'))


def collect_scoped(identity_dir, metric_dir, settings, *, discover=collector.discover_network):
    validate_scope(settings)
    def scoped():
        info = inspect_observation(settings, discover())
        collector.require(info['status'] == 'READY', 'Scoped discovery requires exactly one address: ' + info['status'])
        return (info['hostname'], info['operating_system'], info['selected_addresses'], info['observation_timestamp'])
    return collector.collect(identity_dir, metric_dir, settings['customer_id'], settings['environment'], discover=scoped)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    export = sub.add_parser('derive-scope', help='Print a minimal portable scope from local configuration')
    export.add_argument('--organization', required=True)
    export.add_argument('--enrollment-policy', required=True)
    export.add_argument('--hostname-case', choices=('upper', 'preserve'), default='upper')
    preview = sub.add_parser('preview', help='Read-only discovery; does not create an identity or write metrics')
    preview.add_argument('--scope-file', required=True)
    run = sub.add_parser('collect', help='Collect into pre-provisioned dedicated directories only')
    run.add_argument('--scope-file', required=True)
    run.add_argument('--identity-dir', required=True)
    run.add_argument('--metric-dir', required=True)
    args = parser.parse_args()
    try:
        if args.command == 'derive-scope':
            result = from_configuration(read_json(args.organization), read_json(args.enrollment_policy), args.hostname_case)
        else:
            settings = read_json(args.scope_file)
            validate_scope(settings)
            if args.command == 'preview':
                result = inspect_observation(settings, collector.discover_network())
                result['scope'] = settings
                result['identity_created'] = False
                result['metrics_written'] = False
                print(json.dumps(result, indent=2, allow_nan=False))
                return 0 if result['status'] == 'READY' else 2
            result = {'endpoint_id': collect_scoped(args.identity_dir, args.metric_dir, settings)}
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0
    except (collector.CollectionError, OSError, ValueError) as exc:
        print('Scoped collector failed: ' + str(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
