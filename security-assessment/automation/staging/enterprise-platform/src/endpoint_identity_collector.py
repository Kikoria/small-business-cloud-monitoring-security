"""Local identity and network metrics candidate. No remote or assessment operations."""
import argparse
import contextlib
import datetime as dt
import ipaddress
import json
import math
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid

class CollectionError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise CollectionError(message)


def strict_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON field')
        result[key] = value
    return result


def utc_timestamp():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def validate_identity(record):
    require(type(record) is dict and set(record) == {'schema_version', 'endpoint_id', 'created_at'}, 'Invalid identity fields')
    require(type(record['schema_version']) is int and record['schema_version'] == 1, 'Invalid identity schema')
    try:
        identifier = uuid.UUID(record['endpoint_id'])
        require(identifier.version == 4 and str(identifier) == record['endpoint_id'], 'Identity must be canonical UUIDv4')
        created = dt.datetime.fromisoformat(record['created_at'].replace('Z', '+00:00'))
        require(created.tzinfo is not None and created.utcoffset() == dt.timedelta(0), 'Identity timestamp must be UTC')
        require(created <= dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=60), 'Identity created in future')
    except (TypeError, ValueError, AttributeError, OverflowError) as exc:
        raise CollectionError('Malformed identity record') from exc
    return record


def check_directory(path, private=False):
    require(path.is_dir() and not path.is_symlink(), 'Existing trusted directory required: ' + str(path))
    if os.name == 'posix':
        st = path.stat()
        require(st.st_uid == os.geteuid(), 'Directory must be owned by collector account')
        require(not st.st_mode & (0o077 if private else 0o022), 'Unsafe directory permissions: ' + str(path))


def check_file(path, private=False):
    require(not path.is_symlink(), 'Symbolic link prohibited: ' + str(path))
    if path.exists():
        st = path.stat()
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, 'Regular non-shared file required')
        if os.name == 'posix':
            require(st.st_uid == os.geteuid() and not st.st_mode & (0o077 if private else 0o022), 'Unsafe file permissions')


def atomic_write(path, content, mode):
    check_file(path, private=(mode == 0o600))
    fd, temp = tempfile.mkstemp(prefix='.endpoint-', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            if os.name == 'posix':
                os.fchmod(stream.fileno(), mode)
            stream.write(content.encode('utf-8'))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        if os.name == 'posix':
            dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


@contextlib.contextmanager
def identity_lock(directory):
    path = directory / 'identity.lock'
    check_file(path, private=True)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
    with os.fdopen(os.open(path, flags, 0o600), 'r+b', buffering=0) as stream:
        locked = False
        try:
            if os.name == 'nt':
                import msvcrt
                if os.fstat(stream.fileno()).st_size == 0:
                    stream.write(b'\x00')
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            elif os.name == 'posix':
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:
                raise CollectionError('Unsupported locking platform')
            locked = True
        except OSError as exc:
            raise CollectionError('Collector lock unavailable') from exc
        try:
            yield
        finally:
            if locked:
                if os.name == 'nt':
                    stream.seek(0)
                    msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def load_or_create_identity(path, *, previous_metrics=False):
    check_file(path, private=True)
    if path.exists():
        try:
            with path.open('rb') as stream:
                raw = stream.read(4097)
            require(len(raw) <= 4096, 'Identity file too large')
            return validate_identity(json.loads(raw.decode('utf-8'), object_pairs_hook=strict_pairs))
        except (UnicodeError, ValueError) as exc:
            raise CollectionError('Malformed identity file; restore or investigate, never regenerate automatically') from exc
    require(not previous_metrics, 'Identity missing but prior metrics exist; restore identity')
    record = {'schema_version': 1, 'endpoint_id': str(uuid.uuid4()), 'created_at': utc_timestamp()}
    atomic_write(path, json.dumps(record, sort_keys=True) + '\n', 0o600)
    return record


def eligible_addresses(values):
    result = set()
    for value in values:
        try:
            address = ipaddress.IPv4Address(value)
        except (ValueError, TypeError) as exc:
            raise CollectionError('Invalid IPv4 observation') from exc
        if not (address.is_loopback or address.is_link_local or address.is_unspecified or address.is_multicast or address.is_reserved or address in ipaddress.IPv4Network('0.0.0.0/8')):
            result.add(address)
    require(bool(result), 'No eligible IPv4 observations')
    return [str(address) for address in sorted(result)]


def escape_label(value):
    require(isinstance(value, str) and 0 < len(value) <= 256 and value.strip() == value and value and not any(ord(c) < 32 or ord(c) == 127 for c in value), 'Invalid label value')
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'


def render_metrics(record, customer, environment, hostname, os_name, addresses, observed_at):
    validate_identity(record)
    require(os_name in ('windows', 'linux'), 'Unsupported OS')
    require(type(observed_at) in (int, float) and math.isfinite(observed_at) and observed_at > 0, 'Invalid observation timestamp')
    rows = ['# HELP endpoint_network_info Current endpoint network observation.', '# TYPE endpoint_network_info gauge', '# HELP endpoint_network_observed_timestamp_seconds Unix time of the network observation.', '# TYPE endpoint_network_observed_timestamp_seconds gauge']
    for address in eligible_addresses(addresses):
        labels = dict(customer_id=customer, environment=environment, endpoint_id=record['endpoint_id'], hostname=hostname, ip=address, os=os_name)
        suffix = '{' + ','.join(key + '=' + escape_label(value) for key, value in labels.items()) + '}'
        rows.append('endpoint_network_info' + suffix + ' 1')
        rows.append('endpoint_network_observed_timestamp_seconds' + suffix + ' ' + format(observed_at, '.6f'))
    return '\n'.join(rows) + '\n'


def linux_addresses(payload):
    require(type(payload) is list, 'Invalid Linux network response')
    values = []
    for interface in payload:
        if 'UP' not in interface['flags'] or 'LOOPBACK' in interface['flags']:
            continue
        for info in interface['addr_info']:
            if info['family'] == 'inet' and info['scope'] == 'global' and not any(info.get(flag) or flag in info.get('flags', []) for flag in ('tentative', 'dadfailed', 'deprecated')):
                values.append(info['local'])
    return eligible_addresses(values)


WINDOWS_QUERY = r"""$ErrorActionPreference = 'Stop'; [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $up = @(Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.ConnectionState -eq 'Connected' } | Select-Object -ExpandProperty InterfaceIndex); $addresses = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.AddressState -eq 'Preferred' -and -not $_.SkipAsSource -and $up -contains $_.InterfaceIndex } | Select-Object -ExpandProperty IPAddress); ConvertTo-Json -InputObject $addresses -Compress"""


def discover_network():
    if sys.platform == 'win32':
        command = [str(Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'), '-NoProfile', '-NonInteractive', '-Command', WINDOWS_QUERY]
        os_name = 'windows'
    elif sys.platform.startswith('linux'):
        command = ['ip', '-j', '-4', 'address', 'show', 'up']
        os_name = 'linux'
    else:
        raise CollectionError('Unsupported OS')
    try:
        result = subprocess.run(command, check=True, capture_output=True, timeout=20)
        require(len(result.stdout) <= 2 * 1024 * 1024, 'Network output too large')
        payload = json.loads(result.stdout.decode('utf-8-sig'), object_pairs_hook=strict_pairs)
        require(type(payload) is list, 'Invalid network response')
        addresses = eligible_addresses(payload) if os_name == 'windows' else linux_addresses(payload)
        hostname = socket.gethostname()
        return hostname, os_name, addresses, time.time()
    except (OSError, subprocess.SubprocessError, UnicodeError, ValueError, TypeError, KeyError) as exc:
        raise CollectionError('Network discovery failed') from exc


def collect(identity_dir, metric_dir, customer, environment, *, discover=discover_network):
    identity_dir, metric_dir = Path(identity_dir), Path(metric_dir)
    check_directory(identity_dir, private=True)
    check_directory(metric_dir)
    require(identity_dir.resolve() != metric_dir.resolve(), 'Separate state and metric directories required')
    escape_label(customer)
    escape_label(environment)
    path = metric_dir / 'endpoint_network.prom'
    with identity_lock(identity_dir):
        check_file(path)
        record = load_or_create_identity(identity_dir / 'identity.json', previous_metrics=path.exists())
        hostname, os_name, addresses, observed = discover()
        metrics = render_metrics(record, customer, environment, hostname, os_name, addresses, observed)
        atomic_write(path, metrics, 0o644)
        return record['endpoint_id']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('identity-dir', 'metric-dir', 'customer', 'environment'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    try:
        collect(args.identity_dir, args.metric_dir, args.customer, args.environment)
    except (CollectionError, OSError) as exc:
        print('Collection failed: ' + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
