"""Read-only GMP inventory normalization. Independent visibility evidence required."""
import time
from copy import deepcopy
import xml.etree.ElementTree as ET
from greenbone_reconciliation import validate_inventory, valid_uuid, valid_time
from adapters.greenbone.historical_visibility import compare_visibility

class InventoryError(RuntimeError):
    pass


class InventoryMismatch(InventoryError):
    """A valid read-only comparison failed the exact visibility gate."""
    def __init__(self, message, report):
        super().__init__(message)
        self.report = deepcopy(report)

def require(ok, message):
    if not ok:
        raise InventoryError(message)

def child(node, tag):
    matches = node.findall(tag)
    require(len(matches) == 1, 'Missing or ambiguous GMP field: ' + tag)
    return matches[0]

def text(node, tag, empty=False):
    value = (child(node, tag).text or '').strip()
    require(empty or bool(value), 'Empty GMP field: ' + tag)
    return value

def identifier(node):
    value = node.get('id')
    require(valid_uuid(value), 'Invalid GMP resource identifier')
    return value

def reference(node, tag, optional=False):
    value = child(node, tag).get('id')
    if optional and value in ('', '00000000-0000-0000-0000-000000000000'):
        return None
    require(valid_uuid(value), 'Invalid GMP resource reference: ' + tag)
    return value

def hosts(node, tag, empty=False):
    value = text(node, tag, empty)
    result = [x.strip() for x in value.split(',')] if value else []
    require(all(result), 'Malformed host list')
    return result

def response_rows(response, command, tag):
    try:
        if isinstance(response, (str, bytes)):
            require(len(response) <= 32 * 1024 * 1024, 'GMP response too large')
            raw = response.encode() if isinstance(response, str) else response
            require(b'<!DOCTYPE' not in raw.upper() and b'<!ENTITY' not in raw.upper(), 'Unsafe XML')
            response = ET.fromstring(raw)
        require(response.tag == command + '_response' and response.get('status') == '200', 'GMP inventory request failed')
        rows = response.findall(tag)
        count = child(response, tag + '_count')
        require(int(text(count, 'filtered')) == len(rows), 'Filtered inventory count mismatch')
        require(int(text(count, 'page')) == len(rows), 'Inventory page incomplete')
        require(int((count.text or '').strip()) == len(rows), 'Inventory total mismatch')
        return rows
    except InventoryError:
        raise
    except Exception:
        raise InventoryError('Malformed GMP inventory response') from None

def normalize(node, kind, trashed=False):
    row = {'id': identifier(node), 'name': text(node, 'name')}
    if kind == 'target':
        # Require all supported credential slots explicitly; unknown slots fail closed.
        slots = {'ssh_credential', 'smb_credential', 'esxi_credential', 'snmp_credential', 'krb5_credential', 'ssh_elevate_credential'}
        present = {x.tag for x in node if x.tag.endswith('_credential')}
        require(present == slots, 'Unsupported or missing target credential fields')
        for flag in ('reverse_lookup_only', 'reverse_lookup_unify'):
            require(text(node, flag) == '0', 'Unsupported target lookup mode')
        credentials = [reference(node, slot, True) for slot in sorted(slots)]
        row.update(hosts=hosts(node, 'hosts'), excluded_hosts=hosts(node, 'exclude_hosts', True),
                   port_list_id=reference(node, 'port_list'), alive_test=text(node, 'alive_tests'),
                   credential_ids=sorted(x for x in credentials if x is not None), trashed=trashed)
    elif kind == 'task':
        require(text(node, 'usage_type') == 'scan', 'Unsupported task usage type')
        row.update(target_id=reference(node, 'target'), scanner_id=reference(node, 'scanner'),
                   scan_configuration_id=reference(node, 'config'), schedule_id=reference(node, 'schedule', True),
                   status=text(node, 'status').lower().replace(' ', '_'), trashed=trashed)
    return row

class GreenboneInventory:
    """Accepts an authenticated GMP client and a separately trusted visibility reader.

    The reader must independently return the full normalized inventory, not echo GMP.
    No live visibility reader is supplied by this package.
    """
    def __init__(self, client, visibility_reader, *, clock=time.time, max_age=60):
        self.client = client
        self.visibility_reader = visibility_reader
        self.clock = clock
        require(type(max_age) is int and max_age > 0, 'Invalid inventory age limit')
        self.max_age = max_age

    def _observe(self):
        start = self.clock()
        result = {'schema_version': 1, 'observed_at': start, 'complete': False, 'global_visibility': False}
        try:
            for key, method, tag in [('scanners','get_scanners','scanner'), ('scan_configurations','get_scan_configs','config'), ('port_lists','get_port_lists','port_list'), ('targets','get_targets','target'), ('tasks','get_tasks','task')]:
                records = []
                for trash in (False, True):
                    kwargs = {'filter_string': 'rows=-1', 'trash': trash}
                    if tag == 'task' and not trash:
                        kwargs['details'] = True
                    response = getattr(self.client, method)(**kwargs)
                    command = 'get_configs' if tag == 'config' else method
                    rows = response_rows(response, command, tag)
                    if trash and tag not in ('target', 'task'):
                        require(not rows, 'Trashed catalog resources unsupported: ' + key)
                    records.extend(normalize(row, tag, trash) for row in rows)
                result[key] = sorted(records, key=lambda row: row['id'])
            evidence = self.visibility_reader()
            now = self.clock()
            require(valid_time(start) and valid_time(now) and start <= now and now-start < self.max_age, 'Inventory collection expired')
            validate_inventory(evidence, now, self.max_age)
            require(start <= evidence['observed_at'] <= now, 'Visibility evidence outside collection window')
            # Complete response collection is not proof of global visibility.
            result['complete'] = True
            report = compare_visibility(evidence, result, now=now, max_age=self.max_age)
            missing = set(report['missing_historical_task_ids'])
            report['missing_historical_tasks'] = deepcopy(sorted(
                (row for row in evidence['tasks'] if row['id'] in missing),
                key=lambda row: row['id']))
            finished = self.clock()
            require(valid_time(finished) and now <= finished and finished-start < self.max_age,
                    'Inventory comparison expired')
            return result, report, finished
        except InventoryError:
            raise
        except Exception:
            raise InventoryError('Greenbone inventory unavailable or untrusted') from None

    def inspect_visibility(self):
        """Return diagnostic comparison only. Never return an operational snapshot."""
        _, report, _ = self._observe()
        return report

    def collect(self):
        """Existing strict inventory contract; historical omissions still block."""
        result, report, now = self._observe()
        if report['status'] != 'EXACT_MATCH':
            mismatch = report['catalog_or_target_mismatches']
            key = mismatch[0] if mismatch else 'tasks'
            raise InventoryMismatch('Independent inventory mismatch: ' + key, report)
        result['global_visibility'] = True
        try:
            validate_inventory(result, now, self.max_age)
        except Exception:
            raise InventoryError('Greenbone inventory unavailable or untrusted') from None
        return result
