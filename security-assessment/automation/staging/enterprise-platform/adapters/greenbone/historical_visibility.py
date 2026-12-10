"""Read-only visibility comparison for normalized independent SQL and GMP rows.

This is a diagnostic, not a substitute for GreenboneInventory.collect().
A missing historical row never becomes proof of full global visibility.
No transport, credentials, permissions, or mutation interface is present.
"""
from copy import deepcopy
import math
from uuid import UUID

COLLECTIONS = ('scanners', 'scan_configurations', 'port_lists', 'targets', 'tasks')
FIELDS = {'schema_version', 'observed_at', 'complete', 'global_visibility', *COLLECTIONS}
TASK_FIELDS = {'id', 'name', 'target_id', 'scanner_id', 'scan_configuration_id', 'schedule_id', 'status', 'trashed'}
TARGET_FIELDS = {'id', 'name', 'hosts', 'excluded_hosts', 'port_list_id', 'alive_test', 'credential_ids', 'trashed'}
STATUSES = {'new', 'done', 'stopped', 'interrupted', 'requested', 'queued', 'running', 'stop_requested', 'resume_requested', 'processing'}


class VisibilityError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise VisibilityError(message)


def uid(value):
    try:
        return isinstance(value, str) and str(UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


def number(value):
    try:
        return type(value) in (int, float) and math.isfinite(value) and value > 0
    except OverflowError:
        return False


def text(value):
    return isinstance(value, str) and bool(value) and value.strip() == value


def indexes(snapshot, now, max_age, *, independent):
    require(isinstance(snapshot, dict) and set(snapshot) == FIELDS, 'Invalid inventory fields')
    require(type(snapshot['schema_version']) is int and snapshot['schema_version'] == 1, 'Invalid schema')
    require(snapshot['complete'] is True, 'Incomplete observation')
    require(type(snapshot['global_visibility']) is bool, 'Invalid visibility marker')
    require(not independent or snapshot['global_visibility'] is True, 'Independent inventory unavailable')
    stamp = snapshot['observed_at']
    require(number(stamp) and stamp <= now and now - stamp < max_age, 'Inventory stale or invalid')
    result = {}
    for key in COLLECTIONS:
        require(isinstance(snapshot[key], list), 'Invalid collection: ' + key)
        result[key] = {}
        fields = TASK_FIELDS if key == 'tasks' else TARGET_FIELDS if key == 'targets' else {'id', 'name'}
        for row in snapshot[key]:
            require(isinstance(row, dict) and set(row) == fields, 'Invalid row fields: ' + key)
            require(uid(row['id']) and text(row['name']) and row['id'] not in result[key], 'Invalid or duplicate row: ' + key)
            if key in ('tasks', 'targets'):
                require(type(row['trashed']) is bool, 'Invalid trash state')
            if key == 'tasks':
                require(all(uid(row[f]) for f in ('target_id', 'scanner_id', 'scan_configuration_id')), 'Invalid task reference')
                require(row['schedule_id'] is None or uid(row['schedule_id']), 'Invalid schedule reference')
                require(isinstance(row['status'], str) and row['status'] in STATUSES, 'Unknown task status')
            if key == 'targets':
                require(uid(row['port_list_id']) and text(row['alive_test']), 'Invalid target reference')
                require(all(isinstance(row[f], list) and all(text(x) for x in row[f]) for f in ('hosts','excluded_hosts','credential_ids')) and bool(row['hosts']), 'Invalid target lists')
                require(all(uid(x) for x in row['credential_ids']), 'Invalid credential reference')
            result[key][row['id']] = row
    for row in result['tasks'].values():
        # The SQL normalizer already resolves active/trash location references.
        # Visible GMP rows may reference missing catalog rows; compare them
        # against the complete independent index rather than hiding the mismatch.
        # This diagnostic only accepts missing historical rows for simple,
        # independently observed New tasks with no schedule and active references.
        if independent and not row['trashed']:
            require(row['target_id'] in result['targets'] and not result['targets'][row['target_id']]['trashed'], 'Active task target unavailable')
            require(row['scanner_id'] in result['scanners'] and row['scan_configuration_id'] in result['scan_configurations'], 'Active task catalog unavailable')
    return result


def compare_visibility(independent, visible, *, now, max_age=60):
    """Compare independently normalized snapshots; never issue execution authority.

    The caller must use the existing authenticated read-only adapters and their
    pagination/response validation. This function does not establish provenance.
    The visible snapshot's complete flag means complete response collection,
    not complete database visibility. It is not an operational inventory.
    """
    require(number(now) and number(max_age), 'Invalid freshness bound')
    sql = indexes(deepcopy(independent), now, max_age, independent=True)
    gmp = indexes(deepcopy(visible), now, max_age, independent=False)
    mismatches = [k for k in COLLECTIONS if k != 'tasks' and sql[k] != gmp[k]]
    missing = sorted(set(sql['tasks']) - set(gmp['tasks']))
    extra = sorted(set(gmp['tasks']) - set(sql['tasks']))
    changed = sorted(k for k in set(sql['tasks']) & set(gmp['tasks']) if sql['tasks'][k] != gmp['tasks'][k])
    historical, blocked = [], []
    for k in missing:
        row = sql['tasks'][k]
        target = sql['targets'].get(row['target_id'])
        if (row['trashed'] is True and row['status'] == 'new' and row['schedule_id'] is None
                and target is not None and target['trashed'] is False
                and row['scanner_id'] in sql['scanners'] and row['scan_configuration_id'] in sql['scan_configurations']):
            historical.append(k)
        else:
            blocked.append(k)
    exact = not (mismatches or missing or extra or changed)
    historical_only = bool(historical) and not (mismatches or blocked or extra or changed)
    return {
        'schema_version': 1,
        'mode': 'diagnostic_only',
        'status': 'EXACT_MATCH' if exact else 'HISTORICAL_ONLY_DISCREPANCY' if historical_only else 'INVENTORY_MISMATCH',
        'catalog_or_target_mismatches': mismatches,
        'missing_historical_task_ids': historical,
        'other_missing_task_ids': blocked,
        'unexpected_task_ids': extra,
        'changed_task_ids': changed,
        'independent_task_count': len(sql['tasks']),
        'visible_task_count': len(gmp['tasks']),
        'exact_rows_match': exact,
        'global_visibility_established': False,
        'provisioning_authorized': False,
        'assessment_execution_authorized': False,
    }
