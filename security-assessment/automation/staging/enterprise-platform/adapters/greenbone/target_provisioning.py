"""Target-only GMP request/acknowledgement and readback contract.

No transport, credential acquisition, task creation or submission authority.
Input inventory must originate from the strict independent visibility adapter.
"""
from copy import deepcopy
import xml.etree.ElementTree as ET
from greenbone_reconciliation import (validate_inventory, canonical_address,
    overlapping_targets, valid_uuid, valid_time)
from provisioning_state import validate_request, validate_scope
from state import StateError, digest


def check(ok, message):
    if not ok:
        raise StateError(message)


def prepare_target(scope, request, inventory, *, now, max_age):
    """Prepare keyword arguments for a future authorized create_target call."""
    validate_scope(scope)
    validate_request(request)
    check(request['resource_kind'] == 'target', 'Target request required')
    check(valid_time(now) and type(max_age) is int and max_age > 0,
          'Invalid clock or freshness limit')
    check(now < request['valid_until'], 'Target request expired')
    indexes = validate_inventory(inventory, now, max_age)
    spec = request['resource_specification']
    name = 'managed-' + digest(scope)[:16] + '-' + request['endpoint_id'] + '-target'
    check(spec['port_list_id'] in indexes['port_lists'], 'Target port list unavailable')
    check(not overlapping_targets(indexes, canonical_address(request['address'])),
          'Existing target overlaps endpoint')
    check(not any(r['name'] == name for r in indexes['targets'].values()),
          'Target name conflict')
    return dict(name=name, hosts=list(spec['hosts']), port_list_id=spec['port_list_id'],
                alive_test=spec['alive_test'], reverse_lookup_only=False,
                reverse_lookup_unify=False)


def parse_created_target(response):
    """Parse only successful GMP create_target acknowledgements; no retry."""
    try:
        if isinstance(response, (str, bytes)):
            raw = response.encode() if isinstance(response, str) else response
            check(len(raw) <= 65536 and b'<!DOCTYPE' not in raw.upper() and
                  b'<!ENTITY' not in raw.upper(), 'Unsafe target acknowledgement')
            response = ET.fromstring(raw)
        check(response.tag == 'create_target_response' and response.get('status') == '201',
              'Target creation not acknowledged')
        rid = response.get('id')
        check(valid_uuid(rid) and rid != '00000000-0000-0000-0000-000000000000',
              'Invalid target acknowledgement identifier')
        return rid
    except StateError:
        raise
    except Exception:
        raise StateError('Malformed target acknowledgement') from None


def verify_created_target(scope, request, before, after, response, *, now, max_age):
    """Compare strict snapshots; return journal-compatible evidence, not authority.

    Reject drift instead of attributing concurrent changes to our operation.
    """
    prepared = prepare_target(scope, request, before, now=now, max_age=max_age)
    rid = parse_created_target(response)
    a = validate_inventory(before, now, max_age)
    b = validate_inventory(after, now, max_age)
    check(after['observed_at'] > before['observed_at'], 'Readback is not newer')
    for key in ('scanners', 'scan_configurations', 'port_lists', 'tasks'):
        check(a[key] == b[key], 'Unexpected inventory drift: ' + key)
    check(rid not in a['targets'] and set(b['targets']) == set(a['targets']) | {rid},
          'Unexpected target inventory delta')
    check(all(b['targets'][k] == v for k, v in a['targets'].items()),
          'Existing target changed')
    record = b['targets'][rid]
    spec = request['resource_specification']
    check(record['trashed'] is False and record['name'] == prepared['name'] and
          {k: record[k] for k in spec} == spec, 'Created target readback mismatch')
    check(overlapping_targets(b, canonical_address(request['address'])) == [rid],
          'Created target scope is not exclusive')
    return dict(resource_id=rid, specification=deepcopy(spec),
                provisioning_authorized=False, assessment_execution_authorized=False)
