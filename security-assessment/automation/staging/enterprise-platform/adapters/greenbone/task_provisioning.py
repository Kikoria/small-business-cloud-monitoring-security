"""Task creation request and independent readback contract. No scan submission."""
from copy import deepcopy
import xml.etree.ElementTree as ET
from greenbone_reconciliation import validate_inventory, validate_bindings, canonical_address, overlapping_targets, valid_time, valid_uuid
from provisioning_state import validate_request, validate_scope
from state import StateError, digest


def check(condition, message):
    if not condition:
        raise StateError(message)


def prepare_task(scope, request, inventory, bindings, *, now, max_age):
    validate_scope(scope)
    validate_request(request)
    check(request['resource_kind'] == 'task', 'Task request required')
    check(valid_time(now) and type(max_age) is int and max_age > 0 and now < request['valid_until'], 'Invalid or expired task request')
    ix = validate_inventory(inventory, now, max_age)
    binding = validate_bindings(bindings).get(request['endpoint_id'])
    spec = request['resource_specification']
    check(binding is not None and binding['revision'] == request['expected_binding_revision'] and
          binding['endpoint_revision'] == request['endpoint_revision'] and binding['profile_digest'] == request['profile_digest'] and
          binding['target_id'] == spec['target_id'] and binding['task_id'] is None, 'Task requires exact unassigned target binding')
    target = ix['targets'].get(spec['target_id'])
    check(target is not None and target['trashed'] is False and target['hosts'] == [request['address']] and
          target['excluded_hosts'] == [] and target['credential_ids'] == [], 'Task target scope mismatch')
    check(overlapping_targets(ix, canonical_address(request['address'])) == [target['id']], 'Task target scope is not exclusive')
    check(spec['scanner_id'] in ix['scanners'] and spec['scan_configuration_id'] in ix['scan_configurations'], 'Task catalog resource missing')
    name = 'managed-' + digest(scope)[:16] + '-' + request['endpoint_id'] + '-task'
    check(not any(t['name'] == name or (not t['trashed'] and t['target_id'] == target['id']) for t in ix['tasks'].values()), 'Existing task conflict')
    return dict(name=name, target_id=spec['target_id'], scanner_id=spec['scanner_id'], config_id=spec['scan_configuration_id'])


def parse_created_task(response):
    try:
        if isinstance(response, (str, bytes)):
            raw = response.encode() if isinstance(response, str) else response
            check(len(raw) <= 65536 and b'<!DOCTYPE' not in raw.upper() and b'<!ENTITY' not in raw.upper(), 'Unsafe task acknowledgement')
            response = ET.fromstring(raw)
        check(response.tag == 'create_task_response' and response.get('status') == '201', 'Task creation not acknowledged')
        rid = response.get('id')
        check(valid_uuid(rid) and rid != '00000000-0000-0000-0000-000000000000', 'Invalid task acknowledgement identifier')
        return rid
    except StateError:
        raise
    except Exception:
        raise StateError('Malformed task acknowledgement') from None


def verify_created_task(scope, request, before, after, bindings, response, *, now, max_age):
    args = prepare_task(scope, request, before, bindings, now=now, max_age=max_age)
    rid = parse_created_task(response)
    a, b = (validate_inventory(x, now, max_age) for x in (before, after))
    check(after['observed_at'] > before['observed_at'], 'Readback is not newer')
    for key in ('scanners', 'scan_configurations', 'port_lists', 'targets'):
        check(a[key] == b[key], 'Unexpected inventory drift: ' + key)
    check(rid not in a['tasks'] and set(b['tasks']) == set(a['tasks']) | {rid}, 'Unexpected task inventory delta')
    check(all(b['tasks'][k] == v for k, v in a['tasks'].items()), 'Existing task changed')
    task = b['tasks'][rid]
    spec = request['resource_specification']
    check(task['name'] == args['name'] and task['trashed'] is False and task['status'] == 'new' and
          {k: task[k] for k in spec} == spec, 'Created task readback mismatch')
    check([t['id'] for t in b['tasks'].values() if not t['trashed'] and t['target_id'] == spec['target_id']] == [rid], 'Created task is not exclusive')
    return dict(resource_id=rid, specification=deepcopy(spec), provisioning_authorized=False, assessment_execution_authorized=False)
