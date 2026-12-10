"""GMP permission request preparation and response validation; no transport.
Live submission deliberately unavailable until independent operator authorization.
"""
from uuid import UUID
import xml.etree.ElementTree as ET

class PermissionAdapterError(ValueError):
    pass

RESOURCE_COMMANDS = {'scanner':'get_scanners', 'config':'get_configs',
                     'port_list':'get_port_lists', 'target':'get_targets',
                     'task':'get_tasks', 'schedule':'get_schedules'}

def require(condition, message):
    if not condition:
        raise PermissionAdapterError(message)

def identifier(value):
    try:
        parsed = UUID(value)
        require(parsed.int != 0 and str(parsed) == value, 'Noncanonical identifier')
    except (ValueError, TypeError, AttributeError):
        raise PermissionAdapterError('Invalid identifier') from None
    return value

def prepare_grant(operation):
    """Return validated python-gvm keyword arguments, never send a request."""
    require(type(operation) is dict and set(operation) == {
        'command','resource_type','resource_id','subject_type','subject_id'}, 'Invalid operation fields')
    resource = operation['resource_type']
    require(isinstance(resource,str) and resource in RESOURCE_COMMANDS, 'Unsupported resource')
    require(operation['command'] == RESOURCE_COMMANDS[resource], 'Command not allowed for resource')
    require(operation['subject_type'] == 'role', 'Only dedicated role grants supported')
    return dict(name=operation['command'], resource_id=identifier(operation['resource_id']),
                subject_id=identifier(operation['subject_id']), subject_type='role')

def parse_response(response, tag, status):
    require(isinstance(response,(str,bytes)) and len(response)<=1048576, 'Invalid response size/type')
    raw = response.encode('utf-8') if isinstance(response,str) else response
    require(b'\x00' not in raw and b'<!' not in raw, 'Unsupported XML encoding or declaration')
    try:
        root = ET.fromstring(raw)
    except (ET.ParseError, ValueError):
        raise PermissionAdapterError('Malformed GMP response') from None
    require(root.tag == tag and root.get('status') == status, 'Unexpected GMP response')
    return root

def validate_creation_response(response):
    """A valid acknowledgement is not proof of effective access."""
    root = parse_response(response,'create_permission_response','201')
    return identifier(root.get('id'))

def validate_readback(operation, permission_id, response):
    """Validate exact permission record; caller must establish independent provenance."""
    args = prepare_grant(operation)
    identifier(permission_id)
    root = parse_response(response,'get_permissions_response','200')
    records = root.findall('permission')
    require(len(records)==1 and records[0].get('id')==permission_id, 'Unexpected permission records')
    record=records[0]
    for path, expected in [('name',args['name']),('resource/type',operation['resource_type']),('subject/type','role')]:
        nodes=record.findall(path)
        require(len(nodes)==1 and nodes[0].text==expected, 'Permission binding mismatch')
    for path, expected in [('resource',args['resource_id']),('subject',args['subject_id'])]:
        nodes=record.findall(path)
        require(len(nodes)==1 and nodes[0].get('id')==expected, 'Permission identity mismatch')
    return {'permission_id':permission_id,'record_matches':True,'effective_access_verified':False,
            'independent_provenance_verified':False,'permission_application_authorized':False}
