"""Single-operation GMP creation transport for trusted provisioning coordinators.
No deployment launcher or operational authorization provider is supplied.
The isolated worker is a transport boundary, not an authorization boundary.
"""
import json
import sys
import time
from copy import deepcopy
import xml.etree.ElementTree as ET

from adapters.credentials.providers import BasicCredential
from adapters.greenbone.host_bridge import (HostGmpBridge, BridgeError, METHODS,
    require, validate_settings, unix_connection)
from adapters.greenbone.target_provisioning import parse_created_target
from adapters.greenbone.task_provisioning import parse_created_task
from provisioning_state import ProvisioningStore, validate_scope, validate_request
from state import digest

PARSERS = {'create_target': parse_created_target, 'create_task': parse_created_task}


def exact_arguments(scope, request):
    validate_scope(scope)
    validate_request(request)
    kind = request['resource_kind']
    spec = request['resource_specification']
    name = 'managed-' + digest(scope)[:16] + '-' + request['endpoint_id'] + '-' + kind
    if kind == 'target':
        return 'create_target', dict(name=name, hosts=list(spec['hosts']),
            port_list_id=spec['port_list_id'], alive_test=spec['alive_test'],
            reverse_lookup_only=False, reverse_lookup_unify=False)
    return 'create_task', dict(name=name, target_id=spec['target_id'],
        scanner_id=spec['scanner_id'], config_id=spec['scan_configuration_id'])


def check_arguments(scope, request, method, args):
    expected_method, expected = exact_arguments(scope, request)
    # Canonical JSON comparison distinguishes booleans from numeric flags.
    require(method == expected_method and isinstance(args, dict) and
            digest(args) == digest(expected), 'Creation arguments differ from authorized request')


def acknowledgement(response, method):
    require(method in PARSERS, 'Unsupported creation method')
    if isinstance(response, str):
        raw = response.encode('utf-8')
    elif isinstance(response, bytes):
        raw = response
    else:
        try:
            raw = ET.tostring(response, encoding='utf-8')
        except TypeError:
            from lxml import etree
            raw = etree.tostring(response, encoding='UTF-8')
    PARSERS[method](raw)
    return raw


def worker(payload, *, connection=unix_connection, factory=None, clock=time.time):
    require(isinstance(payload, dict) and set(payload) == {
        'settings','username','password','scope','request','method','kwargs'}, 'Invalid creation envelope')
    validate_settings(payload['settings'])
    request, method = payload['request'], payload['method']
    check_arguments(payload['scope'], request, method, payload['kwargs'])
    require(clock() < request['valid_until'], 'Creation request expired')
    secret = BasicCredential(payload['username'], payload['password'])
    if factory is None:
        from gvm.protocols.gmp import Gmp
        factory = Gmp
    with factory(connection(payload['settings'])) as client:
        result = client.authenticate(secret.username, secret.password)
        if isinstance(result, (str, bytes)):
            result = ET.fromstring(result)
        require(result.tag == 'authenticate_response' and result.get('status') == '200', 'GMP authentication rejected')
        require(clock() < request['valid_until'], 'Creation request expired during authentication')
        return acknowledgement(getattr(client, method)(**payload['kwargs']), method)


class ProvisioningGmpBridge:
    """Per-operation adapter. Pass authorize to the existing coordinator.

    The real trusted authority must independently approve the entire request,
    including generation, scope, role, endpoint, policy and effective access.
    A test callback is not a deployment authority. Caller must serialize
    operations and protect source, journal, credentials and the Docker daemon.
    No retry or resume after the durable submission boundary.
    """
    def __init__(self, inventory_bridge, provisioning_bridge, journal, *, authorize, clock=time.time):
        require(type(inventory_bridge) is HostGmpBridge and type(provisioning_bridge) is HostGmpBridge,
                'Existing host bridges required')
        require(type(journal) is ProvisioningStore and callable(authorize) and callable(clock), 'Trusted journal and authority required')
        require(inventory_bridge is not provisioning_bridge and
                inventory_bridge.credential.username != provisioning_bridge.credential.username,
                'Distinct inventory and provisioning identities required')
        require(inventory_bridge.workspace == provisioning_bridge.workspace and
                inventory_bridge.settings == provisioning_bridge.settings and
                inventory_bridge.argv == provisioning_bridge.argv, 'Bridge deployment mismatch')
        self._read = inventory_bridge
        self._write = provisioning_bridge
        self._journal = journal
        self._authorize = authorize
        self._clock = clock
        self._armed = None
        self._operation = None
        self._consumed = False

    def __getattr__(self, name):
        if name not in METHODS:
            raise AttributeError(name)
        return getattr(self._read, name)

    def authorize(self, scope, request):
        """Bind first authorization and its reservation-time reauthorization."""
        try:
            require(not self._consumed and self._operation is None, 'Creation bridge is single-use')
            validate_scope(scope); validate_request(request)
            require(scope == self._journal.scope and self._clock() < request['valid_until'], 'Creation scope or freshness mismatch')
            h = digest(request)
            pending = self._journal.unresolved_operations()
            if self._armed is None:
                require(not pending, 'Unresolved operation blocks new authorization')
                operation = None
            else:
                require(self._armed == h and len(pending) == 1 and
                    pending[0]['state'] == 'INTENT_RECORDED' and pending[0]['request_digest'] == h,
                    'Authorization reservation mismatch')
                operation = pending[0]['operation_id']
            require(self._authorize(deepcopy(scope), deepcopy(request)) == h, 'Independent creation authorization rejected')
            # Recheck the journal after external authorization.
            require(self._journal.unresolved_operations() == pending and self._clock() < request['valid_until'], 'Authorization evidence changed')
            self._armed, self._operation = h, operation
            return h
        except BaseException:
            self._consumed = True
            raise

    def _create(self, method, args):
        require(not self._consumed and self._operation is not None, 'Fresh reservation authorization required')
        # Consume before attempting transport, including on ambiguous failures.
        self._consumed = True
        pending = self._journal.unresolved_operations()
        require(len(pending) == 1 and pending[0]['operation_id'] == self._operation and
            pending[0]['state'] == 'SUBMISSION_STARTED' and pending[0]['request_digest'] == self._armed,
            'Durable submission boundary required')
        request = pending[0]['request']
        require(self._clock() < request['valid_until'], 'Creation request expired')
        check_arguments(self._journal.scope, request, method, args)
        try:
            payload = dict(settings=self._write.settings, username=self._write.credential.username,
                password=self._write.credential.password, scope=self._journal.scope, request=request,
                method=method, kwargs=args)
            argv = self._write.argv[:-2] + ['adapters.greenbone.provisioning_bridge','worker']
            result = self._write.runner(argv, input=json.dumps(payload, allow_nan=False).encode(),
                capture_output=True, timeout=self._write.settings['timeout_seconds']+30, check=False)
            require(result.returncode == 0 and isinstance(result.stdout, bytes), 'Creation worker rejected')
            return acknowledgement(result.stdout, method)
        except Exception:
            raise BridgeError('GMP creation acknowledgement unavailable; do not retry') from None

    def create_target(self, **kwargs):
        return self._create('create_target', kwargs)

    def create_task(self, **kwargs):
        return self._create('create_task', kwargs)


if __name__ == '__main__':
    # Internal isolated container worker only. No host mutation CLI.
    try:
        require(sys.argv[1:] == ['worker'], 'Internal worker invocation required')
        raw = sys.stdin.buffer.read(131073)
        require(0 < len(raw) <= 131072, 'Invalid worker input')
        sys.stdout.buffer.write(worker(json.loads(raw)))
    except Exception:
        raise SystemExit(1) from None
