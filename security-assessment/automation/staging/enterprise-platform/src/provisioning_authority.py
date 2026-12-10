"""Exact creation-request authority for a protected embedding service.

Requires real authenticated principal, independent inventory and effective-access
verifier. No live verifier, trust provisioning, launcher or scan submission here.
"""
from copy import deepcopy
import time
from assessment_planner import AssessmentPlanner
from configuration_authority import ConfigurationAuthorityStore
from adapters.greenbone.inventory import GreenboneInventory
from greenbone_reconciliation import GreenboneReconciler, valid_time
from provisioning_state import ProvisioningStore, validate_scope, validate_request
from target_operation import request_for as target_request
from task_operation import request_for as task_request
from state import require, digest, valid_text

PERMISSION = 'provisioning.creation.authorize'


class CreationAuthority:
    """Single exact operation, twice authenticated before submission.

    Trusted embedding supplies an effective_access(scope, request, username)
    verifier that independently verifies CURRENT Greenbone command and resource
    access and returns the documented bound receipt, or raises. A fixture or
    login success is not an operational verifier. The verifier and credential
    must be bound to the same live provisioning identity by the deployment.
    confirm(request, digest) is a protected operator confirmation, not a public
    input endpoint. It runs only once; all authority checks run on both calls.
    """
    def __init__(self, store, journal, credential, observations, inventory,
                 effective_access, confirm, *, username, expected_actor,
                 clock=time.time, max_age=60):
        require(isinstance(store, ConfigurationAuthorityStore) and
                type(journal) is ProvisioningStore and store.organization == journal.scope,
                'Matching configuration and provisioning authority required')
        require(type(inventory) is GreenboneInventory and all(callable(x) for x in
                (observations, effective_access, confirm, clock)), 'Trusted live providers required')
        require(valid_text(username) and valid_text(expected_actor) and
                type(max_age) is int and 0 < max_age <= 60 and inventory.max_age <= max_age, 'Invalid authority deployment')
        self.store, self.journal, self.credential = store, journal, credential
        self.observations, self.inventory = observations, inventory
        self.access, self.confirm = effective_access, confirm
        self.username, self.actor, self.clock, self.max_age = username, expected_actor, clock, max_age
        self.planner = AssessmentPlanner(store, clock=clock)
        self.reconciler = GreenboneReconciler(self.planner, clock=clock, max_inventory_age_seconds=max_age)
        self._request = None
        self._operation = None
        self._closed = False

    def _principal(self, request):
        principal, started = self.store._authenticate_configuration_actor(
            self.credential, PERMISSION, 'Authorize exact provisioning creation request')
        require(principal.subject == self.actor and principal.permissions == frozenset({PERMISSION}),
                'Unexpected provisioning authorizer or permissions')
        with self.store._transaction():
            active = self.store.get_active_configuration()
            require((active['generation'], active['revision']) ==
                    (request['configuration_generation'], request['configuration_revision']), 'Active configuration changed')
            record = self.store.get_endpoint(request['endpoint_id'])
            require(record['revision'] == request['endpoint_revision'] and record['identity_verified'] is True
                    and record['authorization'] == 'approved' and record['approved_address'] == request['address'],
                    'Endpoint authorization changed')
            require(all(x['actor'] != principal.subject for x in self.store.list_events(request['endpoint_id'])),
                    'Independent endpoint actor required')
            # A configuration approver/activator/registrant cannot also authorize creation.
            for table in ('configuration_approvals', 'configuration_activations', 'configuration_registrations'):
                if self.store.db.execute('SELECT 1 FROM sqlite_master WHERE type=\'table\' AND name=?',(table,)).fetchone():
                    require(self.store.db.execute('SELECT 1 FROM '+table+' WHERE actor=? AND revision=?',
                            (principal.subject, active['revision'])).fetchone() is None, 'Independent configuration actor required')
            policy = active['configuration']['assessment-policy.json']['provisioning']
            require(policy['enabled'] is True and policy['automatic_'+request['resource_kind']+'s'] is True
                    and policy['require_managed_resource_ownership'] is True and policy['automatic_deletion'] is False
                    and policy['adopt_existing_resources'] is False, 'Creation policy not enabled or unsupported')
            self.store._check_expiration(principal, started)
        return principal, active, record

    def _pending(self, h):
        pending = self.journal.unresolved_operations()
        if self._request is None:
            require(not pending, 'Unresolved operation blocks authorization')
        else:
            require(self._request == h and len(pending) == 1 and pending[0]['state'] == 'INTENT_RECORDED'
                    and pending[0]['request_digest'] == h, 'Exact reservation required')
        return pending

    def __call__(self, scope, request):
        try:
            require(not self._closed and self._operation is None, 'Creation authority is single-use')
            validate_scope(scope); validate_request(request)
            h = digest(request)
            require(scope == self.journal.scope and self.clock() < request['valid_until'], 'Creation scope or freshness mismatch')
            pending = self._pending(h)
            principal, active, record = self._principal(request)
            observations = self.observations()
            plan = self.planner.build_plan(observations, active['generation'])
            inventory = self.inventory.collect()
            result = self.reconciler.reconcile(plan, observations, inventory, self.journal.bindings())
            decisions = [d for d in result['decisions'] if d['endpoint_id'] == request['endpoint_id']]
            require(len(decisions) == 1, 'Endpoint missing or ambiguous')
            decision = decisions[0]; kind = request['resource_kind']
            require(decision['status'] == ('CREATE_TARGET_AND_TASK' if kind == 'target' else 'CREATE_TASK')
                    and decision[kind+'_action'] == 'create', 'Creation no longer eligible')
            fresh = (target_request if kind == 'target' else task_request)(plan, result, decision)
            # Reconciliation IDs and times are regenerated by independent collection.
            # The original full digest is bound by exact operator confirmation and reservation.
            require(all(fresh[k] == v for k,v in request.items() if k not in ('reconciliation_digest','valid_until')),
                    'Independent request specification mismatch')
            if self._request is None:
                require(self.confirm(deepcopy(request), h) is True, 'Exact operator confirmation declined')
            receipt = self.access(deepcopy(scope), deepcopy(request), self.username)
            now = self.clock()
            require(type(receipt) is dict and set(receipt) == {'organization','request_digest','username','observed_at','effective_access_verified'},
                    'Invalid effective-access receipt')
            require(receipt['organization'] == scope and receipt['request_digest'] == h and receipt['username'] == self.username
                    and receipt['effective_access_verified'] is True and valid_time(receipt['observed_at'])
                    and 0 <= now-receipt['observed_at'] <= self.max_age, 'Effective access not established for exact request')
            p2, a2, r2 = self._principal(request)
            now = self.clock()
            require(p2.subject == principal.subject and a2 == active and r2 == record and self._pending(h) == pending
                    and valid_time(now) and now < min(request['valid_until'], fresh['valid_until'], principal.expires_at, p2.expires_at)
                    and 0 <= now-receipt['observed_at'] <= self.max_age, 'Authorization evidence changed or expired')
            if pending:
                # Record the independently authenticated decision before the
                # coordinator can cross its durable submission boundary.
                with self.journal._transaction():
                    require(self._pending(h) == pending, 'Reservation changed before authorization audit')
                    require(self.clock() < min(request['valid_until'], fresh['valid_until'], p2.expires_at),
                            'Authorization expired before audit')
                    self.journal._audit(pending[0]['operation_id'], 'CREATION_AUTHORIZED', {
                        'request_digest': h, 'actor': p2.subject,
                        'configuration_generation': request['configuration_generation'],
                        'configuration_revision': request['configuration_revision'],
                        'effective_access_receipt_digest': digest(receipt),
                        'provisioning_username': self.username,
                        'assessment_execution_authorized': False})
                    require(self.clock() < min(request['valid_until'], fresh['valid_until'], p2.expires_at),
                            'Authorization expired during audit')
            self._request = h
            self._operation = pending[0]['operation_id'] if pending else None
            return h
        except BaseException:
            self._closed = True
            raise
