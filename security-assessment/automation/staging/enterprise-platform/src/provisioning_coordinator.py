"""Development-only coordinator; accepts only the in-memory adapter."""
from state import StateError, digest
from greenbone_reconciliation import validate_inventory
from adapters.greenbone.simulated import SimulatedGreenbone


class ProvisioningCoordinator:
    def __init__(self, planner, reconciler, journal, adapter, *, clock, max_inventory_age_seconds):
        if type(adapter) is not SimulatedGreenbone:
            raise StateError('Simulation adapter required')
        self.planner, self.reconciler = planner, reconciler
        self.journal, self.adapter = journal, adapter
        self.clock, self.max_age = clock, max_inventory_age_seconds

    def _snapshot(self, observations, generation):
        plan = self.planner.build_plan(observations, generation)
        if plan['organization'] != self.journal.scope:
            raise StateError('Journal organization mismatch')
        inventory = self.adapter.inventory()
        result = self.reconciler.reconcile(plan, observations, inventory, self.journal.bindings())
        return plan, result, inventory

    @staticmethod
    def _request(plan, result, decision, kind):
        resources = decision['resolved_resources']
        if kind == 'target':
            spec = dict(hosts=[decision['address']], excluded_hosts=[], port_list_id=resources['port_list_id'], alive_test=resources['alive_test'], credential_ids=[])
        else:
            spec = dict(target_id=decision['target_id'], scanner_id=resources['scanner_id'], scan_configuration_id=resources['scan_configuration_id'], schedule_id=None)
        return dict(endpoint_id=decision['endpoint_id'], endpoint_revision=decision['endpoint_revision'], address=decision['address'], profile_digest=decision['profile_digest'], configuration_generation=plan['configuration_generation'], configuration_revision=plan['configuration_revision'], reconciliation_digest=result['reconciliation_digest'], valid_until=result['valid_until'], resource_kind=kind, expected_binding_revision=decision['binding_revision'] or 0, resource_specification=spec)

    def run(self, observation_provider, expected_generation):
        observations = observation_provider()
        plan, result, _ = self._snapshot(observations, expected_generation)
        initial = {d['endpoint_id']: d for d in result['decisions']}
        outcomes = []
        for endpoint_id, original in initial.items():
            status = 'WITHHELD'
            for kind in ('target', 'task'):
                observations = observation_provider()
                plan, result, inventory = self._snapshot(observations, expected_generation)
                decision = next((d for d in result['decisions'] if d['endpoint_id'] == endpoint_id), None)
                if decision is None or any(decision[k] != original[k] for k in ('endpoint_revision', 'address', 'profile_digest')):
                    status = 'ELIGIBILITY_CHANGED'
                    break
                if any(o['request']['endpoint_id'] == endpoint_id or o['request']['address'] == decision['address'] for o in self.journal.unresolved_operations()):
                    status = 'UNRESOLVED_OPERATION'
                    break
                action = decision[kind + '_action']
                if action == 'withhold':
                    status = 'WITHHELD'
                    break
                if action == 'reuse':
                    status = 'REUSED'
                    continue
                policy = plan['provisioning_policy']
                if not (policy['enabled'] and policy['automatic_' + kind + 's']):
                    status = 'POLICY_DISABLED'
                    break
                request = self._request(plan, result, decision, kind)
                name = 'managed-' + digest(plan['organization'])[:16] + '-' + endpoint_id + '-' + kind
                if any(r['name'] == name for r in inventory[kind + 's']):
                    status = 'NAME_CONFLICT'
                    break
                operation = self.journal.reserve(request)
                oid = operation['operation_id']
                try:
                    fresh = observation_provider()
                    p2, r2, i2 = self._snapshot(fresh, expected_generation)
                    d2 = next((d for d in r2['decisions'] if d['endpoint_id'] == endpoint_id), None)
                    if d2 != decision or p2['configuration_revision'] != plan['configuration_revision'] or p2['provisioning_policy'] != policy or any(r['name'] == name for r in i2[kind + 's']):
                        self.journal.abort_before_submission(oid, 'Reconciliation changed')
                        status = 'ELIGIBILITY_CHANGED'
                        break
                    self.journal.mark_submission_started(oid)
                except Exception:
                    if self.journal.operation(oid)['state'] == 'INTENT_RECORDED':
                        self.journal.abort_before_submission(oid, 'Pre-submission validation failed')
                    raise
                try:
                    rid = self.adapter.create(kind, name, request['resource_specification'])
                    verified = self.adapter.inventory()
                    indexes = validate_inventory(verified, self.clock(), self.max_age)
                    record = indexes[kind + 's'].get(rid)
                    if record is None or record['trashed'] or record['name'] != name or any(r['id'] == rid for r in i2[kind + 's']):
                        raise StateError('Resource readback mismatch')
                    spec = {k: record[k] for k in request['resource_specification']}
                    self.journal.record_verified(oid, rid, spec)
                    status = 'VERIFIED'
                except Exception:
                    if self.journal.operation(oid)['state'] == 'SUBMISSION_STARTED':
                        self.journal.mark_uncertain(oid, 'Simulation submission or verification failed')
                    # Global inventory must still be trusted before proceeding.
                    validate_inventory(self.adapter.inventory(), self.clock(), self.max_age)
                    status = 'OUTCOME_UNCERTAIN'
                    break
            outcomes.append(dict(endpoint_id=endpoint_id, status=status))
        return dict(outcomes=outcomes, operational_policy_authorized=False, provisioning_authorized=False, assessment_execution_authorized=False, simulation_only=True)
