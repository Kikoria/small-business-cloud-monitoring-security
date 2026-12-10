"""Task-only service integration; no deployment launcher or credential retrieval.

The embedding service must supply an authenticated GMP client, a trusted
independent visibility reader, a protected journal, and a real authorization
provider. The provider is a trust boundary, not a new permission authority.
A development plan or an enabled policy alone is never submission authority.
"""
from copy import deepcopy
from adapters.greenbone.inventory import GreenboneInventory
from adapters.greenbone.task_provisioning import prepare_task, verify_created_task
from greenbone_reconciliation import GreenboneReconciler, valid_time
from provisioning_state import ProvisioningStore
from state import StateError, digest


def require(ok, message):
    if not ok:
        raise StateError(message)


def request_for(plan, result, decision):
    resources = decision['resolved_resources']
    return dict(endpoint_id=decision['endpoint_id'], endpoint_revision=decision['endpoint_revision'],
                address=decision['address'], profile_digest=decision['profile_digest'],
                configuration_generation=plan['configuration_generation'],
                configuration_revision=plan['configuration_revision'],
                reconciliation_digest=result['reconciliation_digest'], valid_until=result['valid_until'],
                resource_kind='task', expected_binding_revision=decision['binding_revision'],
                resource_specification=dict(target_id=decision['target_id'], scanner_id=resources['scanner_id'],
                    scan_configuration_id=resources['scan_configuration_id'], schedule_id=None))


def projection(inventory):
    return {k: sorted(inventory[k], key=lambda x: x['id'])
            for k in ('scanners','scan_configurations','port_lists','targets','tasks')}


class TaskOperationCoordinator:
    """Reuse planning, reconciliation and journal; only create_task can mutate GMP.

    authorize(scope, request) must independently authorize the exact request and
    return its digest, or raise. The caller must provision this callback within
    a protected service. Do not expose this interface to untrusted callers or
    substitute a digest echo. No provider is bundled. All tests use synthetic
    providers and GMP clients, never the operational journal.
    """
    def __init__(self, planner, journal, authenticated_client, visibility_reader, *, clock, max_age=60):
        require(type(journal) is ProvisioningStore, 'Provisioning journal required')
        require(callable(clock) and type(max_age) is int and max_age > 0, 'Invalid runtime clock or age')
        self.planner, self.journal = planner, journal
        self.client = authenticated_client
        self.clock, self.max_age = clock, max_age
        self.inventory = GreenboneInventory(authenticated_client, visibility_reader, clock=clock, max_age=max_age)
        self.reconciler = GreenboneReconciler(planner, max_inventory_age_seconds=max_age, clock=clock)

    def _snapshot(self, provider, generation):
        observations = provider()
        plan = self.planner.build_plan(observations, generation)
        require(plan['organization'] == self.journal.scope, 'Journal scope mismatch')
        require(plan['configuration_generation'] == generation, 'Configuration generation mismatch')
        inventory = self.inventory.collect()
        result = self.reconciler.reconcile(plan, observations, inventory, self.journal.bindings())
        return plan, result, inventory

    def _decision(self, result, endpoint_id):
        decisions = [d for d in result['decisions'] if d['endpoint_id'] == endpoint_id]
        require(len(decisions) == 1, 'Endpoint absent or ambiguous')
        return decisions[0]

    def _eligible(self, plan, decision):
        policy = plan['provisioning_policy']
        require(policy['enabled'] is True and policy['automatic_tasks'] is True, 'Task provisioning policy disabled')
        require(decision['target_action'] == 'reuse' and decision['task_action'] == 'create' and decision['status'] == 'CREATE_TASK'
                and decision['target_id'] is not None and decision['task_id'] is None and decision['binding_revision'] is not None, 'Task creation not eligible')
        require(not self.journal.unresolved_operations(), 'Unresolved provisioning operation')

    def preview(self, provider, generation, endpoint_id):
        """Read only. No journal reservation or GMP mutation."""
        plan, result, inventory = self._snapshot(provider, generation)
        decision = self._decision(result, endpoint_id)
        self._eligible(plan, decision)
        request = request_for(plan, result, decision)
        args = prepare_task(self.journal.scope, request, inventory, self.journal.bindings(), now=self.clock(), max_age=self.max_age)
        return dict(request=request, request_digest=digest(request), arguments=args,
                    provisioning_authorized=False, assessment_execution_authorized=False)

    def submit(self, provider, generation, endpoint_id, *, authorize):
        """One task only. Never retry a submission or start a scan.

        Requires deployment-level serialization and trusted authorization provider.
        Recheck current evidence after authorization and reservation. Any post-
        boundary error leaves a durable unresolved operation and stops the call.
        """
        require(callable(authorize), 'Trusted authorization provider required')
        require(not self.journal.unresolved_operations(), 'Unresolved provisioning operation')
        plan, result, before = self._snapshot(provider, generation)
        decision = self._decision(result, endpoint_id)
        self._eligible(plan, decision)
        request = request_for(plan, result, decision)
        scope = deepcopy(self.journal.scope)
        args = prepare_task(scope, request, before, self.journal.bindings(), now=self.clock(), max_age=self.max_age)
        # The trusted provider must check the whole scope/request, not just the hash.
        require(authorize(deepcopy(scope), deepcopy(request)) == digest(request), 'Exact task authorization required')
        op = self.journal.reserve(request)['operation_id']
        try:
            # Refresh authorization before the final evidence snapshot.
            require(authorize(deepcopy(scope), deepcopy(request)) == digest(request), 'Task authorization changed')
            p2, r2, i2 = self._snapshot(provider, generation)
            d2 = self._decision(r2, endpoint_id)
            require(d2 == decision and p2['configuration_revision'] == plan['configuration_revision']
                    and p2['provisioning_policy'] == plan['provisioning_policy']
                    and projection(i2) == projection(before), 'Task reconciliation changed')
            now = self.clock()
            require(valid_time(now) and now < r2['valid_until'], 'Fresh reconciliation expired')
            require(prepare_task(scope, request, i2, self.journal.bindings(), now=now, max_age=self.max_age) == args,
                    'Prepared task changed')
            require({o['operation_id'] for o in self.journal.unresolved_operations()} == {op}, 'Concurrent unresolved provisioning operation')
            self.journal.mark_submission_started(op)
        except BaseException:
            if self.journal.operation(op)['state'] == 'INTENT_RECORDED':
                self.journal.abort_before_submission(op, 'Task pre-submission validation failed')
            raise
        try:
            response = self.client.create_task(**args)
            after = self.inventory.collect()
            evidence = verify_created_task(scope, request, i2, after, self.journal.bindings(), response,
                                             now=self.clock(), max_age=self.max_age)
            self.journal.record_verified(op, evidence['resource_id'], evidence['specification'])
        except BaseException as exc:
            if self.journal.operation(op)['state'] == 'SUBMISSION_STARTED':
                self.journal.mark_uncertain(op, 'Task submission or verification failed')
            if not isinstance(exc, Exception):
                raise
            return dict(status='OUTCOME_UNCERTAIN', operation_id=op,
                        assessment_execution_authorized=False)
        return dict(status='VERIFIED', operation_id=op, task_id=evidence['resource_id'],
                    assessment_execution_authorized=False)

    def run_batch(self, provider, generation, *, authorize):
        """Discover eligible endpoints; stop on an uncertain or rejected operation.

        No target creation or scan submission. Every task is independently
        replanned and authorized through submit(), and prior bindings are reused
        by reconciliation rather than adopted by name.
        """
        require(callable(authorize), 'Trusted authorization provider required')
        plan, result, _ = self._snapshot(provider, generation)
        policy = plan['provisioning_policy']
        outcomes = []
        if policy['enabled'] is not True or policy['automatic_tasks'] is not True:
            return dict(status='POLICY_DISABLED', outcomes=outcomes, assessment_execution_authorized=False)
        for decision in result['decisions']:
            if decision['status'] != 'CREATE_TASK':
                continue
            outcome = self.submit(provider, generation, decision['endpoint_id'], authorize=authorize)
            outcomes.append(dict(endpoint_id=decision['endpoint_id'], **outcome))
            if outcome['status'] == 'OUTCOME_UNCERTAIN':
                return dict(status='OUTCOME_UNCERTAIN', outcomes=outcomes, assessment_execution_authorized=False)
        return dict(status='COMPLETE', outcomes=outcomes, assessment_execution_authorized=False)
