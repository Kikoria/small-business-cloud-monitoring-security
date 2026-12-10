"""Read-only verification of managed endpoint resources; never submission authority.

Requires a protected journal, trusted planner, authenticated read client and
independent visibility reader. The report is diagnostic, not a reservation or
permission token; a later submitter must repeat all checks under its own authority.
"""
from copy import deepcopy
from adapters.greenbone.inventory import GreenboneInventory
from greenbone_reconciliation import GreenboneReconciler, validate_inventory, validate_bindings, valid_time, valid_revision
from provisioning_state import ProvisioningStore
from state import StateError, digest


def require(ok, message):
    if not ok:
        raise StateError(message)


def projection(inventory):
    return {key: sorted(inventory[key], key=lambda r: r['id'])
            for key in ('scanners', 'scan_configurations', 'port_lists', 'targets', 'tasks')}


class ResourceVerifier:
    def __init__(self, planner, journal, authenticated_client, visibility_reader, *, clock, max_age=60):
        require(type(journal) is ProvisioningStore, 'Provisioning journal required')
        require(callable(clock) and type(max_age) is int and max_age > 0, 'Invalid verification runtime')
        self.planner, self.journal, self.clock, self.max_age = planner, journal, clock, max_age
        self.inventory = GreenboneInventory(authenticated_client, visibility_reader, clock=clock, max_age=max_age)
        self.reconciler = GreenboneReconciler(planner, max_inventory_age_seconds=max_age, clock=clock)

    def _snapshot(self, provider, generation):
        observations = deepcopy(provider())
        plan = self.planner.build_plan(observations, generation)
        require(plan['organization'] == self.journal.scope and plan['configuration_generation'] == generation,
                'Verification scope or generation mismatch')
        require(not self.journal.unresolved_operations(), 'Unresolved provisioning operation')
        bindings = self.journal.bindings()
        inventory = self.inventory.collect()
        reconciliation = self.reconciler.reconcile(plan, observations, inventory, bindings)
        require(self.journal.bindings() == bindings and not self.journal.unresolved_operations(), 'Provisioning state changed')
        return plan, observations, inventory, bindings, reconciliation

    def verify(self, provider, generation):
        """Return a bounded diagnostic of currently observed managed resources.

        No create, modify, delete, start, stop or journal mutation. Any global
        mismatch aborts verification; a withheld endpoint does not authorize
        adoption of resources or suppress other independently verified endpoints.
        """
        require(callable(provider) and valid_revision(generation), 'Invalid verification input')
        first = self._snapshot(provider, generation)
        second = self._snapshot(provider, generation)
        p1, _, i1, b1, r1 = first
        p2, o2, i2, b2, r2 = second
        # Compare stable policy and registry fields, not per-snapshot IDs or clocks.
        stable = ('organization', 'configuration_generation', 'configuration_revision', 'registry_digest',
                  'registry_revisions', 'execution_policy', 'provisioning_policy', 'scheduling_policy', 'concurrency_policy')
        require(all(p1.get(k) == p2.get(k) for k in stable), 'Planning state changed between snapshots')
        require(r1['decisions'] == r2['decisions'] and b1 == b2 and projection(i1) == projection(i2),
                'Resource state changed between snapshots')
        now = self.clock()
        until = min(r1['valid_until'], r2['valid_until'])
        require(valid_time(now) and i1['observed_at'] <= i2['observed_at']
                and r1['created_at'] <= r2['created_at'] <= now < until, 'Verification evidence expired or clock regressed')
        indexes = validate_inventory(i2, now, self.max_age)
        bindings = validate_bindings(b2)
        rows = []
        for d in r2['decisions']:
            status = d['status']
            row = dict(endpoint_id=d['endpoint_id'], endpoint_revision=d['endpoint_revision'], address=d['address'],
                       profile_digest=d['profile_digest'], binding_revision=d['binding_revision'],
                       target_id=d['target_id'], task_id=d['task_id'], status='WITHHELD', reconciliation_status=status,
                       reason=d['reason'], task_status=None, resolved_resources=deepcopy(d['resolved_resources']))
            if status in ('REUSE_TARGET_AND_TASK', 'ASSESSMENT_ACTIVE'):
                binding = bindings[d['endpoint_id']]
                task = indexes['tasks'][binding['task_id']]
                row['task_status'] = task['status']
                row['status'] = 'VERIFIED_IDLE' if status == 'REUSE_TARGET_AND_TASK' else 'VERIFIED_ACTIVE'
            rows.append(row)
        validation = self.planner.validate_plan(p2, o2)
        require(validation['valid'] is True and validation['provisioning_authorized'] is False
                and validation['assessment_execution_authorized'] is False, 'Plan revalidation failed')
        require(self.journal.bindings() == b2 and not self.journal.unresolved_operations(), 'Provisioning state changed')
        finished = self.clock()
        require(valid_time(finished) and now <= finished < until, 'Verification evidence expired')
        report = dict(schema_version=1, purpose='read_only_resource_verification', organization=deepcopy(p2['organization']),
                      configuration_generation=generation, configuration_revision=p2['configuration_revision'],
                      registry_digest=p2['registry_digest'], plan_digest=p2['plan_digest'],
                      reconciliation_digest=r2['reconciliation_digest'], inventory_digest=digest(i2), bindings_digest=digest(b2),
                      first_inventory_digest=digest(i1), verified_at=finished, valid_until=until,
                      active_task_ids=list(r2['active_task_ids']), decisions=rows,
                      resources_modified=False, bindings_modified=False, provisioning_authorized=False,
                      assessment_execution_authorized=False)
        return {**report, 'verification_digest': digest(report)}
