"""Simulation-only scheduled execution coordinator."""
import json
from datetime import datetime, timezone
from assessment_execution_state import ACTIVE, ExecutionError
from assessment_scheduling import daily_occurrence
from greenbone_reconciliation import validate_inventory
from adapters.greenbone.simulated_assessment import SimulatedAssessment
from state import StateError

class AssessmentExecutionCoordinator:
    def __init__(self, planner, reconciler, provisioning, journal, adapter, *, clock, max_inventory_age_seconds):
        if type(adapter) is not SimulatedAssessment:
            raise StateError('Simulation adapter required')
        self.planner, self.reconciler = planner, reconciler
        self.provisioning, self.journal, self.adapter = provisioning, journal, adapter
        self.clock, self.max_age = clock, max_inventory_age_seconds

    def snapshot(self, provider, generation):
        observations = provider()
        plan = self.planner.build_plan(observations, generation)
        scope = plan['organization']
        stored = self.journal.db.execute('SELECT scope FROM metadata').fetchone()[0]
        if scope != self.provisioning.scope or json.loads(stored) != scope:
            raise StateError('Organization mismatch')
        inventory = self.adapter.inventory()
        result = self.reconciler.reconcile(plan, observations, inventory, self.provisioning.bindings())
        return plan, result

    def occurrence(self, plan):
        policy = plan['execution_policy']
        if not (policy['enabled'] and policy['mode'] == 'live'):
            return None
        return daily_occurrence(plan['scheduling_policy'], datetime.fromtimestamp(self.clock(), timezone.utc))

    def capacity(self, plan, result, exclude=None):
        rows = [dict(r) for r in self.journal.db.execute('SELECT * FROM executions') if r['state'] in ACTIVE and r['id'] != exclude]
        external = set(result['active_task_ids']) - {r['task'] for r in rows}
        policy = dict(plan['concurrency_policy'])
        policy['max_active_assessments'] -= len(external)
        if len(rows) >= policy['max_active_assessments']:
            return None
        policy['max_active_assessments_per_endpoint'] = min(policy['max_active_assessments_per_endpoint'], policy['max_active_assessments'])
        return policy

    def refresh_completion(self):
        indexes = validate_inventory(self.adapter.inventory(), self.clock(), self.max_age)
        for row in self.journal.db.execute("SELECT * FROM executions WHERE state IN ('SUBMITTED','ACTIVE')").fetchall():
            report = self.adapter.report(row['report'])
            task = indexes['tasks'].get(row['task'])
            if not report or report['task_id'] != row['task'] or not task or task['trashed'] or task['target_id'] != row['target']:
                continue
            if report['status'] == task['status'] == 'done':
                self.journal.transition(row['id'], 'COMPLETED')
            elif report['status'] == task['status'] == 'running' and row['state'] == 'SUBMITTED':
                self.journal.transition(row['id'], 'ACTIVE')

    def run(self, observation_provider, expected_generation, enrollment_id):
        plan, result = self.snapshot(observation_provider, expected_generation)
        occurrence = self.occurrence(plan)
        outcomes = []
        self.refresh_completion()
        if occurrence:
            for original in result['decisions']:
                endpoint = original['endpoint_id']
                p, r = self.snapshot(observation_provider, expected_generation)
                d = next((x for x in r['decisions'] if x['endpoint_id'] == endpoint), None)
                status = 'WITHHELD'
                if d == original and d['status'] == 'REUSE_TARGET_AND_TASK' and self.occurrence(p) == occurrence and p['configuration_revision'] == plan['configuration_revision']:
                    if any(o['request']['endpoint_id'] == endpoint or o['request']['address'] == d['address'] for o in self.provisioning.unresolved_operations()):
                        outcomes.append(dict(endpoint_id=endpoint,status='UNRESOLVED_PROVISIONING')); continue
                    capacity = self.capacity(p,r)
                    if capacity is None:
                        outcomes.append(dict(endpoint_id=endpoint,status='DEFERRED')); continue
                    request = dict(endpoint_id=endpoint,address=d['address'],task_id=d['task_id'],target_id=d['target_id'],occurrence_id=occurrence['occurrence_id'],configuration_revision=p['configuration_revision'],endpoint_revision=d['endpoint_revision'],binding_revision=d['binding_revision'],valid_until=r['valid_until'],enrollment_id=enrollment_id)
                    try:
                        i = self.journal.reserve(request,capacity)
                    except ExecutionError as error:
                        if str(error) not in ('Global capacity exhausted','Endpoint capacity exhausted','Overlapping active scope','Occurrence already reserved'):
                            raise
                        outcomes.append(dict(endpoint_id=endpoint,status='DEFERRED_OR_DUPLICATE')); continue
                    try:
                        p2,r2 = self.snapshot(observation_provider,expected_generation)
                        d2 = next((x for x in r2['decisions'] if x['endpoint_id'] == endpoint),None)
                        if d2 != d or p2['configuration_revision'] != p['configuration_revision'] or self.occurrence(p2) != occurrence or self.capacity(p2,r2,exclude=i) is None or any(o['request']['endpoint_id'] == endpoint or o['request']['address'] == d['address'] for o in self.provisioning.unresolved_operations()):
                            self.journal.transition(i,'ABORTED_BEFORE_SUBMISSION')
                            outcomes.append(dict(endpoint_id=endpoint,status='CHANGED')); continue
                        self.journal.transition(i,'SUBMISSION_STARTED')
                    except Exception:
                        if self.journal.get(i)['state'] == 'INTENT_RECORDED':
                            self.journal.transition(i,'ABORTED_BEFORE_SUBMISSION')
                        raise
                    try:
                        report = self.adapter.start(d['task_id'])
                        evidence = self.adapter.report(report)
                        indexes = validate_inventory(self.adapter.inventory(),self.clock(),self.max_age)
                        task = indexes['tasks'].get(d['task_id'])
                        if evidence != dict(task_id=d['task_id'],status='running') or not task or task['status'] != 'running' or task['target_id'] != d['target_id'] or task['trashed']:
                            raise StateError('Report verification failed')
                        self.journal.transition(i,'SUBMITTED',report)
                        status = 'SUBMITTED'
                    except Exception:
                        if self.journal.get(i)['state'] == 'SUBMISSION_STARTED':
                            self.journal.transition(i,'SUBMISSION_UNCERTAIN')
                        validate_inventory(self.adapter.inventory(),self.clock(),self.max_age)
                        status = 'SUBMISSION_UNCERTAIN'
                outcomes.append(dict(endpoint_id=endpoint,status=status))
        return dict(outcomes=outcomes,simulation_only=True,assessment_execution_authorized=False)
