"""Authorized submission contract; no deployment entry point or credential retrieval.

Embedding service must serialize provisioning and submission for the organization,
use protected stores, trusted enrollment and independent database readers, and a
real authorization provider. A digest echo is NOT an authorization provider.
An accepted GMP acknowledgement is not evidence of a running or completed scan.
"""
from copy import deepcopy
from datetime import datetime, timezone
import json
import xml.etree.ElementTree as ET
from assessment_execution_state import ExecutionStore, ACTIVE, ExecutionError, validate
from assessment_scheduling import daily_occurrence
from greenbone_reconciliation import valid_time, valid_uuid, valid_revision
from resource_verification import ResourceVerifier
from state import StateError, digest


def require(ok, message):
    if not ok:
        raise StateError(message)


def parse_start_response(response):
    """Accept only a single canonical nonzero report UUID in a 202 response."""
    if isinstance(response, (str, bytes)):
        raw = response.encode() if isinstance(response, str) else response
        require(0 < len(raw) <= 65536 and b'<!' not in raw, 'Unsafe acknowledgement XML')
        try:
            response = ET.fromstring(raw)
        except ET.ParseError:
            raise StateError('Malformed acknowledgement') from None
    require(getattr(response, 'tag', None) == 'start_task_response' and response.get('status') == '202', 'Submission acknowledgement not accepted')
    children = list(response)
    require(len(children) == 1 and children[0].tag == 'report_id' and not list(children[0]), 'Invalid report acknowledgement')
    report = children[0].text
    require(valid_uuid(report) and report != '00000000-0000-0000-0000-000000000000', 'Invalid report identifier')
    return report


class AssessmentSubmission:
    """One submission per endpoint and local daily occurrence, using existing stores.

    enroll() supplies independently validated, fresh enrollment evidence with
    organization, enrollment_id, observed_at, valid_until, observations. It
    must not be a caller-supplied untrusted JSON document. authorize(scope,
    envelope) must check actual authority over the exact resource/schedule and
    return the envelope digest, or raise. Neither provider is bundled here.
    A deployment-wide exclusive lock is required around each operation; the
    SQLite journal protects reservations but cannot lock external GMP writers.
    """
    def __init__(self, planner, provisioning, execution, client, visibility_reader, *, clock, max_age=60):
        require(type(execution) is ExecutionStore, 'Execution journal required')
        require(callable(clock) and type(max_age) is int and max_age > 0, 'Invalid submission runtime')
        self.planner, self.provisioning, self.execution, self.client = planner, provisioning, execution, client
        self.clock, self.max_age = clock, max_age
        self.verifier = ResourceVerifier(planner, provisioning, client, visibility_reader, clock=clock, max_age=max_age)
        require(json.loads(execution.db.execute('SELECT scope FROM metadata').fetchone()[0]) == provisioning.scope, 'Journal scope mismatch')

    def _snapshot(self, enroll, generation):
        require(callable(enroll) and valid_revision(generation), 'Invalid enrollment provider or generation')
        batch = deepcopy(enroll())
        require(isinstance(batch, dict) and set(batch) == {'organization','enrollment_id','observed_at','valid_until','observations'}, 'Invalid enrollment evidence')
        now = self.clock()
        require(batch['organization'] == self.provisioning.scope and isinstance(batch['enrollment_id'], str) and bool(batch['enrollment_id'].strip()), 'Enrollment identity mismatch')
        require(valid_time(now) and valid_time(batch['observed_at']) and valid_time(batch['valid_until']) and batch['observed_at'] <= now < batch['valid_until'] and now-batch['observed_at'] < self.max_age, 'Enrollment evidence expired or invalid')
        observations = batch['observations']
        require(isinstance(observations, list), 'Invalid enrollment observations')
        plan = self.planner.build_plan(deepcopy(observations), generation)
        require(plan['configuration_generation'] == generation and plan['organization'] == batch['organization'], 'Plan scope mismatch')
        report = self.verifier.verify(lambda: deepcopy(observations), generation)
        require(all(plan[k] == report[k] for k in ('organization','configuration_generation','configuration_revision','registry_digest')), 'Verification and plan mismatch')
        require(plan['plan_digest'] and report['verification_digest'], 'Missing planning evidence')
        result = self.planner.validate_plan(plan, deepcopy(observations))
        require(result['valid'] is True and result['assessment_execution_authorized'] is False and result['provisioning_authorized'] is False, 'Invalid plan')
        now2 = self.clock()
        until = min(batch['valid_until'],batch['observed_at']+self.max_age,plan['valid_until'],report['valid_until'])
        require(valid_time(now2) and now <= now2 < until, 'Submission evidence expired')
        execution = plan['execution_policy']
        occurrence = None
        if execution['enabled'] is True and execution['mode'] == 'live':
            occurrence = daily_occurrence(plan['scheduling_policy'], datetime.fromtimestamp(now2, timezone.utc))
        if occurrence:
            require(batch['observed_at'] >= datetime.fromisoformat(occurrence['scheduled_at']).timestamp(), 'Enrollment predates scheduled occurrence')
        return batch, plan, report, occurrence, until

    def _request(self, snapshot, endpoint):
        batch, plan, report, occurrence, until = snapshot
        require(occurrence is not None, 'Assessment execution disabled or not due')
        rows = [r for r in report['decisions'] if r['endpoint_id'] == endpoint]
        require(len(rows) == 1 and rows[0]['status'] == 'VERIFIED_IDLE', 'Endpoint resources not verified idle')
        row = rows[0]
        candidates = [c for c in plan['candidates'] if c['endpoint_id'] == endpoint]
        require(len(candidates)==1 and candidates[0]['assessment_eligible'] is True and all(candidates[0][k]==row[k] for k in ('endpoint_revision','address','profile_digest')), 'Candidate changed')
        request = dict(endpoint_id=endpoint, address=row['address'], task_id=row['task_id'], target_id=row['target_id'], occurrence_id=occurrence['occurrence_id'], configuration_revision=plan['configuration_revision'], endpoint_revision=row['endpoint_revision'], binding_revision=row['binding_revision'], valid_until=until, enrollment_id=batch['enrollment_id'])
        validate(request)
        envelope = dict(purpose='scheduled_assessment_submission', organization=deepcopy(batch['organization']), request=request, configuration_generation=plan['configuration_generation'], registry_digest=plan['registry_digest'], enrollment_digest=digest(batch), verified_resource=deepcopy(row), execution_policy=deepcopy(plan['execution_policy']), scheduling_policy=deepcopy(plan['scheduling_policy']), concurrency_policy=deepcopy(plan['concurrency_policy']), scheduled_at=occurrence['scheduled_at'])
        return envelope

    def _capacity(self, snapshot, exclude=None):
        _, plan, report, _, _ = snapshot
        rows = [dict(r) for r in self.execution.db.execute('SELECT * FROM executions') if r['state'] in ACTIVE and r['id'] != exclude]
        require(not any(r['state'] in ('SUBMISSION_STARTED','SUBMISSION_UNCERTAIN','INTENT_RECORDED') for r in rows), 'Unresolved execution operation')
        external = set(report['active_task_ids']) - {r['task'] for r in rows}
        policy = deepcopy(plan['concurrency_policy'])
        limit, per = policy['max_active_assessments'], policy['max_active_assessments_per_endpoint']
        require(type(limit) is int and type(per) is int and 0 < per <= limit and policy['prevent_overlapping_target_scope'] is True, 'Invalid concurrency policy')
        policy['max_active_assessments'] = limit-len(external)
        require(len(rows)<policy['max_active_assessments'], 'Global capacity exhausted')
        policy['max_active_assessments_per_endpoint'] = min(per, policy['max_active_assessments'])
        return policy

    def preview(self, enroll, generation, endpoint):
        snap = self._snapshot(enroll, generation)
        envelope = self._request(snap, endpoint)
        self._capacity(snap)
        return dict(envelope=envelope, authorization_digest=digest(envelope), assessment_execution_authorized=False)

    def submit(self, enroll, generation, endpoint, *, authorize):
        require(callable(authorize), 'Trusted submission authority required')
        first = self._snapshot(enroll, generation)
        envelope = self._request(first, endpoint)
        request = envelope['request']
        scope = deepcopy(self.provisioning.scope)
        cap = self._capacity(first)
        require(authorize(deepcopy(scope),deepcopy(envelope)) == digest(envelope), 'Exact submission authorization required')
        execution_id = self.execution.reserve(request, cap)
        try:
            require(authorize(deepcopy(scope),deepcopy(envelope)) == digest(envelope), 'Submission authorization withdrawn')
            second = self._snapshot(enroll, generation)
            refreshed = self._request(second, endpoint)
            # The evidence may refresh its expiry, but cannot change scope or
            # any authorized request field. Preserve the original shorter bound.
            require(self.clock() < min(request['valid_until'], refreshed['request']['valid_until']), 'Submission evidence expired')
            refreshed['request']['valid_until'] = request['valid_until']
            require(refreshed == envelope, 'Authorized submission scope changed')
            self._capacity(second, exclude=execution_id)
            require(self.clock() < min(request['valid_until'],second[-1]), 'Submission evidence expired')
            self.execution.transition(execution_id, 'SUBMISSION_STARTED')
        except BaseException:
            if self.execution.get(execution_id)['state'] == 'INTENT_RECORDED':
                self.execution.transition(execution_id,'ABORTED_BEFORE_SUBMISSION')
            raise
        try:
            report_id = parse_start_response(self.client.start_task(request['task_id']))
            self.execution.transition(execution_id, 'SUBMITTED', report_id)
        except BaseException as exc:
            if self.execution.get(execution_id)['state'] == 'SUBMISSION_STARTED':
                self.execution.transition(execution_id,'SUBMISSION_UNCERTAIN')
            if not isinstance(exc, Exception):
                raise
            return dict(status='SUBMISSION_UNCERTAIN',execution_id=execution_id,report_id=None)
        return dict(status='SUBMITTED',execution_id=execution_id,report_id=report_id)

    def run_batch(self, enroll, generation, *, authorize):
        """Process dynamically eligible endpoints under the deployment lock.

        Stop on an uncertain or unresolved submission. Already-reserved daily
        occurrences are not retried. Each endpoint receives fresh evidence and
        separate authorization through submit().
        """
        require(callable(authorize), 'Trusted submission authority required')
        initial = self._snapshot(enroll, generation)
        if initial[3] is None:
            return dict(status='NOT_DUE', outcomes=[])
        outcomes = []
        # Never silently report a complete batch while an earlier request is uncertain.
        if self.execution.db.execute("SELECT 1 FROM executions WHERE state IN ('INTENT_RECORDED','SUBMISSION_STARTED','SUBMISSION_UNCERTAIN')").fetchone():
            return dict(status='UNRESOLVED_EXECUTION', outcomes=outcomes)
        def same_enrollment():
            value = deepcopy(enroll())
            require(value == initial[0], 'Batch enrollment changed')
            return value
        for row in initial[2]['decisions']:
            if row['status'] != 'VERIFIED_IDLE':
                continue
            endpoint = row['endpoint_id']
            current = self._snapshot(same_enrollment, generation)
            require(current[3] == initial[3] and current[1]['configuration_revision'] == initial[1]['configuration_revision'] and current[1]['registry_digest'] == initial[1]['registry_digest'] and current[0] == initial[0], 'Batch enrollment or policy changed')
            if self.execution.db.execute("SELECT 1 FROM executions WHERE endpoint=? AND occurrence=? AND state!='ABORTED_BEFORE_SUBMISSION'", (endpoint, current[3]['occurrence_id'])).fetchone():
                outcomes.append(dict(endpoint_id=endpoint,status='ALREADY_RESERVED'))
                continue
            try:
                result = self.submit(same_enrollment, generation, endpoint, authorize=authorize)
            except (ExecutionError, StateError) as exc:
                if str(exc) not in ('Global capacity exhausted','Endpoint capacity exhausted','Overlapping active scope','Occurrence already reserved','Unresolved execution operation'):
                    raise
                outcomes.append(dict(endpoint_id=endpoint,status='DEFERRED'))
                return dict(status='DEFERRED',outcomes=outcomes)
            outcomes.append(dict(endpoint_id=endpoint,**result))
            if result['status'] == 'SUBMISSION_UNCERTAIN':
                return dict(status='SUBMISSION_UNCERTAIN',outcomes=outcomes)
        return dict(status='COMPLETE',outcomes=outcomes)
