"""Bounded integration cycle for the installed assessment lifecycle.

The embedding deployment must supply a protected, organization-wide lock, an
independently validated enrollment provider, authenticated GMP and SQL clients,
and real authorization providers. No CLI, credential retrieval, timer or default
permission grants. A cycle is resumable, not an atomic external transaction.
"""
from copy import deepcopy
import json
from assessment_completion import AssessmentCompletion
from assessment_execution_state import ACTIVE, ExecutionStore
from assessment_submission import AssessmentSubmission
from greenbone_reconciliation import valid_revision, valid_time
from provisioning_state import ProvisioningStore
from report_retrieval import ReportRetrieval
from reporting import ReportArchive
from target_operation import TargetOperationCoordinator
from task_operation import TaskOperationCoordinator
from state import digest

TERMINAL = ('COMPLETED', 'STOPPED', 'INTERRUPTED')
UNRESOLVED = ('INTENT_RECORDED', 'SUBMISSION_STARTED', 'SUBMISSION_UNCERTAIN')

class CycleError(RuntimeError):
    pass


def require(ok, message):
    if not ok:
        raise CycleError(message)


class AssessmentCycle:
    def __init__(self, planner, provisioning, execution, archive, client,
                 visibility_reader, *, clock, lock, max_age=60):
        require(type(provisioning) is ProvisioningStore and type(execution) is ExecutionStore
                and type(archive) is ReportArchive, 'Protected stores required')
        scope = json.loads(execution.db.execute('SELECT scope FROM metadata').fetchone()[0])
        require(scope == provisioning.scope == archive.scope, 'Cycle scope mismatch')
        require(callable(lock) and callable(clock) and callable(visibility_reader)
                and type(max_age) is int and max_age > 0, 'Invalid cycle dependencies')
        self.scope, self.lock, self.clock, self.max_age = deepcopy(scope), lock, clock, max_age
        self.provisioning, self.execution, self.archive = provisioning, execution, archive
        self.targets = TargetOperationCoordinator(planner, provisioning, client, visibility_reader, clock=clock, max_age=max_age)
        self.tasks = TaskOperationCoordinator(planner, provisioning, client, visibility_reader, clock=clock, max_age=max_age)
        self.submission = AssessmentSubmission(planner, provisioning, execution, client, visibility_reader, clock=clock, max_age=max_age)
        self.completion = AssessmentCompletion(execution, client, clock=clock, max_age=max_age)
        self.retrieval = ReportRetrieval(execution, client, clock=clock, max_age=max_age)

    def _rows(self):
        return [dict(r) for r in self.execution.db.execute('SELECT * FROM executions ORDER BY id')]

    def _authorize_read(self, authorize, row, purpose):
        request = dict(purpose=purpose, execution_id=row['id'], endpoint_id=row['endpoint'],
                       report_id=row['report'], task_id=row['task'], target_id=row['target'],
                       address=row['address'], state=row['state'], occurrence_id=row['occurrence'])
        require(authorize(deepcopy(self.scope), deepcopy(request)) == digest(request), 'Report access denied')
        require(self.execution.get(row['id']) == row, 'Execution changed during report authorization')

    def run(self, enroll, generation, *, authorize_target, authorize_task,
            authorize_submission, authorize_report, include_incomplete=False):
        """One serialized cycle. Poll/archive first, then provision and submit.

        A fresh, immutable enrollment batch is required for new operations.
        Unverified tracking, report retrieval failures, unresolved submissions or
        provisioning block new mutations. No automatic retry of mutations.
        An archive retry after a read-only retrieval failure is safe. Exceptions
        propagate with no claim that earlier stages rolled back.
        """
        require(valid_revision(generation) and type(include_incomplete) is bool
                and all(callable(x) for x in (enroll, authorize_target, authorize_task,
                                             authorize_submission, authorize_report)), 'Invalid cycle providers')
        result = dict(status='IN_PROGRESS', tracking=[], reports=[], targets=None, tasks=None,
                      submission=None, cycle_grants_assessment_authority=False)
        def finish(status):
            result['status'] = status
            return result
        with self.lock():
            blocked = False
            for row in self._rows():
                if row['state'] in UNRESOLVED:
                    blocked = True
                elif row['state'] in ('SUBMITTED', 'ACTIVE'):
                    self._authorize_read(authorize_report, row, 'track_assessment')
                    outcome = self.completion.poll(row['id'])
                    result['tracking'].append(dict(execution_id=row['id'], status=outcome['status']))
                    if outcome['status'] not in ('PENDING', 'ACTIVE', *TERMINAL):
                        blocked = True
            for row in self._rows():
                if row['state'] not in TERMINAL:
                    continue
                if row['state'] != 'COMPLETED' and not include_incomplete:
                    continue
                self._authorize_read(authorize_report, row, 'archive_assessment_report')
                if self.archive.db.execute('SELECT 1 FROM reports WHERE execution_id=?', (row['id'],)).fetchone():
                    stored = self.archive.read(row['id']).manifest
                    require(all(stored[k] == row[v] for k,v in (('execution_id','id'),('report_id','report'),('endpoint_id','endpoint'),('task_id','task'),('target_id','target'),('address','address'),('terminal_state','state'),('occurrence_id','occurrence'))), 'Archived execution mismatch')
                    request = json.loads(row['request'])
                    require(all(stored[k] == request[k] for k in ('configuration_revision','endpoint_revision','binding_revision','enrollment_id')), 'Archived request mismatch')
                    status = 'ALREADY_STORED'
                else:
                    report = self.retrieval.retrieve(row['id'], include_incomplete=include_incomplete)
                    self._authorize_read(authorize_report, row, 'archive_assessment_report')
                    status = self.archive.publish(report)
                result['reports'].append(dict(execution_id=row['id'], status=status))
            if blocked or any(r['state'] in UNRESOLVED for r in self._rows()):
                return finish('EXECUTION_BLOCKED')
            if self.provisioning.unresolved_operations():
                return finish('PROVISIONING_BLOCKED')
            initial = deepcopy(enroll())
            def same_enrollment():
                value = deepcopy(enroll())
                require(value == initial and isinstance(value, dict) and set(value) == {'organization','enrollment_id','observed_at','valid_until','observations'}, 'Enrollment changed or invalid')
                now = self.clock()
                require(value['organization'] == self.scope and isinstance(value['enrollment_id'], str) and bool(value['enrollment_id'].strip()) and isinstance(value['observations'], list)
                        and all(valid_time(t) for t in (now, value['observed_at'], value['valid_until']))
                        and value['observed_at'] <= now < value['valid_until'] and now-value['observed_at'] < self.max_age, 'Enrollment expired or invalid')
                return value
            def observations():
                return same_enrollment()['observations']
            same_enrollment()
            result['targets'] = self.targets.run_batch(observations, generation, authorize=authorize_target)
            if result['targets']['status'] not in ('COMPLETE', 'POLICY_DISABLED') or self.provisioning.unresolved_operations():
                return finish('TARGET_BLOCKED')
            result['tasks'] = self.tasks.run_batch(observations, generation, authorize=authorize_task)
            if result['tasks']['status'] not in ('COMPLETE', 'POLICY_DISABLED') or self.provisioning.unresolved_operations():
                return finish('TASK_BLOCKED')
            result['submission'] = self.submission.run_batch(same_enrollment, generation, authorize=authorize_submission)
            status = result['submission']['status']
            require(status in ('COMPLETE','NOT_DUE','DEFERRED','SUBMISSION_UNCERTAIN','UNRESOLVED_EXECUTION'), 'Unexpected submission outcome')
            # A completed cycle is not a completed scan. Report polling resumes next cycle.
            return finish({'COMPLETE':'CYCLE_COMPLETE','NOT_DUE':'NOT_DUE','DEFERRED':'DEFERRED',
                           'SUBMISSION_UNCERTAIN':'EXECUTION_BLOCKED','UNRESOLVED_EXECUTION':'EXECUTION_BLOCKED'}[status])
