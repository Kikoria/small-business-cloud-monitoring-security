"""Serialized external tick for isolated assessment simulation, never live execution.

All cooperating ticks must use the same dedicated execution journal. The caller
owns the protected state directory and authenticates any authority read access.
No operational CLI, scanner connection, provisioning, or scheduler install here.
"""
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from assessment_execution import AssessmentExecutionCoordinator
from assessment_execution_state import ExecutionError
from assessment_planner import valid_time
from greenbone_reconciliation import validate_inventory
from state import StateError, RevisionConflict
from endpoint_identity_collector import check_directory, check_file
from unified_enrollment import discover

PREFIX = 'stage-4.4-simulation:'
DEFER = {'Global capacity exhausted', 'Endpoint capacity exhausted',
         'Overlapping active scope', 'Occurrence already reserved', 'Expired request'}


class UnifiedScheduler(AssessmentExecutionCoordinator):
    """One externally invoked tick. Existing authority, reconciliation and journal.

    Dedicated, local simulation journal only; direct use of the older coordinator
    against this journal concurrently is unsupported. No distributed lock claim.
    """
    @contextmanager
    def _gate(self):
        path = Path(self.journal.db.execute('PRAGMA database_list').fetchone()[2])
        if not path.is_absolute() or not path.is_file():
            raise StateError('Dedicated on-disk execution journal required')
        check_directory(path.parent, private=True)
        check_file(path, private=True)
        gate_path = path.with_name(path.name + '.scheduler-lock.sqlite3')
        check_file(gate_path, private=True)
        try:
            fd = os.open(gate_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        check_file(gate_path, private=True)
        # Separate SQLite lock so execution journal commits survive a killed tick.
        # Never delete this lock database, even on normal completion.
        gate = sqlite3.connect(gate_path.as_uri() + '?mode=rw', uri=True, timeout=0, isolation_level=None)
        try:
            try:
                gate.execute('BEGIN IMMEDIATE')
            except sqlite3.OperationalError as exc:
                raise StateError('Scheduler lock unavailable') from exc
            yield
        finally:
            gate.close()

    def _recover(self):
        rows = self.journal.db.execute('SELECT * FROM executions').fetchall()
        if any(not json.loads(row['request'])['enrollment_id'].startswith(PREFIX) for row in rows):
            raise StateError('Dedicated scheduler journal contains foreign claims')
        recovered = []
        for row in rows:
            status = {'INTENT_RECORDED':'ABORTED_BEFORE_SUBMISSION',
                      'SUBMISSION_STARTED':'SUBMISSION_UNCERTAIN'}.get(row['state'])
            if status:
                self.journal.transition(row['id'], status)
                recovered.append(dict(execution_id=row['id'], state=status))
        return recovered

    def run(self, *args, **kwargs):
        raise StateError('Use serialized run_tick or run_grafana')

    def run_grafana(self, resolver, expected_generation, *, query_url=None, transport=None):
        """Fetch through Stage 4.3 on every revalidation; no cached preview input."""
        store = self.planner._store
        def provider():
            with store._transaction():
                active = store.get_active_configuration()
                if active['generation'] != expected_generation:
                    raise RevisionConflict('Configuration generation conflict')
            kwargs = {} if transport is None else {'transport':transport}
            rows, _ = discover(active['configuration'], resolver, query_url=query_url, clock=self.clock, **kwargs)
            with store._transaction():
                if store.get_active_configuration() != active:
                    raise RevisionConflict('Configuration changed during discovery')
            return rows
        return self.run_tick(provider, expected_generation)

    def run_tick(self, provider, expected_generation):
        with self._gate():
            # Scope and full inventory validation before recovery or submissions.
            plan, result = self.snapshot(provider, expected_generation)
            recovered = self._recover()
            self.refresh_completion()
            occurrence = self.occurrence(plan)
            batch = PREFIX + str(uuid4())
            outcomes = [dict(endpoint_id=d['endpoint_id'], status='WITHHELD', reason=d.get('status'))
                        for d in plan['withheld']]
            for original in result['decisions']:
                endpoint = original['endpoint_id']
                status = 'NOT_DUE' if occurrence is None else 'WITHHELD'
                if occurrence is not None:
                    status = self._attempt(provider, expected_generation, plan, occurrence, original, batch)
                outcomes.append(dict(endpoint_id=endpoint, status=status))
            return dict(schema_version=1, batch_id=batch, occurrence=occurrence,
                        configuration_revision=plan['configuration_revision'], recovered=recovered,
                        outcomes=outcomes, simulation_only=True, provisioning_authorized=False,
                        assessment_execution_authorized=False)

    def _attempt(self, provider, generation, initial, occurrence, original, batch):
        endpoint = original['endpoint_id']
        def current(exclude=None):
            p, r = self.snapshot(provider, generation)
            if p['configuration_revision'] != initial['configuration_revision']:
                raise RevisionConflict('Batch configuration changed')
            d = next((d for d in r['decisions'] if d['endpoint_id']==endpoint), None)
            if d != original or self.occurrence(p) != occurrence:
                return 'CHANGED', p, r, d, None
            if self.journal.db.execute(
                "SELECT 1 FROM executions WHERE endpoint=? AND state IN ('SUBMISSION_STARTED','SUBMISSION_UNCERTAIN')",
                (endpoint,)).fetchone():
                return 'UNRESOLVED_EXECUTION', p, r, d, None
            if d['status'] != 'REUSE_TARGET_AND_TASK':
                return 'WITHHELD', p, r, d, None
            if any(o['request']['endpoint_id']==endpoint or o['request']['address']==d['address']
                   for o in self.provisioning.unresolved_operations()):
                return 'UNRESOLVED_PROVISIONING', p, r, d, None
            if self.journal.db.execute(
                "SELECT 1 FROM executions WHERE endpoint=? AND occurrence=? AND state!='ABORTED_BEFORE_SUBMISSION' AND id!=?",
                (endpoint, occurrence['occurrence_id'], exclude or '')).fetchone():
                return 'ALREADY_CLAIMED', p, r, d, None
            cap = self.capacity(p,r,exclude=exclude)
            return ('READY' if cap is not None else 'DEFERRED'),p,r,d,cap

        status,p,r,d,cap = current()
        if status != 'READY': return status
        request = dict(endpoint_id=endpoint,address=d['address'],task_id=d['task_id'],target_id=d['target_id'],
                       occurrence_id=occurrence['occurrence_id'],configuration_revision=p['configuration_revision'],
                       endpoint_revision=d['endpoint_revision'],binding_revision=d['binding_revision'],
                       valid_until=r['valid_until'],enrollment_id=batch)
        try:
            execution_id = self.journal.reserve(request,cap)
        except ExecutionError as exc:
            if str(exc) in DEFER: return 'DEFERRED_OR_DUPLICATE'
            raise
        try:
            status,p2,r2,d2,cap2 = current(execution_id)
            now = self.clock()
            if status != 'READY' or not valid_time(now) or now >= min(request['valid_until'],r2['valid_until']):
                self.journal.transition(execution_id,'ABORTED_BEFORE_SUBMISSION')
                return 'CHANGED' if status == 'READY' else status
            self.journal.transition(execution_id,'SUBMISSION_STARTED')
        except Exception:
            if self.journal.get(execution_id)['state']=='INTENT_RECORDED':
                self.journal.transition(execution_id,'ABORTED_BEFORE_SUBMISSION')
            raise
        try:
            report = self.adapter.start(d['task_id'])
            evidence = self.adapter.report(report)
            indexes = validate_inventory(self.adapter.inventory(),self.clock(),self.max_age)
            task = indexes['tasks'].get(d['task_id'])
            if evidence != dict(task_id=d['task_id'],status='running') or not task or task['status']!='running' or task['target_id']!=d['target_id'] or task['trashed']:
                raise StateError('Report verification failed')
            self.journal.transition(execution_id,'SUBMITTED',report)
            return 'SUBMITTED'
        except Exception:
            if self.journal.get(execution_id)['state']=='SUBMISSION_STARTED':
                self.journal.transition(execution_id,'SUBMISSION_UNCERTAIN')
            # Endpoint-local uncertain failure can be isolated only if global
            # resource evidence remains valid; otherwise stop the entire tick.
            validate_inventory(self.adapter.inventory(),self.clock(),self.max_age)
            return 'SUBMISSION_UNCERTAIN'
