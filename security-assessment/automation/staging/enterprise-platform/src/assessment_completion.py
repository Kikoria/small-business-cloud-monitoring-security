"""Read-only GMP report status tracking for durable assessment reservations.

No scan submission, retry, resumption, cancellation or result publication.
Caller supplies a trusted authenticated reader and protected execution journal.
Completion denotes Greenbone's terminal run status, not vulnerability coverage.
"""
from datetime import datetime
import math
import json
import xml.etree.ElementTree as ET
from assessment_execution_state import ExecutionStore, ACTIVE, validate
from greenbone_reconciliation import valid_time, valid_uuid


class CompletionError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise CompletionError(message)


def one(node, tag, optional=False):
    items = node.findall(tag)
    require(len(items) == 1 or (optional and not items), 'Missing or ambiguous report field: ' + tag)
    return items[0] if items else None


def scalar(node, tag, optional=False):
    item = one(node, tag, optional)
    if item is None:
        return None
    require(not list(item), 'Invalid scalar report field: ' + tag)
    value = (item.text or '').strip()
    require(optional or bool(value), 'Empty report field: ' + tag)
    return value or None


def time_value(value):
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value)
        require(parsed.tzinfo is not None and parsed.utcoffset() is not None, 'Unzoned report timestamp')
        number = parsed.timestamp()
        require(valid_time(number), 'Invalid report timestamp')
        return number
    except (ValueError, OverflowError, OSError):
        raise CompletionError('Invalid report timestamp') from None


def identifier(value):
    require(valid_uuid(value) and value != '00000000-0000-0000-0000-000000000000', 'Invalid resource identifier')
    return value


PENDING = {'Requested','Queued'}
RUNNING = {'Running','Processing','Stop Requested','Resume Requested'}
TERMINAL = {'Done':'COMPLETED','Stopped':'STOPPED','Interrupted':'INTERRUPTED'}
TRACKABLE = {'SUBMITTED','ACTIVE'}


def parse_report(response, report_id, task_id, target_id, submitted_at, now):
    """Parse only the report-specific status, IDs and timestamps, never findings."""
    for value in (report_id, task_id, target_id):
        identifier(value)
    require(valid_time(submitted_at) and valid_time(now) and submitted_at <= now, 'Invalid observation clock')
    if isinstance(response, (str, bytes)):
        raw = response.encode() if isinstance(response, str) else response
        require(0 < len(raw) <= 8*1024*1024 and b'<!' not in raw and b'\x00' not in raw, 'Unsafe report XML')
        try:
            response = ET.fromstring(raw)
        except ET.ParseError:
            raise CompletionError('Malformed report XML') from None
    require(getattr(response,'tag',None) == 'get_reports_response' and response.get('status') == '200', 'Report read not accepted')
    wrapper = one(response,'report')
    require(wrapper.get('id') == report_id, 'Report identifier mismatch')
    inner = one(wrapper,'report')
    require(inner.get('id') == report_id, 'Nested report identifier mismatch')
    # GMP versions differ in whether the outer task and inner target appear.
    task = one(inner,'task')
    require(task.get('id') == task_id, 'Report task mismatch')
    outer_task = one(wrapper,'task',True)
    if outer_task is not None:
        require(outer_task.get('id') == task_id, 'Outer report task mismatch')
    for node in (task, outer_task):
        if node is not None:
            target = one(node,'target',True)
            if target is not None:
                require(target.get('id') == target_id, 'Report target mismatch')
                trash = scalar(target,'trash',True)
                require(trash in (None,'0'), 'Report target trashed')
    count = one(response,'report_count',True)
    if count is not None:
        require(scalar(count,'filtered') == '1' and scalar(count,'page') == '1', 'Ambiguous report count')
    status = scalar(inner,'scan_run_status')
    require(status in PENDING | RUNNING | set(TERMINAL), 'Unsupported report run status')
    # Timestamp is report-specific request time. GMP serializes to seconds;
    # allow only rounding down, not arbitrary pre-submission reports.
    requested = time_value(scalar(inner,'timestamp'))
    start = time_value(scalar(inner,'scan_start',True))
    end = time_value(scalar(inner,'scan_end',True))
    require(math.floor(submitted_at) <= requested <= now, 'Report request time outside execution')
    require(start is None or requested <= start <= now, 'Invalid report start time')
    require(end is None or (start is not None and start <= end <= now), 'Invalid report end time')
    if status in TERMINAL:
        require(start is not None and end is not None, 'Terminal report lacks scan timestamps')
    else:
        require(end is None, 'Nonterminal report has end time')
        if status == 'Running':
            require(start is not None, 'Running report lacks start time')
    return dict(report_id=report_id, task_id=task_id, scan_status=status, requested_at=requested, scan_started_at=start, scan_ended_at=end)


class AssessmentCompletion:
    """Track only acknowledged report IDs; keep uncertain submissions reserved.

    A deployment-wide operational lock should serialize this with other live
    controllers. The journal also checks the exact pre-read row on transition.
    A protected, authenticated GMP reader must not be an untrusted fixture.
    No claim is made about independent SQL report visibility or scan coverage.
    """
    def __init__(self, execution, client, *, clock, max_age=60):
        require(type(execution) is ExecutionStore and callable(clock), 'Invalid completion runtime')
        require(type(max_age) is int and max_age > 0, 'Invalid observation age limit')
        self.execution, self.client, self.clock, self.max_age = execution, client, clock, max_age

    def _result(self, row, status, evidence=None):
        return dict(execution_id=row['id'], report_id=row['report'], endpoint_id=row['endpoint'], status=status, journal_state=row['state'], evidence=evidence, assessment_execution_authorized=False)

    def poll(self, execution_id):
        identifier(execution_id)
        row = self.execution.get(execution_id)
        if row['state'] not in TRACKABLE:
            return self._result(row, 'UNRESOLVED_SUBMISSION' if row['state'] in ACTIVE else 'NOT_TRACKABLE')
        request = json.loads(row['request'])
        validate(request)
        require(all(row[k] == request[v] for k,v in (('endpoint','endpoint_id'),('task','task_id'),('target','target_id'),('address','address'),('occurrence','occurrence_id'))), 'Execution request binding mismatch')
        report_id = identifier(row['report'])
        audit = [dict(r) for r in self.execution.db.execute('SELECT state,timestamp FROM audit WHERE id=? ORDER BY sequence',(execution_id,))]
        states = [r['state'] for r in audit]
        require(states == ['INTENT_RECORDED','SUBMISSION_STARTED','SUBMITTED'] + (['ACTIVE'] if row['state']=='ACTIVE' else []), 'Execution audit history mismatch')
        times = [r['timestamp'] for r in audit]
        begin = self.clock()
        require(valid_time(begin) and all(valid_time(t) for t in times) and times == sorted(times) and times[-1] <= begin, 'Execution audit clock regression')
        try:
            response = self.client.get_report(report_id, filter_string='first=1 rows=1', details=False)
            observed = self.clock()
            require(valid_time(observed) and begin <= observed and observed-begin < self.max_age, 'Report observation expired')
            evidence = parse_report(response, report_id, row['task'], row['target'], times[1], observed)
            finished = self.clock()
            require(valid_time(finished) and observed <= finished and finished-begin < self.max_age, 'Report observation expired')
        except Exception:
            # Never return raw server messages or vulnerability data.
            return self._result(row,'UNVERIFIED_REPORT')
        status = evidence['scan_status']
        desired = TERMINAL.get(status)
        if status in RUNNING and row['state']=='SUBMITTED':
            desired = 'ACTIVE'
        if desired is not None:
            updated = self.execution.transition(execution_id,desired,expected=row,observed_at=observed,observation_valid_until=begin+self.max_age)
            return self._result(updated,desired,evidence)
        if self.execution.get(execution_id) != row:
            raise CompletionError('Execution changed during report observation')
        return self._result(row,'PENDING' if status in PENDING else 'ACTIVE',evidence)

    def poll_all(self):
        ids = [r[0] for r in self.execution.db.execute('SELECT id FROM executions WHERE state IN ('+','.join('?' for _ in ACTIVE)+') ORDER BY id',ACTIVE)]
        return [self.poll(i) for i in ids]
