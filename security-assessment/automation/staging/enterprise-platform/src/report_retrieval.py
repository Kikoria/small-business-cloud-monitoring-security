"""Read-only retrieval of report XML bound to a terminal execution journal entry.

Returns sensitive bytes in memory; callers must enforce report-read access and
protected storage. No report publication, scan submission, or journal mutation.
Completeness means agreement with the server's result count, not scan coverage.
"""
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from assessment_completion import identifier, one, scalar, parse_report, TERMINAL
from assessment_execution_state import ExecutionStore, validate
from greenbone_reconciliation import valid_time

FILTER = 'first=1 rows=-1 levels=hmlgdf min_qod=0 apply_overrides=0'


class RetrievalError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise RetrievalError(message)


@dataclass(frozen=True)
class RetrievedReport:
    manifest: dict = field(repr=False)
    xml: bytes = field(repr=False)


def count(node, tag):
    value = scalar(node, tag)
    require(re.fullmatch(r'0|[1-9][0-9]{0,9}', value) is not None, 'Invalid result count')
    return int(value)


def parse_xml(response, limit):
    if isinstance(response, str):
        raw = response.encode('utf-8')
    elif isinstance(response, bytes):
        raw = response
    else:
        # Only trusted GMP transforms should supply already parsed elements.
        raw = ET.tostring(response, encoding='utf-8')
    require(0 < len(raw) <= limit, 'Report size outside configured limit')
    require(b'<!DOCTYPE' not in raw.upper() and b'<!ENTITY' not in raw.upper() and b'\x00' not in raw, 'Unsafe report XML')
    return raw, ET.fromstring(raw)


class ReportRetrieval:
    def __init__(self, execution, client, *, clock, max_age=120, max_bytes=32*1024*1024):
        require(type(execution) is ExecutionStore and callable(clock), 'Invalid retrieval runtime')
        require(type(max_age) is int and max_age > 0, 'Invalid retrieval age')
        require(type(max_bytes) is int and 0 < max_bytes <= 128*1024*1024, 'Invalid report size limit')
        self.execution, self.client, self.clock = execution, client, clock
        self.max_age, self.max_bytes = max_age, max_bytes

    def _snapshot(self, execution_id):
        # One read transaction ensures row and audit history refer to the same state.
        db = self.execution.db
        db.execute('BEGIN')
        try:
            row = self.execution.get(execution_id)
            audit = [dict(r) for r in db.execute('SELECT state,timestamp FROM audit WHERE id=? ORDER BY sequence', (execution_id,))]
            scope = json.loads(db.execute('SELECT scope FROM metadata').fetchone()[0])
            db.commit()
            return row, audit, scope
        except BaseException:
            db.rollback()
            raise

    def retrieve(self, execution_id, *, include_incomplete=False):
        """Fetch one report; no output is returned unless all checks pass.

        STOPPED/INTERRUPTED require explicit opt-in and retain their outcome.
        The caller must authorize reads for the journal's organization scope.
        A protected, authenticated client is required; not an access-control API.
        """
        try:
            identifier(execution_id)
            require(type(include_incomplete) is bool, 'Invalid incomplete report option')
            row, audit, scope = self._snapshot(execution_id)
            state = row['state']
            require(state == 'COMPLETED' or (include_incomplete and state in ('STOPPED','INTERRUPTED')), 'Execution not eligible for retrieval')
            request = json.loads(row['request']); validate(request)
            require(all(row[k] == request[v] for k,v in (('endpoint','endpoint_id'),('task','task_id'),('target','target_id'),('address','address'),('occurrence','occurrence_id'))), 'Execution binding mismatch')
            report_id = identifier(row['report'])
            states = [a['state'] for a in audit]
            prefix = ['INTENT_RECORDED','SUBMISSION_STARTED','SUBMITTED']
            require(states in (prefix+[state], prefix+['ACTIVE',state]), 'Invalid execution audit history')
            times = [a['timestamp'] for a in audit]
            begin = self.clock()
            require(valid_time(begin) and all(valid_time(t) for t in times) and times == sorted(times) and times[-1] <= begin, 'Invalid audit clock')
            response = self.client.get_report(report_id, filter_string=FILTER, ignore_pagination=True, details=True)
            observed = self.clock()
            require(valid_time(observed) and begin <= observed and observed-begin < self.max_age, 'Report retrieval expired')
            raw, root = parse_xml(response, self.max_bytes)
            evidence = parse_report(root, report_id, row['task'], row['target'], times[1], observed)
            require(TERMINAL.get(evidence['scan_status']) == state, 'Report terminal outcome changed')
            require(evidence['scan_ended_at'] <= times[-1], 'Report ended after recorded terminal outcome')
            inner = one(one(root,'report'),'report')
            require(one(one(inner,'task'),'target').get('id') == row['target'], 'Report target not verified')
            results = one(inner,'results')
            rc = one(inner,'result_count')
            full, filtered = count(rc,'full'), count(rc,'filtered')
            rows = results.findall('result')
            require(len(rows) == len(results) and full == filtered == len(rows), 'Incomplete or filtered report results')
            if results.get('start') is not None:
                require(results.get('start') == '1', 'Report page starts after first result')
            seen = set()
            for result in rows:
                rid = identifier(result.get('id'))
                require(rid not in seen, 'Duplicate report result')
                seen.add(rid)
                host = one(result,'host')
                require((host.text or '').strip() == row['address'], 'Result outside recorded endpoint scope')
            require(self._snapshot(execution_id) == (row,audit,scope), 'Execution changed during retrieval')
            finished = self.clock()
            require(valid_time(finished) and observed <= finished and finished-begin < self.max_age, 'Report retrieval expired')
            manifest = dict(schema_version=1, organization=scope, execution_id=execution_id, endpoint_id=row['endpoint'], address=row['address'], occurrence_id=row['occurrence'], target_id=row['target'], task_id=row['task'], report_id=report_id, configuration_revision=request['configuration_revision'], endpoint_revision=request['endpoint_revision'], binding_revision=request['binding_revision'], enrollment_id=request['enrollment_id'], terminal_state=state, scan_status=evidence['scan_status'], requested_at=evidence['requested_at'], scan_started_at=evidence['scan_started_at'], scan_ended_at=evidence['scan_ended_at'], retrieved_at=finished, result_count=full, result_count_verified=True, scan_coverage_verified=False, xml_sha256=hashlib.sha256(raw).hexdigest(), xml_bytes=len(raw), assessment_execution_authorized=False)
            return RetrievedReport(manifest, raw)
        except RetrievalError:
            raise
        except Exception:
            # No exception text from GMP, XML, database or credentials.
            raise RetrievalError('Report retrieval unavailable or unverified') from None
