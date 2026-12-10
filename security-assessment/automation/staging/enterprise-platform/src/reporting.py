"""Organization-scoped, local report archive and summaries. No network operations.

Trust boundary: callers authenticate/authorize report access and supply reports
from ReportRetrieval. Hashes detect corruption, not malicious database rewrites.
The database directory must be protected by deployment ACLs; no ACL provisioning.
"""
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
from datetime import date
from decimal import Decimal
from pathlib import Path
from assessment_completion import identifier, one, parse_report, TERMINAL
from greenbone_reconciliation import valid_time
from report_retrieval import RetrievedReport, parse_xml, count

MAX_BYTES = 128 * 1024 * 1024
FIELDS = set('schema_version organization execution_id endpoint_id address occurrence_id target_id task_id report_id configuration_revision endpoint_revision binding_revision enrollment_id terminal_state scan_status requested_at scan_started_at scan_ended_at retrieved_at result_count result_count_verified scan_coverage_verified xml_sha256 xml_bytes assessment_execution_authorized'.split())
BANDS = ('critical','high','medium','low','log','false_positive','unknown')

class ReportingError(ValueError): pass

def require(ok, message):
    if not ok: raise ReportingError(message)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)

def digest(data): return hashlib.sha256(data).hexdigest()

def scope_key(scope):
    require(type(scope) is dict and set(scope)=={'customer_id','environment'} and all(type(v) is str and v.strip() for v in scope.values()), 'Invalid organization scope')
    return canonical(scope)

def severity(node):
    items = node.findall('severity')
    if len(items)!=1 or len(items[0]): return 'unknown'
    value = (items[0].text or '').strip()
    if not re.fullmatch(r'-?\d{1,2}(?:\.\d{1,6})?',value): return 'unknown'
    score = Decimal(value)
    if score == -1: return 'false_positive'
    if score < 0 or score > 10: return 'unknown'
    if score == 0: return 'log'
    if score < 4: return 'low'
    if score < 7: return 'medium'
    if score < 9: return 'high'
    return 'critical'

def verify_report(report, scope):
    """Recheck structure and hashes; not a substitute for retrieval authorization."""
    try:
        require(type(report) is RetrievedReport and type(report.manifest) is dict and type(report.xml) is bytes, 'Invalid retrieved report')
        m=json.loads(canonical(report.manifest)); raw=report.xml
        require(set(m)==FIELDS and type(m['schema_version']) is int and m['schema_version']==1, 'Invalid report manifest')
        require(scope_key(m['organization'])==scope_key(scope), 'Organization scope mismatch')
        for k in ('execution_id','endpoint_id','target_id','task_id','report_id'): identifier(m[k])
        require(date.fromisoformat(m['occurrence_id']).isoformat()==m['occurrence_id'], 'Invalid occurrence')
        address=ipaddress.ip_address(m['address'])
        require(address.version==4 and str(address)==m['address'] and not (address.is_loopback or address.is_unspecified or address.is_multicast or address.is_link_local), 'Invalid address')
        require(re.fullmatch('[a-f0-9]{64}',m['configuration_revision']) is not None, 'Invalid configuration revision')
        require(all(type(m[k]) is int and m[k]>0 for k in ('endpoint_revision','binding_revision')), 'Invalid revisions')
        require(type(m['enrollment_id']) is str and bool(m['enrollment_id'].strip()), 'Invalid enrollment')
        require(m['result_count_verified'] is True and m['scan_coverage_verified'] is False and m['assessment_execution_authorized'] is False, 'Invalid verification claims')
        require(type(m['xml_bytes']) is int and 0<len(raw)==m['xml_bytes']<=MAX_BYTES and digest(raw)==m['xml_sha256'], 'Report integrity mismatch')
        require(all(valid_time(m[k]) for k in ('requested_at','scan_started_at','scan_ended_at','retrieved_at')), 'Invalid timestamps')
        _, root=parse_xml(raw,MAX_BYTES)
        evidence=parse_report(root,m['report_id'],m['task_id'],m['target_id'],m['requested_at'],m['retrieved_at'])
        require(all(evidence[k]==m[k] for k in ('scan_status','requested_at','scan_started_at','scan_ended_at')) and TERMINAL.get(m['scan_status'])==m['terminal_state'], 'Report metadata mismatch')
        inner=one(one(root,'report'),'report')
        require(one(one(inner,'task'),'target').get('id')==m['target_id'], 'Missing verified target')
        results=one(inner,'results'); rc=one(inner,'result_count'); rows=results.findall('result')
        require(type(m['result_count']) is int and len(rows)==len(results)==count(rc,'full')==count(rc,'filtered')==m['result_count'], 'Report result count mismatch')
        require(results.get('start') in (None,'1'), 'Invalid result page')
        seen=set(); counts=dict.fromkeys(BANDS,0)
        for row in rows:
            rid=identifier(row.get('id')); require(rid not in seen, 'Duplicate result'); seen.add(rid)
            require((one(row,'host').text or '').strip()==m['address'], 'Result outside endpoint scope')
            counts[severity(row)]+=1
        summary={k:m[k] for k in ('organization','execution_id','endpoint_id','address','occurrence_id','report_id','terminal_state','scan_ended_at','result_count','xml_sha256')}
        summary.update(severity_counts=counts, incomplete=m['terminal_state']!='COMPLETED', scan_coverage_verified=False, assessment_execution_authorized=False)
        return m,summary
    except ReportingError: raise
    except Exception: raise ReportingError('Report metadata or XML invalid') from None

class ReportArchive:
    """One protected SQLite file per organization. Append-only through this API.

    Explicit create=True never overwrites an existing archive. Retried publication
    of identical content is idempotent even if retrieval time changes. Changed
    content for the same report/execution is a conflict, never an implicit update.
    """
    def __init__(self,path,scope,*,create=False):
        key=scope_key(scope); self.scope=json.loads(key)
        require(type(create) is bool, 'Invalid create option')
        p=Path(path).absolute()
        require(not any(x.is_symlink() or getattr(x,'is_junction',lambda:False)() for x in (p,*p.parents)), 'Linked archive path')
        if create: os.close(os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600))
        require(p.is_file(),'Missing report archive')
        self.db=sqlite3.connect(p.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=5)
        try:
            self.db.execute('PRAGMA synchronous=FULL')
            if create:
                self.db.execute('BEGIN IMMEDIATE')
                self.db.execute('CREATE TABLE metadata (scope TEXT NOT NULL, version INTEGER NOT NULL)')
                self.db.execute('CREATE TABLE reports (execution_id TEXT PRIMARY KEY, report_id TEXT NOT NULL UNIQUE, manifest TEXT NOT NULL, xml BLOB NOT NULL, summary TEXT NOT NULL, integrity TEXT NOT NULL)')
                self.db.execute('INSERT INTO metadata VALUES (?,1)',(key,)); self.db.commit()
            require(self.db.execute('SELECT * FROM metadata').fetchall()==[(key,1)], 'Archive scope or schema mismatch')
            require(self.db.execute('PRAGMA integrity_check').fetchall()==[('ok',)], 'Archive integrity check failed')
        except BaseException:
            self.db.close(); raise
    def close(self): self.db.close()
    def _decode(self,row):
        eid,rid,manifest,raw,summary,integrity=row
        require(digest(canonical([eid,rid,manifest,summary,digest(raw)]).encode())==integrity,'Archived record integrity mismatch')
        m,s=verify_report(RetrievedReport(json.loads(manifest),raw),self.scope)
        require(eid==m['execution_id'] and rid==m['report_id'] and canonical(m)==manifest and canonical(s)==summary,'Archived record mismatch')
        return m,s,raw
    def publish(self,report):
        m,s=verify_report(report,self.scope); raw=report.xml
        eid,rid=m['execution_id'],m['report_id']; mj,sj=canonical(m),canonical(s)
        record=(eid,rid,mj,raw,sj,digest(canonical([eid,rid,mj,sj,digest(raw)]).encode()))
        self.db.execute('BEGIN IMMEDIATE')
        try:
            rows=self.db.execute('SELECT * FROM reports WHERE execution_id=? OR report_id=?',(eid,rid)).fetchall()
            if rows:
                require(len(rows)==1,'Conflicting report identity')
                old,_,oldraw=self._decode(rows[0]); comparable=dict(m,retrieved_at=old['retrieved_at'])
                require(old==comparable and oldraw==raw,'Conflicting report publication')
                self.db.commit(); return 'ALREADY_STORED'
            self.db.execute('INSERT INTO reports VALUES (?,?,?,?,?,?)',record)
            self.db.commit(); return 'STORED'
        except BaseException:
            self.db.rollback(); raise
    def read(self,execution_id):
        identifier(execution_id)
        row=self.db.execute('SELECT * FROM reports WHERE execution_id=?',(execution_id,)).fetchone()
        require(row is not None,'Archived report not found')
        m,_,raw=self._decode(row); return RetrievedReport(m,raw)
    def summaries(self):
        # One SELECT snapshot; iterate to avoid loading all XML into memory at once.
        return [self._decode(row)[1] for row in self.db.execute('SELECT * FROM reports ORDER BY execution_id')]
    def overview(self):
        """Latest archived attempt per endpoint, not all historical findings.

        Incomplete latest attempts excluded from completed-result totals. No
        inference about endpoints without reports or current network coverage.
        """
        summaries=self.summaries(); latest={}
        for s in summaries:
            key=s['endpoint_id']; old=latest.get(key)
            rank=(s['scan_ended_at'],s['occurrence_id'],s['execution_id'])
            if old is None or rank>(old['scan_ended_at'],old['occurrence_id'],old['execution_id']): latest[key]=s
        counts=dict.fromkeys(BANDS,0); completed=0
        for s in latest.values():
            if not s['incomplete']:
                completed+=1
                for k in BANDS: counts[k]+=s['severity_counts'][k]
        return dict(organization=self.scope,archived_report_count=len(summaries),reported_endpoint_count=len(latest),completed_endpoint_count=completed,incomplete_endpoint_count=len(latest)-completed,completed_result_count=sum(counts.values()),severity_counts=counts,latest_reports=[latest[k] for k in sorted(latest)],scan_coverage_verified=False,assessment_execution_authorized=False)
