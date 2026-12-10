"""Development-only execution journal. No scanner or network interface."""
import sqlite3
import os
import json
import ipaddress
import math
import time
from pathlib import Path
from uuid import UUID, uuid4
from contextlib import contextmanager
from datetime import date

ACTIVE = ('INTENT_RECORDED','SUBMISSION_STARTED','SUBMISSION_UNCERTAIN','SUBMITTED','ACTIVE')
FIELDS = {'endpoint_id','address','task_id','target_id','occurrence_id','configuration_revision','endpoint_revision','binding_revision','valid_until','enrollment_id'}
class ExecutionError(ValueError): pass

def require(ok, message):
    if not ok: raise ExecutionError(message)

def uid(value):
    require(isinstance(value,str) and str(UUID(value)) == value, 'Invalid UUID')
    return value

def validate(r):
    require(isinstance(r,dict) and set(r)==FIELDS,'Invalid request fields')
    for k in ('endpoint_id','task_id','target_id'): uid(r[k])
    a=ipaddress.ip_address(r['address'])
    require(a.version==4 and str(a)==r['address'] and not (a.is_loopback or a.is_multicast or a.is_unspecified or a.is_link_local),'Invalid address')
    require(date.fromisoformat(r['occurrence_id']).isoformat()==r['occurrence_id'],'Invalid occurrence')
    h=r['configuration_revision']
    require(isinstance(h,str) and len(h)==64 and all(c in '0123456789abcdef' for c in h),'Invalid revision digest')
    for k in ('endpoint_revision','binding_revision'):
        require(type(r[k]) is int and r[k]>0,'Invalid revision')
    require(type(r['valid_until']) in (int,float) and math.isfinite(r['valid_until']) and r['valid_until']>0,'Invalid expiration')
    require(isinstance(r['enrollment_id'],str) and bool(r['enrollment_id'].strip()),'Invalid enrollment')

class ExecutionStore:
    def __init__(self,path,scope,*,create=False,clock=time.time):
        require(isinstance(scope,dict) and set(scope)=={'customer_id','environment'} and all(isinstance(v,str) and v.strip() for v in scope.values()),'Invalid scope')
        self.clock=clock
        p=Path(path).resolve()
        if create: os.close(os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600))
        require(p.is_file(),'Missing execution store')
        self.db=sqlite3.connect(p.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=5)
        self.db.row_factory=sqlite3.Row
        try:
            self.db.execute('PRAGMA foreign_keys=ON')
            self.db.execute('PRAGMA synchronous=FULL')
            if create:
                self.db.executescript('''BEGIN IMMEDIATE;
                CREATE TABLE metadata (scope TEXT NOT NULL, version INTEGER NOT NULL);
                CREATE TABLE executions (id TEXT PRIMARY KEY, endpoint TEXT NOT NULL, address TEXT NOT NULL, task TEXT NOT NULL, target TEXT NOT NULL, occurrence TEXT NOT NULL, request TEXT NOT NULL, state TEXT NOT NULL, report TEXT UNIQUE);
                CREATE UNIQUE INDEX occurrence_once ON executions(endpoint,occurrence) WHERE state != 'ABORTED_BEFORE_SUBMISSION';
                CREATE TABLE audit (sequence INTEGER PRIMARY KEY, id TEXT NOT NULL REFERENCES executions(id), state TEXT NOT NULL, timestamp REAL NOT NULL);
                ''')
                self.db.execute('INSERT INTO metadata VALUES (?,1)',(json.dumps(scope,sort_keys=True),)); self.db.commit()
            require([tuple(r) for r in self.db.execute('SELECT * FROM metadata')]==[(json.dumps(scope,sort_keys=True),1)],'Store scope or schema mismatch')
            require(self.db.execute('PRAGMA integrity_check').fetchone()[0]=='ok' and not self.db.execute('PRAGMA foreign_key_check').fetchall(),'Store integrity failure')
        except BaseException:
            self.db.close(); raise
    def close(self): self.db.close()
    @contextmanager
    def transaction(self):
        self.db.execute('BEGIN IMMEDIATE')
        try: yield; self.db.commit()
        except BaseException: self.db.rollback(); raise
    def now(self):
        n=self.clock(); require(type(n) in (int,float) and math.isfinite(n) and n>0,'Invalid clock'); return n
    def audit(self,i,s): self.db.execute('INSERT INTO audit(id,state,timestamp) VALUES (?,?,?)',(i,s,self.now()))
    def get(self,i):
        row=self.db.execute('SELECT * FROM executions WHERE id=?',(i,)).fetchone(); require(row is not None,'Unknown execution'); return dict(row)
    def reserve(self,request,concurrency):
        r=json.loads(json.dumps(request,allow_nan=False)); validate(r)
        limit=concurrency['max_active_assessments']; per=concurrency['max_active_assessments_per_endpoint']
        require(type(limit) is int and type(per) is int and 0<per<=limit and concurrency['prevent_overlapping_target_scope'] is True,'Invalid concurrency policy')
        with self.transaction():
            require(self.now()<r['valid_until'],'Expired request')
            active=list(self.db.execute('SELECT * FROM executions WHERE state IN ('+','.join('?' for _ in ACTIVE)+')',ACTIVE))
            require(len(active)<limit,'Global capacity exhausted')
            require(sum(x['endpoint']==r['endpoint_id'] for x in active)<per,'Endpoint capacity exhausted')
            require(not any(x['address']==r['address'] or x['task']==r['task_id'] or x['target']==r['target_id'] for x in active),'Overlapping active scope')
            require(not self.db.execute("SELECT 1 FROM executions WHERE endpoint=? AND occurrence=? AND state!='ABORTED_BEFORE_SUBMISSION'",(r['endpoint_id'],r['occurrence_id'])).fetchone(),'Occurrence already reserved')
            i=str(uuid4()); s='INTENT_RECORDED'
            self.db.execute('INSERT INTO executions VALUES (?,?,?,?,?,?,?,?,NULL)',(i,r['endpoint_id'],r['address'],r['task_id'],r['target_id'],r['occurrence_id'],json.dumps(r,sort_keys=True),s)); self.audit(i,s)
        return i
    def transition(self,i,state,report=None,*,expected=None,observed_at=None,observation_valid_until=None):
        allowed={'INTENT_RECORDED':{'SUBMISSION_STARTED','ABORTED_BEFORE_SUBMISSION'},'SUBMISSION_STARTED':{'SUBMITTED','SUBMISSION_UNCERTAIN'},'SUBMITTED':{'ACTIVE','COMPLETED','STOPPED','INTERRUPTED'},'ACTIVE':{'COMPLETED','STOPPED','INTERRUPTED'}}
        with self.transaction():
            row=self.get(i); require(state in allowed.get(row['state'],set()),'Invalid transition')
            if state in ('STOPPED','INTERRUPTED'):
                require(expected is not None, 'Terminal report observation required')
            if expected is not None or observed_at is not None or observation_valid_until is not None:
                require(expected == row and type(observed_at) in (int,float) and math.isfinite(observed_at), 'Execution observation changed or invalid')
                last = self.db.execute('SELECT timestamp FROM audit WHERE id=? ORDER BY sequence DESC LIMIT 1',(i,)).fetchone()
                require(last is not None and last[0] <= observed_at <= self.now(), 'Execution observation clock regression')
                require(type(observation_valid_until) in (int,float) and math.isfinite(observation_valid_until) and observed_at < observation_valid_until and self.now() < observation_valid_until, 'Execution observation expired')
            if state=='SUBMISSION_STARTED': require(self.now()<json.loads(row['request'])['valid_until'],'Expired request')
            if state=='SUBMITTED': uid(report)
            else: require(report is None,'Unexpected report'); report=row['report']
            self.db.execute('UPDATE executions SET state=?,report=? WHERE id=?',(state,report,i)); self.audit(i,state)
            if observed_at is not None:
                require(observed_at <= self.db.execute('SELECT timestamp FROM audit WHERE id=? ORDER BY sequence DESC LIMIT 1',(i,)).fetchone()[0] < observation_valid_until and self.now() < observation_valid_until, 'Execution audit clock regression or expired observation')
        return self.get(i)
