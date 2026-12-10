"""Development journal only: simulated operations, never execution authority."""
import hashlib
import json
import math
import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from uuid import UUID, uuid4


def require(ok, message):
    if not ok:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def hash_valid(value):
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


class ApplicationJournal:
    """Single protected store per scope. No external adapter or live mode.

    Caller supplies synthetic operation digests; they are not authorizations.
    Uncertain outcomes are terminal holds, not retry opportunities.
    """
    def __init__(self, path, scope, *, create=False, clock=time.time):
        require(isinstance(scope, dict) and set(scope) == {'customer_id', 'environment'} and all(isinstance(v, str) and v.strip() for v in scope.values()), 'Invalid scope')
        self.clock = clock
        p = Path(path).resolve()
        if create:
            os.close(os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        self.db = sqlite3.connect(p.as_uri() + '?mode=rw', uri=True, isolation_level=None, timeout=5)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.execute('PRAGMA foreign_keys=ON')
            self.db.execute('PRAGMA synchronous=FULL')
            if create:
                self.db.executescript('''BEGIN IMMEDIATE;
                CREATE TABLE metadata(scope TEXT NOT NULL, version INTEGER NOT NULL, mode TEXT NOT NULL);
                CREATE TABLE applications(id TEXT PRIMARY KEY, publication TEXT UNIQUE NOT NULL, binding TEXT NOT NULL, state TEXT NOT NULL);
                CREATE UNIQUE INDEX single_active ON applications((1)) WHERE state NOT IN ('VERIFIED','ABORTED_BEFORE_SUBMISSION');
                CREATE TABLE operations(id TEXT PRIMARY KEY, application TEXT NOT NULL REFERENCES applications(id), operation_digest TEXT UNIQUE NOT NULL, state TEXT NOT NULL);
                CREATE TABLE audit(sequence INTEGER PRIMARY KEY, application TEXT NOT NULL REFERENCES applications(id), operation TEXT REFERENCES operations(id), state TEXT NOT NULL, timestamp REAL NOT NULL);
                ''')
                self.db.execute('INSERT INTO metadata VALUES (?,1,?)', (canonical(scope), 'simulation_only'))
                self.db.commit()
            require([tuple(r) for r in self.db.execute('SELECT * FROM metadata')] == [(canonical(scope), 1, 'simulation_only')], 'Store scope or schema mismatch')
            require(self.db.execute('PRAGMA integrity_check').fetchall()[0][0] == 'ok' and not self.db.execute('PRAGMA foreign_key_check').fetchall(), 'Store integrity failure')
        except BaseException:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    @contextmanager
    def transaction(self):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def now(self):
        n = self.clock()
        require(type(n) in (int, float) and math.isfinite(n) and n > 0, 'Invalid clock')
        return n

    def audit(self, application, operation, state):
        self.db.execute('INSERT INTO audit(application,operation,state,timestamp) VALUES (?,?,?,?)', (application, operation, state, self.now()))

    def reserve_simulation(self, binding, operations):
        fields = {'publication_id','publication_sha256','plan_sha256','generation','revision','valid_until'}
        require(isinstance(binding, dict) and set(binding) == fields, 'Invalid binding')
        require(str(UUID(binding['publication_id'])) == binding['publication_id'], 'Invalid publication')
        require(all(hash_valid(binding[k]) for k in ('publication_sha256','plan_sha256','revision')), 'Invalid digest')
        require(type(binding['generation']) is int and binding['generation'] > 0, 'Invalid generation')
        expiry = binding['valid_until']
        require(type(expiry) in (int,float) and math.isfinite(expiry), 'Invalid expiry')
        require(isinstance(operations, list) and operations and all(hash_valid(x) for x in operations) and len(set(operations)) == len(operations), 'Invalid operations')
        with self.transaction():
            require(self.now() < expiry, 'Expired binding')
            a = str(uuid4())
            self.db.execute('INSERT INTO applications VALUES (?,?,?,?)', (a,binding['publication_id'],canonical(binding),'INTENT_RECORDED'))
            self.audit(a,None,'INTENT_RECORDED')
            for h in operations:
                o = str(uuid4())
                self.db.execute('INSERT INTO operations VALUES (?,?,?,?)',(o,a,h,'INTENT_RECORDED'))
                self.audit(a,o,'INTENT_RECORDED')
        return a

    def get(self, application):
        row = self.db.execute('SELECT * FROM applications WHERE id=?',(application,)).fetchone()
        require(row is not None,'Unknown application')
        return dict(row)

    def operations(self, application):
        return [dict(r) for r in self.db.execute('SELECT * FROM operations WHERE application=? ORDER BY rowid',(application,))]

    def transition_simulation(self, application, operation, state):
        allowed = {'INTENT_RECORDED':{'SUBMISSION_STARTED','ABORTED_BEFORE_SUBMISSION'}, 'SUBMISSION_STARTED':{'SUBMITTED','SUBMISSION_UNCERTAIN'}, 'SUBMITTED':{'VERIFICATION_PENDING','SUBMISSION_UNCERTAIN'}, 'VERIFICATION_PENDING':{'VERIFIED','SUBMISSION_UNCERTAIN'}}
        with self.transaction():
            a = self.get(application)
            require(a['state'] not in ('SUBMISSION_UNCERTAIN','VERIFIED','ABORTED_BEFORE_SUBMISSION'),'Application closed or held')
            rows = self.operations(application)
            row = next((r for r in rows if r['id']==operation),None)
            require(row is not None and state in allowed.get(row['state'],set()),'Invalid transition')
            if state == 'SUBMISSION_STARTED':
                require(self.now() < json.loads(a['binding'])['valid_until'],'Expired binding')
                require(not any(r['state'] in ('SUBMISSION_STARTED','SUBMITTED','VERIFICATION_PENDING') for r in rows),'Another operation active')
            self.db.execute('UPDATE operations SET state=? WHERE id=?',(state,operation))
            self.audit(application,operation,state)
            states = {r['state'] for r in self.operations(application)}
            if 'SUBMISSION_UNCERTAIN' in states: new = 'SUBMISSION_UNCERTAIN'
            elif states == {'ABORTED_BEFORE_SUBMISSION'}: new = 'ABORTED_BEFORE_SUBMISSION'
            elif states == {'VERIFIED'}: new = 'VERIFIED'
            elif states <= {'VERIFIED','ABORTED_BEFORE_SUBMISSION'}: new = 'SUBMISSION_UNCERTAIN'
            else: new = 'IN_PROGRESS'
            if new != a['state']:
                self.db.execute('UPDATE applications SET state=? WHERE id=?',(new,application))
                self.audit(application,None,new)
        return self.get(application)
