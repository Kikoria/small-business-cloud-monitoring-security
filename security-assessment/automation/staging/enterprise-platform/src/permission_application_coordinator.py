"""Simulation only. No external mutation interface or execution credentials."""
import json
import sqlite3
from pathlib import Path
from permission_application_state import ApplicationJournal, digest, require


def binding(database, publication_id, publication_sha256, now):
    from permission_application_planning import plan_application
    readiness = plan_application(database, publication_id, publication_sha256, now=now)
    require(readiness['mode']=='application_readiness_only' and readiness['executable_operations']==[] and all(readiness[k] is False for k in ('executable','permission_application_authorized','assessment_execution_authorized','mutations_performed')), 'Unsafe readiness result')
    with sqlite3.connect(Path(database).resolve().as_uri()+'?mode=ro', uri=True) as db:
        row=db.execute('SELECT document FROM permission_reviews WHERE publication_id=?',(publication_id,)).fetchone()
        require(row is not None,'Missing review')
        doc=json.loads(row[0])
        require(doc['publication_sha256']==publication_sha256,'Publication changed')
    return dict(publication_id=publication_id,publication_sha256=publication_sha256,plan_sha256=doc['plan_sha256'],generation=readiness['generation'],revision=readiness['revision'],valid_until=doc['expires_at'])


def simulate(database, journal, publication_id, publication_sha256, *, outcome='verified'):
    """One synthetic operation; no injectable external adapter. Never resumes an existing intent."""
    require(type(journal) is ApplicationJournal,'Simulation journal required')
    require(outcome in ('verified','uncertain'),'Invalid simulation outcome')
    require(Path(database).resolve()!=Path(journal.db.execute('PRAGMA database_list').fetchone()[2]).resolve(),'Separate journal required')
    b=binding(database,publication_id,publication_sha256,journal.now())
    # Bind journal scope to the active authority snapshot.
    db=sqlite3.connect(Path(database).resolve().as_uri()+'?mode=ro',uri=True)
    try:
        row=db.execute('SELECT document FROM configuration_revisions WHERE revision=?',(b['revision'],)).fetchone()
        scope=json.loads(row[0])['organization.json']['organization']
    finally: db.close()
    require(json.loads(journal.db.execute('SELECT scope FROM metadata').fetchone()[0])==scope,'Scope mismatch')
    a=journal.reserve_simulation(b,[digest({'simulation_only':True,'binding':b})])
    o=journal.operations(a)[0]['id']
    try:
        require(binding(database,publication_id,publication_sha256,journal.now())==b,'Review changed')
        journal.transition_simulation(a,o,'SUBMISSION_STARTED')
    except Exception:
        journal.transition_simulation(a,o,'ABORTED_BEFORE_SUBMISSION')
        raise
    try:
        if outcome=='uncertain':
            journal.transition_simulation(a,o,'SUBMISSION_UNCERTAIN')
        else:
            for state in ('SUBMITTED','VERIFICATION_PENDING','VERIFIED'):
                require(binding(database,publication_id,publication_sha256,journal.now())==b,'Review changed')
                journal.transition_simulation(a,o,state)
    except Exception:
        journal.transition_simulation(a,o,'SUBMISSION_UNCERTAIN')
        raise
    return dict(application_id=a,state=journal.get(a)['state'],simulation_only=True,permission_application_authorized=False,assessment_execution_authorized=False)
