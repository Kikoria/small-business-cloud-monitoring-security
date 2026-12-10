"""Exact resource-grant selection receipts and simulation-only rehearsal.

No live grant is issued, no GMP transport, no role assignment or removal.
Explicit schema initialization is required; existing authority remains intact.
"""
import json
from pathlib import Path
from uuid import uuid4
from state import require, digest, canonical_json
from authorization import valid_timestamp, valid_text
from adapters.greenbone.permission_application import RESOURCE_COMMANDS, identifier
from adapters.greenbone.permission_publication import validate_publication
from permission_application_planning import plan_application
from permission_application_state import ApplicationJournal
import operator_review_integration as operator

KEY = 'exact_resource_review_schema_version'
TABLE = 'exact_resource_reviews_v1'
DDL = '''CREATE TABLE exact_resource_reviews_v1 (
 publication_id TEXT PRIMARY KEY NOT NULL REFERENCES permission_reviews(publication_id),
 receipt_id TEXT NOT NULL UNIQUE REFERENCES operator_review_receipts_v2(receipt_id),
 document TEXT NOT NULL)'''


def _schema(authority, required=True):
    db = authority.db
    row = db.execute('SELECT value FROM metadata WHERE key=?',(KEY,)).fetchone()
    table = db.execute('SELECT type,sql FROM sqlite_master WHERE name=?',(TABLE,)).fetchone()
    if row is None:
        require(table is None, 'Unversioned exact review table')
        require(not required, 'Explicit exact review initialization required')
        return False
    require(row[0]=='1' and table is not None and table[0]=='table'
            and ' '.join(table[1].split())==' '.join(DDL.split()), 'Exact review schema mismatch')
    require(db.execute('SELECT 1 FROM sqlite_master WHERE type=? AND tbl_name=?',('trigger',TABLE)).fetchone() is None, 'Unexpected exact review trigger')
    operator.validate_schema(authority, required=True)
    return True


def initialize(authority, credential, reason):
    """Explicit additive migration; never automatically initialize on read."""
    with authority._transaction():
        principal, started = authority._authenticate_configuration_actor(credential, operator.INIT_PERMISSION, reason)
        operator.validate_schema(authority, required=True)
        require(not _schema(authority, required=False), 'Exact review already initialized')
        authority.db.execute(DDL)
        authority.db.execute('INSERT INTO metadata VALUES (?,?)',(KEY,'1'))
        _schema(authority)
        authority._check_expiration(principal,started)
    return dict(initialized=True, actor=principal.subject, permission_application_authorized=False,assessment_execution_authorized=False)


def selection(publication, policy, generation, revision, selected, *, now):
    """Derive immutable selection from exact approved proposal digests, not supplied operations."""
    validate_publication(publication, policy, now=now)
    require(type(generation) is int and generation>0 and operator._hash(revision),'Invalid authority binding')
    require(type(selected) is list and selected and all(operator._hash(x) for x in selected)
            and len(set(selected))==len(selected),'Explicit unique selection required')
    plan=publication['plan']
    candidates={}
    withheld={identifier(r['resource_uuid']) for r in plan['withheld_resources']}
    role=policy['inventory']['role_name']
    owners=set(policy['inventory']['ownership_scope']['approved_owner_ids'])
    for p in plan['proposals']:
        if p.get('operation')!='ensure_role_resource_read_permission': continue
        require(set(p)=={'operation','role_name','command','resource_type','resource_uuid','owner_uuid'},'Unexpected grant proposal fields')
        kind=p['resource_type']; uid=identifier(p['resource_uuid']); owner=identifier(p['owner_uuid'])
        require(p['role_name']==role and kind in RESOURCE_COMMANDS and p['command']==RESOURCE_COMMANDS[kind]
                and p['command'] in policy['inventory']['allowed_commands'] and owner in owners and uid not in withheld,'Unsafe grant proposal')
        require(uid not in {q['resource_uuid'] for q in candidates.values()},'Duplicate resource grant proposal')
        candidates[digest(p)]=p
    require(set(selected)<=set(candidates),'Selection outside eligible resource proposals')
    result=dict(schema_version=1, mode='exact_resource_review_only',generation=generation,revision=revision,
                publication_id=publication['publication_id'],publication_sha256=publication['publication_sha256'],
                plan_sha256=publication['plan_sha256'],policy_sha256=publication['policy_sha256'],
                expires_at=publication['expires_at'], selected=[dict(proposal_sha256=h,proposal=candidates[h]) for h in sorted(selected)],
                role_uuid_resolved=False, executable=False,permission_application_authorized=False,assessment_execution_authorized=False)
    result['selection_sha256']=digest(result)
    return result


def _load(authority, publication_id, sha, selected, now):
    path=authority.db.execute('PRAGMA database_list').fetchone()[2]
    require(bool(path),'Persistent authority required')
    ready=plan_application(path,publication_id,sha,now=now)
    active=authority.get_active_configuration()
    require((ready['generation'],ready['revision'])==(active['generation'],active['revision']),'Configuration drift')
    row=authority.db.execute('SELECT document FROM permission_reviews WHERE publication_id=?',(publication_id,)).fetchone()
    require(row is not None,'Review missing')
    doc=json.loads(row[0]); policy=active['configuration']['permission-policy.json']
    return selection(doc,policy,active['generation'],active['revision'],selected,now=now)


def preview(authority, publication_id, sha, selected, credential):
    with authority._transaction():
        principal, started=authority._authenticate_configuration_actor(credential,'authority.read','Exact resource selection preview')
        result=_load(authority,publication_id,sha,selected,started)
        now=authority._check_expiration(principal,started)
        require(now<result['expires_at'],'Publication expired')
        return result


def record(authority, publication_id, sha, selected, expected_digest, credential, reason):
    """Atomic exact selection + independent operator receipt; never a live grant."""
    with authority._transaction():
        _schema(authority)
        chosen=_load(authority,publication_id,sha,selected,authority._clock())
        require(chosen['selection_sha256']==expected_digest,'Exact selection digest mismatch')
        receipt=operator.persist(authority,publication_id,sha,credential,reason)
        require(receipt['generation']==chosen['generation'] and receipt['revision']==chosen['revision']
                and receipt['plan_sha256']==chosen['plan_sha256'],'Receipt selection binding mismatch')
        doc=dict(schema_version=1,selection=chosen,receipt_id=receipt['receipt_id'],receipt_sha256=receipt['receipt_sha256'],
                 operator=receipt['operator'],recorded_at=receipt['recorded_at'],expires_at=receipt['expires_at'],
                 executable=False,permission_application_authorized=False,assessment_execution_authorized=False)
        doc['record_sha256']=digest(doc)
        authority.db.execute('INSERT INTO '+TABLE+' VALUES (?,?,?)',(publication_id,receipt['receipt_id'],canonical_json(doc)))
        now=authority._clock()
        require(valid_timestamp(now) and receipt['recorded_at']<=now<receipt['expires_at'],'Exact selection expired before commit')
        return doc


def read(authority, publication_id, credential):
    """Historical audit only, including expired records; validates linkage."""
    with authority._transaction():
        _schema(authority)
        receipt=operator.read(authority,publication_id,credential)
        row=authority.db.execute('SELECT * FROM '+TABLE+' WHERE publication_id=?',(publication_id,)).fetchone()
        require(row is not None,'Exact selection missing')
        doc=json.loads(row['document']); chosen=doc['selection']
        stored=authority.db.execute('SELECT document FROM permission_reviews WHERE publication_id=?',(publication_id,)).fetchone()
        pub=json.loads(stored[0]); policy=authority._validated_snapshot(receipt['revision'])['permission-policy.json']
        rebuilt=selection(pub,policy,receipt['generation'],receipt['revision'],[p['proposal_sha256'] for p in chosen['selected']],now=receipt['recorded_at'])
        expected=dict(schema_version=1,selection=rebuilt,receipt_id=receipt['receipt_id'],receipt_sha256=receipt['receipt_sha256'],operator=receipt['operator'],recorded_at=receipt['recorded_at'],expires_at=receipt['expires_at'],executable=False,permission_application_authorized=False,assessment_execution_authorized=False)
        expected['record_sha256']=digest(expected)
        require(doc==expected and row['receipt_id']==receipt['receipt_id'] and row['document']==canonical_json(expected),'Exact selection record mismatch')
        return doc


def rehearse(authority,journal,publication_id,credential,*,uncertain_index=None):
    """Use durable simulation claims for exact selected proposals; never call transport.

    A journal is separate from authority state. Simulation digests are explicitly
    namespaced; they cannot serve as evidence of effective access.
    """
    require(type(journal) is ApplicationJournal,'Simulation journal required')
    a_path=authority.db.execute('PRAGMA database_list').fetchone()[2]
    j_path=journal.db.execute('PRAGMA database_list').fetchone()[2]
    require(a_path and j_path and not Path(a_path).samefile(j_path),'Separate journal required')
    require(json.loads(journal.db.execute('SELECT scope FROM metadata').fetchone()[0])==authority.organization,'Journal scope mismatch')
    doc=read(authority,publication_id,credential); chosen=doc['selection']
    ids=[p['proposal_sha256'] for p in chosen['selected']]
    require(uncertain_index is None or type(uncertain_index) is int and 0<=uncertain_index<len(ids),'Invalid simulated failure index')
    def recheck():
        now=journal.now()
        require(doc['recorded_at']<=now<doc['expires_at'],'Operator selection expired')
        with authority._transaction():
            require(read(authority,publication_id,credential)==doc,'Selection changed')
            require(_load(authority,publication_id,chosen['publication_sha256'],ids,now)==chosen,'Review changed')
    recheck()
    b={k:chosen[k] for k in ('publication_id','publication_sha256','plan_sha256','generation','revision')}
    b['valid_until']=doc['expires_at']
    a=journal.reserve_simulation(b,[digest(dict(simulation_only=True,selection=chosen['selection_sha256'],proposal=h)) for h in ids])
    for i,o in enumerate(journal.operations(a)):
        try:
            recheck()
            journal.transition_simulation(a,o['id'],'SUBMISSION_STARTED')
        except Exception:
            journal.transition_simulation(a,o['id'],'ABORTED_BEFORE_SUBMISSION')
            raise
        try:
            if uncertain_index==i:
                journal.transition_simulation(a,o['id'],'SUBMISSION_UNCERTAIN')
                break
            for state in ('SUBMITTED','VERIFICATION_PENDING','VERIFIED'):
                recheck()
                journal.transition_simulation(a,o['id'],state)
        except Exception:
            journal.transition_simulation(a,o['id'],'SUBMISSION_UNCERTAIN')
            raise
    return dict(application_id=a,state=journal.get(a)['state'],simulation_only=True,effective_access_verified=False,permission_application_authorized=False,assessment_execution_authorized=False)
