"""Single-operation pilot candidate. No CLI or deployment launcher.

Requires a separately activated live policy, dedicated GMP credential, distinct
signed evidence purpose, fresh authorization/hold and a protected runtime.
The committed claim survives network failure; no automatic retry or next grant.
"""
import json
from state import require, canonical_json, digest
from adapters.credentials.providers import BasicCredential
from adapters.greenbone.permission_application import identifier, prepare_grant, parse_response, validate_creation_response, validate_readback
from adapters.greenbone.connection import unix_connection
import permission_execution_lifecycle as life
import permission_execution_reservation as res
import permission_execution_authority as auth
import operator_review_integration as operator
from permission_execution_prefix import verify
from permission_execution_policy import SUBMIT as HOLD_SCOPE, NAME as EXECUTION_NAME
from permission_live_pilot_policy import NAME, SUBMIT, PURPOSE

KEY='permission_live_pilot_schema_version'
TABLE='permission_live_pilot_v1'
DDL='''CREATE TABLE permission_live_pilot_v1 (
 reservation_id TEXT PRIMARY KEY NOT NULL REFERENCES permission_execution_reservations_v1(reservation_id),
 role_uuid TEXT UNIQUE NOT NULL,
 pre_nonce TEXT UNIQUE NOT NULL,
 post_nonce TEXT UNIQUE,
 state TEXT NOT NULL,
 document TEXT NOT NULL)'''


def schema(store, required=True):
    life.schema(store)
    meta=store.db.execute('SELECT value FROM metadata WHERE key=?',(KEY,)).fetchone()
    table=store.db.execute('SELECT type,sql FROM sqlite_master WHERE name=?',(TABLE,)).fetchone()
    if meta is None:
        require(table is None,'Unversioned live pilot table');require(not required,'Explicit pilot initialization required');return False
    require(meta[0]=='1' and table is not None and table[0]=='table' and ' '.join(table[1].split())==' '.join(DDL.split()),'Live pilot schema mismatch')
    require(store.db.execute('SELECT 1 FROM sqlite_master WHERE type=? AND tbl_name=?',('trigger',TABLE)).fetchone() is None,'Unexpected pilot trigger')
    return True


def initialize(store, credential, reason):
    with store._transaction():
        principal,started=store._authenticate_configuration_actor(credential,operator.INIT_PERMISSION,reason)
        require(not schema(store,False),'Pilot schema already initialized')
        store.db.execute(DDL);store.db.execute('INSERT INTO metadata VALUES (?,?)',(KEY,'1'));schema(store);store._check_expiration(principal,started)
    return dict(initialized=True,actor=principal.subject,assessment_execution_authorized=False)


def context(store,rid,credential,reason):
    schema(store);r,a=life._load(store,identifier(rid));h=life._history(store,r,a)
    require(h['sequence']==0,'Rehearsed reservation cannot be released')
    principal,started=store._authenticate_configuration_actor(credential,SUBMIT,reason)
    require(principal.subject==r['submitter'] and HOLD_SCOPE in principal.permissions,'Wrong live pilot submitter or missing scope')
    p=life._active(store,r,a);cfg=store.get_active_configuration()['configuration']
    require(NAME in cfg and cfg[NAME]['enabled'] is True,'Independent live pilot policy not active')
    pilot=cfg[NAME];op=a['operations'][0]
    require(pilot['operation_sha256']==op['operation_sha256'],'Pilot must pin first exact selected operation')
    return r,a,p,pilot,principal,started,cfg['deployment.json']['greenbone']['connection']


def _new_nonce(store,nonce):
    for table,column in ((auth.TABLE,'evidence_nonce'),(res.TABLE,'evidence_nonce'),(life.TABLE,'evidence_nonce'),(TABLE,'pre_nonce'),(TABLE,'post_nonce')):
        require(store.db.execute(f'SELECT 1 FROM {table} WHERE {column}=?',(nonce,)).fetchone() is None,'Evidence replay rejected')


def _fresh(store,r,a,p,pilot,envelope,ids,now,minimum):
    sha=verify(envelope,reservation=r,manifest=a['manifest'],policy=p,organization=store.organization,ids=ids,owner=pilot['mutation_user_uuid'],now=now,minimum_observed_at=minimum,purpose=PURPOSE)
    nonce=envelope['document']['nonce'];_new_nonce(store,nonce)
    return sha,nonce


def _row(store,rid):
    row=store.db.execute('SELECT * FROM '+TABLE+' WHERE reservation_id=?',(rid,)).fetchone()
    if row is None:return None
    doc=json.loads(row['document']);require(canonical_json(doc)==row['document'] and doc['record_sha256']==digest({k:v for k,v in doc.items() if k!='record_sha256'}) and all(doc[k]==row[k] for k in ('reservation_id','role_uuid','pre_nonce','post_nonce','state')),'Pilot record integrity mismatch')
    return doc


def _write(store,doc,prior=None):
    doc['record_sha256']=digest({k:v for k,v in doc.items() if k!='record_sha256'})
    if prior is None:
        store.db.execute('INSERT INTO '+TABLE+' VALUES (?,?,?,?,?,?)',(doc['reservation_id'],doc['role_uuid'],doc['pre_nonce'],doc['post_nonce'],doc['state'],canonical_json(doc)))
    else:
        require(store.db.execute('UPDATE '+TABLE+' SET post_nonce=?,state=?,document=? WHERE reservation_id=? AND state=?',(doc['post_nonce'],doc['state'],canonical_json(doc),doc['reservation_id'],prior)).rowcount==1,'Pilot state changed')
    return doc


def _bound(doc,r,a,pilot):
    require(doc['reservation_sha256']==r['reservation_sha256'] and doc['authorization_sha256']==a['authorization_sha256'] and doc['policy_sha256']==digest(pilot) and doc['operation_sha256']==a['operations'][0]['operation_sha256'] and doc['actor']==r['submitter'],'Pilot binding mismatch')


def _authenticate(client, secret, policy):
    require(type(secret) is BasicCredential and secret.username==policy['mutation_username'],'Wrong mutation credential')
    parse_response(client.authenticate(secret.username,secret.password),'authenticate_response','200')
    root=parse_response(client.get_user(policy['mutation_user_uuid']),'get_users_response','200')
    users=root.findall('user')
    require(len(users)==1 and users[0].get('id')==policy['mutation_user_uuid'] and [x.text for x in users[0].findall('name')]==[policy['mutation_username']],'Mutation account identity mismatch')


def submit(store,rid,envelope,credential,reason,secret,*,client_factory=None,connection_factory=None):
    """Perform one exact request only after a durable claim. No retry on error.

    The external call occurs within a second bounded authority write transaction,
    after committing the claim. A crash/rollback leaves CLAIMED, never READY.
    Protected service/credential deployment is a separate prerequisite.
    """
    require(not store.db.in_transaction,'Pilot requires top-level committed transaction')
    with store._transaction():
        r,a,p,pilot,principal,started,settings=context(store,rid,credential,reason)
        require(_row(store,rid) is None,'Existing claim requires reconciliation')
        require(started<r['valid_until'],'Reservation expired')
        _fresh(store,r,a,p,pilot,envelope,[],started,r['reserved_at'])
        require(type(secret) is BasicCredential and secret.username==pilot['mutation_username'],'Wrong mutation credential')
    settings=dict(settings,timeout_seconds=min(settings['timeout_seconds'],5))
    if client_factory is None:
        from gvm.protocols.gmp import GMP
        client_factory=GMP
    connection=(connection_factory or unix_connection)(settings)
    claimed=False
    try:
        with client_factory(connection) as client:
            _authenticate(client,secret,pilot)
            with store._transaction():
                r,a,p,pilot,principal,started,_=context(store,rid,credential,reason)
                require(_row(store,rid) is None and started<r['valid_until'],'Already claimed or expired')
                sha,nonce=_fresh(store,r,a,p,pilot,envelope,[],started,r['reserved_at'])
                now=store._check_expiration(principal,started);require(now<r['valid_until'] and now-envelope['document']['reconciliation']['observed_at']<=p['max_evidence_age_seconds'],'Evidence expired before claim')
                doc=dict(schema_version=1,reservation_id=rid,role_uuid=r['role_uuid'],reservation_sha256=r['reservation_sha256'],authorization_sha256=a['authorization_sha256'],policy_sha256=digest(pilot),operation_sha256=a['operations'][0]['operation_sha256'],actor=principal.subject,pre_nonce=nonce,pre_evidence=envelope,pre_evidence_sha256=sha,post_nonce=None,state='CLAIMED',claimed_at=now,reason=reason,assessment_execution_authorized=False,effective_access_verified=False)
                _write(store,doc);require(store._check_expiration(principal,started)<r['valid_until'],'Claim expired before commit')
            claimed=True
            # Do not allow other authority writers to activate/recover while the
            # bounded external call is in progress. No distributed atomicity.
            with store._transaction():
                r,a,p,pilot,principal,started,_=context(store,rid,credential,reason)
                doc=_row(store,rid);require(doc is not None and doc['state']=='CLAIMED','Claim not available');_bound(doc,r,a,pilot)
                now=store._check_expiration(principal,started);require(now<r['valid_until'] and now-envelope['document']['reconciliation']['observed_at']<=p['max_evidence_age_seconds'],'Claim expired before request')
                require(doc['pre_evidence']==envelope and doc['pre_evidence_sha256']==verify(envelope,reservation=r,manifest=a['manifest'],policy=p,organization=store.organization,ids=[],owner=pilot['mutation_user_uuid'],now=now,minimum_observed_at=r['reserved_at'],purpose=PURPOSE),'Claim evidence changed')
                operation=a['operations'][0]['operation']
                # Only this one mutation is exposed; derive arguments, never take XML/args from caller.
                creation=client.create_permission(**prepare_grant(operation))
                uid=validate_creation_response(creation)
                readback=client.get_permission(uid);validate_readback(operation,uid,readback)
                now=store._check_expiration(principal,started);require(now<r['valid_until'],'Acknowledgement expired')
                doc.update(state='ACKNOWLEDGED',permission_id=uid,acknowledged_at=now,creation_response=creation.decode() if isinstance(creation,bytes) else creation,readback_response=readback.decode() if isinstance(readback,bytes) else readback)
                _write(store,doc,'CLAIMED')
            return doc
    except Exception:
        # Deliberately do not retry. If the claim committed, even a local error
        # may be a remote success. CLAIMED remains a durable uncertain hold.
        if claimed: raise RuntimeError('Pilot claim requires reconciliation; never retry') from None
        raise RuntimeError('Pilot session or claim rejected') from None


def verify_post(store,rid,envelope,credential,reason):
    with store._transaction():
        r,a,p,pilot,principal,started,_=context(store,rid,credential,reason)
        doc=_row(store,rid);require(doc is not None and doc['state']=='ACKNOWLEDGED','No pending pilot acknowledgement');_bound(doc,r,a,pilot)
        require(validate_creation_response(doc['creation_response'])==doc['permission_id'],'Creation acknowledgement mismatch');validate_readback(a['operations'][0]['operation'],doc['permission_id'],doc['readback_response'])
        require(verify(doc['pre_evidence'],reservation=r,manifest=a['manifest'],policy=p,organization=store.organization,ids=[],owner=pilot['mutation_user_uuid'],now=doc['claimed_at'],minimum_observed_at=r['reserved_at'],purpose=PURPOSE)==doc['pre_evidence_sha256'],'Historical signature mismatch')
        require(started<r['valid_until'],'Reservation expired; manual reconciliation required')
        sha,nonce=_fresh(store,r,a,p,pilot,envelope,[doc['permission_id']],started,doc['acknowledged_at'])
        now=store._check_expiration(principal,started);require(now<r['valid_until'] and now-envelope['document']['reconciliation']['observed_at']<=p['max_evidence_age_seconds'],'Post evidence expired')
        doc.update(state='VERIFIED',post_nonce=nonce,post_evidence=envelope,post_evidence_sha256=sha,verified_at=now)
        _write(store,doc,'ACKNOWLEDGED');require(store._check_expiration(principal,started)<r['valid_until'],'Verification expired before commit')
        return doc


def hold_uncertain(store,rid,credential,reason):
    # Recovery works after configuration or reservation expiry, never reopens a claim.
    with store._transaction():
        schema(store);r,a=life._load(store,identifier(rid));principal,started=store._authenticate_configuration_actor(credential,SUBMIT,reason)
        require(principal.subject==r['submitter'] and HOLD_SCOPE in principal.permissions,'Wrong pilot submitter')
        doc=_row(store,rid);require(doc is not None and doc['state'] in ('CLAIMED','ACKNOWLEDGED'),'No unresolved claim')
        doc.update(state='UNCERTAIN',recovery_reason=reason,recovered_at=store._check_expiration(principal,started));prior=store.db.execute('SELECT state FROM '+TABLE+' WHERE reservation_id=?',(rid,)).fetchone()[0]
        return _write(store,doc,prior)


def prefix_request(store,rid,credential,reason):
    """Authenticated, journal-derived request for the protected pilot signer."""
    with store._transaction():
        r,a,p,pilot,principal,started,_=context(store,rid,credential,reason)
        doc=_row(store,rid)
        if doc is None:
            ids=[];minimum=r['reserved_at']
        else:
            _bound(doc,r,a,pilot);require(doc['state']=='ACKNOWLEDGED','No pilot observation permitted')
            uid=validate_creation_response(doc['creation_response']);require(uid==doc['permission_id'],'Acknowledgement mismatch')
            validate_readback(a['operations'][0]['operation'],uid,doc['readback_response'])
            ids=[uid];minimum=doc['acknowledged_at']
        require(minimum<=store._check_expiration(principal,started)<r['valid_until'],'Reservation expired')
        return dict(schema_version=1,reservation=r,acknowledged_permission_ids=ids,minimum_observed_at=minimum)
