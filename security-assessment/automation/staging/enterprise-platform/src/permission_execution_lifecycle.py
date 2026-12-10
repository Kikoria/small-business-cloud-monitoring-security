"""Durable rehearsal of a held reservation, never a live submission capability.

Each event is committed independently. An unresolved simulated submission is a
terminal hold. There is no transport, credential or release method. The event
chain is an integrity check, not protection against a malicious database writer.
"""
import json
import hashlib
from state import canonical_json, digest, require
import permission_execution_authority as auth
import permission_execution_reservation as res
import operator_review_integration as operator
from permission_execution_policy import NAME, SUBMIT, validate_manifest
from permission_execution_prefix import verify
from adapters.greenbone.permission_application import validate_creation_response, validate_readback

KEY='permission_execution_rehearsal_schema_version'
TABLE='permission_execution_rehearsal_events_v1'
HEAD='permission_execution_rehearsal_heads_v1'
HEAD_DDL='''CREATE TABLE permission_execution_rehearsal_heads_v1 (
 reservation_id TEXT PRIMARY KEY NOT NULL REFERENCES permission_execution_reservations_v1(reservation_id),
 sequence INTEGER NOT NULL,
 head_sha256 TEXT NOT NULL)'''
DDL='''CREATE TABLE permission_execution_rehearsal_events_v1 (
 reservation_id TEXT NOT NULL REFERENCES permission_execution_reservations_v1(reservation_id),
 sequence INTEGER NOT NULL,
 evidence_nonce TEXT UNIQUE,
 document TEXT NOT NULL,
 PRIMARY KEY(reservation_id,sequence))'''


def schema(authority, required=True):
    res.schema(authority)
    db=authority.db
    meta=db.execute('SELECT value FROM metadata WHERE key=?',(KEY,)).fetchone()
    table=db.execute('SELECT type,sql FROM sqlite_master WHERE name=?',(TABLE,)).fetchone()
    head=db.execute('SELECT type,sql FROM sqlite_master WHERE name=?',(HEAD,)).fetchone()
    if meta is None:
        require(table is None and head is None,'Unversioned rehearsal table'); require(not required,'Explicit rehearsal initialization required'); return False
    require(meta[0]=='1' and table is not None and table[0]=='table' and ' '.join(table[1].split())==' '.join(DDL.split()),'Rehearsal schema mismatch')
    require(head is not None and head[0]=='table' and ' '.join(head[1].split())==' '.join(HEAD_DDL.split()),'Rehearsal head schema mismatch')
    require(db.execute('SELECT 1 FROM sqlite_master WHERE type=? AND tbl_name IN (?,?)',('trigger',TABLE,HEAD)).fetchone() is None,'Unexpected rehearsal trigger')
    return True


def initialize(authority, credential, reason):
    with authority._transaction():
        principal,started=authority._authenticate_configuration_actor(credential,operator.INIT_PERMISSION,reason)
        require(not schema(authority,False),'Rehearsal schema already initialized')
        authority.db.execute(DDL); authority.db.execute(HEAD_DDL); authority.db.execute('INSERT INTO metadata VALUES (?,?)',(KEY,'1'))
        schema(authority); authority._check_expiration(principal,started)
    return dict(initialized=True,actor=principal.subject,simulation_only=True,live_submission_enabled=False,assessment_execution_authorized=False)


def _load(authority,rid):
    schema(authority)
    row=authority.db.execute('SELECT * FROM '+res.TABLE+' WHERE reservation_id=?',(rid,)).fetchone()
    require(row is not None,'Reservation missing'); r=json.loads(row['document'])
    require(row['document']==canonical_json(r) and r['reservation_sha256']==digest({k:v for k,v in r.items() if k!='reservation_sha256'}) and all(r[k]==row[k] for k in ('reservation_id','authorization_id','evidence_nonce','role_uuid')),'Reservation integrity mismatch')
    require(r['state']=='HELD_NO_TRANSPORT' and all(r[k] is False for k in ('live_submission_enabled','permission_application_authorized','assessment_execution_authorized')),'Not a non-executable hold')
    ar=authority.db.execute('SELECT * FROM '+auth.TABLE+' WHERE authorization_id=?',(r['authorization_id'],)).fetchone()
    require(ar is not None,'Authorization missing'); a=json.loads(ar['document'])
    require(ar['document']==canonical_json(a) and r['authorization_sha256']==a['authorization_sha256']==digest({k:v for k,v in a.items() if k!='authorization_sha256'}) and a['authorization_id']==r['authorization_id'] and a['generation']==r['generation'] and a['revision']==r['revision'] and a['submitter']==r['submitter'] and r['operation_sha256']==[x['operation_sha256'] for x in a['operations']],'Authorization binding mismatch')
    return r,a


def _history(authority,r,a):
    rows=authority.db.execute('SELECT * FROM '+TABLE+' WHERE reservation_id=? ORDER BY sequence',(r['reservation_id'],)).fetchall()
    ids=[]; phase='READY'; pending=None; previous=r['reservation_sha256']; last=r['reserved_at']; observed=r['reserved_at']; used=set()
    historical=authority._validated_snapshot(r['revision']); policy=historical[NAME]
    require(digest(policy)==a['policy_sha256'] and validate_manifest(a['manifest'],a['manifest']['selection'],policy,historical['permission-policy.json'])==a['operations'],'Historical policy or operation drift')
    for i,row in enumerate(rows,1):
        e=json.loads(row['document'])
        require(set(e)=={'reservation_id','sequence','previous_sha256','event_sha256','actor','at','index','kind','data','simulation_only'} and row['document']==canonical_json(e) and e['event_sha256']==digest({k:v for k,v in e.items() if k!='event_sha256'}) and e['previous_sha256']==previous and e['sequence']==row['sequence']==i and e['reservation_id']==r['reservation_id'] and e['actor']==r['submitter'] and e['simulation_only'] is True and e['index']==len(ids) and e['at']>=last,'Rehearsal history integrity mismatch')
        kind=e['kind']; d=e['data']; nonce=row['evidence_nonce']
        require(phase not in ('UNCERTAIN','STOPPED','COMPLETE'),'Event follows terminal hold')
        if kind in ('STARTED','VERIFIED'):
            require(type(d) is dict and set(d)=={'envelope','envelope_sha256'} and d['envelope_sha256']==digest(d['envelope']),'Evidence event mismatch')
            doc=d['envelope']['document']; require(nonce==doc['nonce'] and nonce not in used,'Evidence nonce mismatch'); used.add(nonce)
            rr=doc['reconciliation']; require(rr['observed_at']>observed and rr['observed_at']>=last and rr['observed_at']<=e['at'],'Observation ordering mismatch'); observed=rr['observed_at']
            expected=ids if kind=='STARTED' else ids+[pending]
            require(verify(d['envelope'],reservation=r,manifest=a['manifest'],policy=policy,organization=authority.organization,ids=expected,owner=policy['owner_uuid'],now=e['at'],minimum_observed_at=last)==d['envelope_sha256'],'Historical signature mismatch')
            if kind=='STARTED':
                require(phase=='READY' and len(ids)<len(a['operations']) and rr['acknowledged_permission_ids']==ids,'Unexpected start'); phase='STARTED'
            else:
                require(phase=='ACKNOWLEDGED' and rr['acknowledged_permission_ids']==ids+[pending],'Unexpected verification'); ids.append(pending); pending=None; phase='COMPLETE' if len(ids)==len(a['operations']) else 'READY'
        elif kind=='ACKNOWLEDGED':
            require(nonce is None and phase=='STARTED' and set(d)=={'permission_id','readback_sha256','operation_sha256','creation_response_sha256','readback_response_sha256'} and d['permission_id'] not in ids and d['operation_sha256']==a['operations'][len(ids)]['operation_sha256'],'Unexpected acknowledgement'); pending=d['permission_id']; phase='ACKNOWLEDGED'
        elif kind=='UNCERTAIN':
            require(nonce is None and phase in ('STARTED','ACKNOWLEDGED') and set(d)=={'reason'},'Unexpected uncertain state'); phase='UNCERTAIN'
        elif kind=='STOPPED':
            require(nonce is None and phase=='READY' and set(d)=={'reason'},'Unexpected stop'); phase='STOPPED'
        else: raise ValueError('Unknown rehearsal event')
        previous=e['event_sha256']; last=e['at']
    head=authority.db.execute('SELECT sequence,head_sha256 FROM '+HEAD+' WHERE reservation_id=?',(r['reservation_id'],)).fetchone()
    require((not rows and head is None) or (head is not None and head[0]==len(rows) and head[1]==previous),'Rehearsal history truncated or head mismatch')
    return dict(phase=phase,ids=ids,pending=pending,last=last,observed=observed,previous=previous,sequence=len(rows))


def _actor(authority,credential,reason,r):
    # A durable live pilot claim permanently closes this rehearsal reservation.
    if authority.db.execute("SELECT 1 FROM sqlite_master WHERE name='permission_live_pilot_v1'").fetchone():
        require(authority.db.execute('SELECT 1 FROM permission_live_pilot_v1 WHERE reservation_id=?',(r['reservation_id'],)).fetchone() is None,'Live pilot claim excludes rehearsal')
    principal,started=authority._authenticate_configuration_actor(credential,SUBMIT,reason)
    require(principal.subject==r['submitter'],'Wrong rehearsal submitter'); return principal,started


def _active(authority,r,a):
    active=authority.get_active_configuration(); cfg=active['configuration']
    require((r['generation'],r['revision'])==(active['generation'],active['revision']) and NAME in cfg,'Configuration drift')
    p=cfg[NAME]; require(p['enabled'] is True and digest(p)==a['policy_sha256'] and p['role_uuid']==r['role_uuid'] and p['submitter_subject']==r['submitter'],'Execution policy drift')
    require(validate_manifest(a['manifest'],a['manifest']['selection'],p,cfg['permission-policy.json'])==a['operations'],'Operation drift')
    return p


def _append(authority,r,h,principal,started,kind,data,nonce=None,*,require_fresh=True,evidence_max_age=None):
    now=authority._check_expiration(principal,started); require(now>=h['last'],'Clock regressed')
    if require_fresh: require(now<r['valid_until'],'Reservation expired')
    if nonce is not None:
        require(authority.db.execute('SELECT 1 FROM '+auth.TABLE+' WHERE evidence_nonce=?',(nonce,)).fetchone() is None and authority.db.execute('SELECT 1 FROM '+res.TABLE+' WHERE evidence_nonce=?',(nonce,)).fetchone() is None,'Evidence nonce already used')
        require(authority.db.execute('SELECT 1 FROM '+TABLE+' WHERE evidence_nonce=?',(nonce,)).fetchone() is None,'Prefix replay rejected')
    e=dict(reservation_id=r['reservation_id'],sequence=h['sequence']+1,previous_sha256=h['previous'],actor=principal.subject,at=now,index=len(h['ids']),kind=kind,data=data,simulation_only=True);e['event_sha256']=digest(e)
    authority.db.execute('INSERT INTO '+TABLE+' VALUES (?,?,?,?)',(r['reservation_id'],e['sequence'],nonce,canonical_json(e)))
    if h['sequence']==0:
        authority.db.execute('INSERT INTO '+HEAD+' VALUES (?,?,?)',(r['reservation_id'],e['sequence'],e['event_sha256']))
    else:
        changed=authority.db.execute('UPDATE '+HEAD+' SET sequence=?,head_sha256=? WHERE reservation_id=? AND sequence=? AND head_sha256=?',(e['sequence'],e['event_sha256'],r['reservation_id'],h['sequence'],h['previous'])).rowcount
        require(changed==1,'Rehearsal head changed')
    end=authority._check_expiration(principal,started)
    if evidence_max_age is not None:
        require(end-data['envelope']['document']['reconciliation']['observed_at']<=evidence_max_age,'Prefix evidence expired before commit')
    if require_fresh: require(end<r['valid_until'],'Reservation expired before commit')
    return e


def _prefix(authority,r,a,p,h,envelope,ids,now):
    # The owner is a simulation assumption only. A future live transport must pin
    # and independently authenticate its actual Greenbone credential owner.
    require(envelope['document']['reconciliation']['observed_at']>h['observed'],'New source observation required')
    sha=verify(envelope,reservation=r,manifest=a['manifest'],policy=p,organization=authority.organization,ids=ids,owner=p['owner_uuid'],now=now,minimum_observed_at=max(h['observed'],h['last']))
    return dict(envelope=envelope,envelope_sha256=sha),envelope['document']['nonce']


def begin_rehearsal(authority,rid,envelope,credential,reason):
    with authority._transaction():
        r,a=_load(authority,rid); h=_history(authority,r,a); principal,started=_actor(authority,credential,reason,r); p=_active(authority,r,a)
        require(h['phase']=='READY','Rehearsal not ready'); data,nonce=_prefix(authority,r,a,p,h,envelope,h['ids'],started)
        return _append(authority,r,h,principal,started,'STARTED',data,nonce,evidence_max_age=p['max_evidence_age_seconds'])


def acknowledge_rehearsal(authority,rid,creation_response,readback_response,credential,reason):
    with authority._transaction():
        r,a=_load(authority,rid); h=_history(authority,r,a); principal,started=_actor(authority,credential,reason,r); _active(authority,r,a)
        require(h['phase']=='STARTED','No pending simulated submission'); uid=validate_creation_response(creation_response)
        require(uid not in h['ids'],'Duplicate permission acknowledgement'); op=a['operations'][len(h['ids'])]['operation']; result=validate_readback(op,uid,readback_response)
        return _append(authority,r,h,principal,started,'ACKNOWLEDGED',dict(permission_id=uid,readback_sha256=digest(result),operation_sha256=a['operations'][len(h['ids'])]['operation_sha256'],creation_response_sha256=hashlib.sha256(creation_response.encode() if isinstance(creation_response,str) else creation_response).hexdigest(),readback_response_sha256=hashlib.sha256(readback_response.encode() if isinstance(readback_response,str) else readback_response).hexdigest()))


def verify_rehearsal(authority,rid,envelope,credential,reason):
    with authority._transaction():
        r,a=_load(authority,rid); h=_history(authority,r,a); principal,started=_actor(authority,credential,reason,r); p=_active(authority,r,a)
        require(h['phase']=='ACKNOWLEDGED','No pending simulated verification'); data,nonce=_prefix(authority,r,a,p,h,envelope,h['ids']+[h['pending']],started)
        return _append(authority,r,h,principal,started,'VERIFIED',data,nonce,evidence_max_age=p['max_evidence_age_seconds'])


def recover_rehearsal(authority,rid,credential,reason):
    """Never resumes an unresolved simulated submission. Works after expiry/drift."""
    with authority._transaction():
        r,a=_load(authority,rid); h=_history(authority,r,a); principal,started=_actor(authority,credential,reason,r)
        require(h['phase'] in ('READY','STARTED','ACKNOWLEDGED'),'Rehearsal already terminal')
        kind='STOPPED' if h['phase']=='READY' else 'UNCERTAIN'
        return _append(authority,r,h,principal,started,kind,dict(reason=reason),require_fresh=False)


def status(authority,rid,credential,reason):
    with authority._transaction():
        r,a=_load(authority,rid); h=_history(authority,r,a); principal,started=_actor(authority,credential,reason,r); authority._check_expiration(principal,started)
        return dict(reservation_id=rid,phase=h['phase'],verified_count=len(h['ids']),remaining_count=len(a['operations'])-len(h['ids']),acknowledged_permission_ids=h['ids'],pending_permission_id=h['pending'],event_count=h['sequence'],simulation_only=True,live_submission_enabled=False,permission_application_authorized=False,assessment_execution_authorized=False,effective_access_verified=False)
