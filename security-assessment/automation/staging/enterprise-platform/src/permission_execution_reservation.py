"""Durable, single-use reservation foundation; no GMP transport or live release.

All reservations are held. This intentionally does not turn an authorization
record into a callable mutation capability. A later executor must implement
per-operation fresh-state verification and explicit reconciliation.
"""
import json
from uuid import uuid4
from state import canonical_json, digest, require
import permission_execution_authority as auth
import permission_exact_review as exact
import operator_review_integration as operator
from permission_execution_policy import NAME, SUBMIT, validate_manifest, verify_evidence, ts

KEY='permission_execution_reservation_schema_version'
TABLE='permission_execution_reservations_v1'
DDL='''CREATE TABLE permission_execution_reservations_v1 (
 reservation_id TEXT PRIMARY KEY NOT NULL,
 authorization_id TEXT UNIQUE NOT NULL REFERENCES permission_execution_authorizations_v1(authorization_id),
 evidence_nonce TEXT UNIQUE NOT NULL,
 role_uuid TEXT UNIQUE NOT NULL,
 document TEXT NOT NULL)'''


def schema(authority, required=True):
    auth.schema(authority)
    db=authority.db
    meta=db.execute('SELECT value FROM metadata WHERE key=?',(KEY,)).fetchone()
    table=db.execute('SELECT type,sql FROM sqlite_master WHERE name=?',(TABLE,)).fetchone()
    if meta is None:
        require(table is None,'Unversioned reservation table')
        require(not required,'Explicit reservation initialization required')
        return False
    require(meta[0]=='1' and table is not None and table[0]=='table' and ' '.join(table[1].split())==' '.join(DDL.split()),'Reservation schema mismatch')
    require(db.execute('SELECT 1 FROM sqlite_master WHERE type=? AND tbl_name=?',('trigger',TABLE)).fetchone() is None,'Unexpected reservation trigger')
    return True


def initialize(authority, credential, reason):
    with authority._transaction():
        principal,started=authority._authenticate_configuration_actor(credential,operator.INIT_PERMISSION,reason)
        require(not schema(authority,required=False),'Reservation schema already initialized')
        authority.db.execute(DDL); authority.db.execute('INSERT INTO metadata VALUES (?,?)',(KEY,'1'))
        schema(authority); authority._check_expiration(principal,started)
    return dict(initialized=True,actor=principal.subject,live_submission_enabled=False,assessment_execution_authorized=False)


def reserve(authority, authorization_id, expected_sha256, fresh_evidence, credential, reason):
    """Consume one authorization into a durable HOLD, rechecking all bindings.

    The distinct submitter needs SUBMIT and audit.read for receipt validation.
    This is not a live claim: it has no release or transport method. All later
    reservations for the same role are blocked until a future reconciliation
    implementation exists; a crash cannot silently reset the hold.
    """
    with authority._transaction():
        schema(authority)
        principal,started=authority._authenticate_configuration_actor(credential,SUBMIT,reason)
        active=authority.get_active_configuration(); cfg=active['configuration']; require(NAME in cfg,'No active execution policy')
        policy=cfg[NAME]; review=cfg['permission-policy.json']; require(policy['enabled'] is True and principal.subject==policy['submitter_subject'],'Disabled policy or wrong submitter')
        row=authority.db.execute('SELECT * FROM '+auth.TABLE+' WHERE authorization_id=?',(authorization_id,)).fetchone()
        require(row is not None,'Authorization missing'); doc=json.loads(row['document'])
        fields={'schema_version','mode','authorization_id','publication_id','receipt_id','receipt_sha256','generation','revision','policy_sha256','manifest_sha256','evidence_sha256','evidence_nonce','authorizer','submitter','operations','manifest','signed_evidence','recorded_at','expires_at','reason','authorization_recorded','live_submission_enabled','assessment_execution_authorized','authorization_sha256'}
        require(type(doc) is dict and set(doc)==fields and row['document']==canonical_json(doc),'Authorization schema or encoding mismatch')
        require(doc['authorization_sha256']==expected_sha256==digest({k:v for k,v in doc.items() if k!='authorization_sha256'}),'Authorization digest mismatch')
        require(type(doc['schema_version']) is int and doc['schema_version']==1 and doc['mode']=='bounded_resource_grant_authorization' and doc['authorization_recorded'] is True and doc['live_submission_enabled'] is False and doc['assessment_execution_authorized'] is False,'Unsafe authorization state')
        require(all(doc[k]==row[k] for k in ('authorization_id','publication_id','receipt_id','evidence_nonce')),'Authorization row mismatch')
        require((doc['generation'],doc['revision'])==(active['generation'],active['revision']) and doc['policy_sha256']==digest(policy),'Authorization configuration drift')
        require(doc['authorizer']==policy['authorizer_subject'] and doc['submitter']==principal.subject,'Authorization actor mismatch')
        require(ts(doc['recorded_at']) and ts(doc['expires_at']) and doc['recorded_at']<=started<doc['expires_at'],'Authorization expired')
        record=exact.read(authority,doc['publication_id'],credential); selection=record['selection']
        require(record['receipt_id']==doc['receipt_id'] and record['receipt_sha256']==doc['receipt_sha256'] and (selection['generation'],selection['revision'])==(active['generation'],active['revision']) and record['recorded_at']<=doc['recorded_at']<record['expires_at'],'Receipt binding mismatch')
        chosen=exact._load(authority,doc['publication_id'],selection['publication_sha256'],[p['proposal_sha256'] for p in selection['selected']],started)
        require(chosen==selection,'Selection drift')
        receipt=authority.db.execute('SELECT document FROM '+operator.RECEIPTS+' WHERE publication_id=?',(doc['publication_id'],)).fetchone()
        manifest=doc['manifest']; require(doc['manifest_sha256']==manifest['manifest_sha256'] and json.loads(receipt[0])['reason']=='Role-bound resource review only; manifest SHA256 '+doc['manifest_sha256'],'Manifest commitment mismatch')
        ops=validate_manifest(manifest,selection,policy,review); require(ops==doc['operations'],'Operation mismatch')
        def verify(envelope,now):
            return verify_evidence(envelope,policy=policy,organization=authority.organization,generation=active['generation'],revision=active['revision'],manifest=manifest,now=now)
        require(verify(doc['signed_evidence'],started)==doc['evidence_sha256'] and doc['signed_evidence']['document']['nonce']==doc['evidence_nonce'],'Original evidence mismatch')
        fresh_hash=verify(fresh_evidence,started); fresh=fresh_evidence['document']
        require(doc['recorded_at']<=fresh['observed_at'],'Fresh evidence predates authorization')
        require(authority.db.execute('SELECT 1 FROM '+auth.TABLE+' WHERE evidence_nonce=?',(fresh['nonce'],)).fetchone() is None,'Authorization evidence replay')
        require(authority.db.execute('SELECT 1 FROM '+TABLE+' WHERE authorization_id=? OR evidence_nonce=? OR role_uuid=?',(authorization_id,fresh['nonce'],policy['role_uuid'])).fetchone() is None,'Existing reservation or role hold requires reconciliation')
        now=authority._check_expiration(principal,started)
        until=min(doc['expires_at'],record['expires_at'],principal.expires_at,fresh['observed_at']+policy['max_evidence_age_seconds'])
        require(now<until,'Reservation expired before commit')
        result=dict(schema_version=1,reservation_id=str(uuid4()),authorization_id=authorization_id,authorization_sha256=expected_sha256,generation=active['generation'],revision=active['revision'],role_uuid=policy['role_uuid'],submitter=principal.subject,operation_sha256=[x['operation_sha256'] for x in ops],fresh_evidence_sha256=fresh_hash,signed_fresh_evidence=fresh_evidence,evidence_nonce=fresh['nonce'],reserved_at=now,valid_until=until,reason=reason,state='HELD_NO_TRANSPORT',live_submission_enabled=False,permission_application_authorized=False,assessment_execution_authorized=False)
        result['reservation_sha256']=digest(result)
        authority.db.execute('INSERT INTO '+TABLE+' VALUES (?,?,?,?,?)',(result['reservation_id'],authorization_id,fresh['nonce'],policy['role_uuid'],canonical_json(result)))
        require(authority._check_expiration(principal,started)<until,'Reservation expired before commit')
        return result
