"""Explicit execution authorization ledger for bounded resource read grants.

No transport or submission entrypoint. A recorded authorization is only usable by
 a future executor that atomically claims it and revalidates live evidence.
"""
import json
from uuid import uuid4
from state import require, digest, canonical_json
import operator_review_integration as operator
import permission_exact_review as exact
from permission_execution_policy import NAME, AUTHORIZE, validate_manifest, verify_evidence

KEY='permission_execution_authorization_schema_version'
TABLE='permission_execution_authorizations_v1'
DDL='''CREATE TABLE permission_execution_authorizations_v1 (
 authorization_id TEXT PRIMARY KEY NOT NULL,
 publication_id TEXT UNIQUE NOT NULL REFERENCES permission_reviews(publication_id),
 receipt_id TEXT UNIQUE NOT NULL REFERENCES operator_review_receipts_v2(receipt_id),
 evidence_nonce TEXT UNIQUE NOT NULL,
 document TEXT NOT NULL)'''


def schema(authority, required=True):
    db=authority.db
    row=db.execute('SELECT value FROM metadata WHERE key=?',(KEY,)).fetchone()
    table=db.execute('SELECT type,sql FROM sqlite_master WHERE name=?',(TABLE,)).fetchone()
    if row is None:
        require(table is None,'Unversioned execution authorization table')
        require(not required,'Explicit execution authorization initialization required')
        return False
    require(row[0]=='1' and table is not None and table[0]=='table' and ' '.join(table[1].split())==' '.join(DDL.split()),'Execution authorization schema mismatch')
    require(db.execute('SELECT 1 FROM sqlite_master WHERE type=? AND tbl_name=?',('trigger',TABLE)).fetchone() is None,'Unexpected execution authorization trigger')
    exact._schema(authority)
    return True


def initialize(authority, credential, reason):
    with authority._transaction():
        principal,started=authority._authenticate_configuration_actor(credential,operator.INIT_PERMISSION,reason)
        exact._schema(authority)
        require(not schema(authority,required=False),'Execution authorization schema already initialized')
        authority.db.execute(DDL)
        authority.db.execute('INSERT INTO metadata VALUES (?,?)',(KEY,'1'))
        schema(authority)
        authority._check_expiration(principal,started)
    return dict(initialized=True,actor=principal.subject,live_submission_enabled=False,assessment_execution_authorized=False)


def authorize(authority, publication_id, manifest, evidence, credential, reason):
    """Separate authenticated authorization. No external calls within transaction.

    Signature trust comes only from an independently activated configuration.
    This function cannot promote a historical review from an older generation.
    """
    with authority._transaction():
        schema(authority)
        principal,started=authority._authenticate_configuration_actor(credential,AUTHORIZE,reason)
        active=authority.get_active_configuration(); config=active['configuration']
        require(NAME in config,'Separate execution policy not active')
        policy=config[NAME]; review=config['permission-policy.json']
        require(policy['enabled'] is True and principal.subject==policy['authorizer_subject'],'Execution policy disabled or wrong authorizer')
        # Exact read independently validates historical receipt, proposal digests and row linkage.
        # New authorizer must also possess authority.audit.read, not just AUTHORIZE.
        record=exact.read(authority,publication_id,credential)
        selection=record['selection']
        require((selection['generation'],selection['revision'])==(active['generation'],active['revision']),'Review configuration drift')
        require(record['recorded_at']<=started<record['expires_at'],'Review expired')
        row=authority.db.execute('SELECT * FROM permission_reviews WHERE publication_id=?',(publication_id,)).fetchone()
        require(row is not None and row['status']=='approved','Independent approval required')
        actors={row['registrant'],row['reviewer'],record['operator']}
        require(len(actors)==3 and principal.subject not in actors and policy['submitter_subject'] not in actors,'Independent execution principals required')
        # Revalidate active revision and review publication audit at authorization time.
        ready=exact._load(authority,publication_id,selection['publication_sha256'],[x['proposal_sha256'] for x in selection['selected']],started)
        require(ready==selection,'Recorded selection drift')
        receipt_row=authority.db.execute('SELECT document FROM '+operator.RECEIPTS+' WHERE publication_id=?',(publication_id,)).fetchone()
        receipt=json.loads(receipt_row[0])
        require(receipt['reason']=='Role-bound resource review only; manifest SHA256 '+manifest['manifest_sha256'],'Operator manifest commitment mismatch')
        ops=validate_manifest(manifest,selection,policy,review)
        evidence_hash=verify_evidence(evidence,policy=policy,organization=authority.organization,generation=active['generation'],revision=active['revision'],manifest=manifest,now=started)
        require(record['recorded_at']<=evidence['document']['observed_at'],'Evidence predates operator receipt')
        end=authority._check_expiration(principal,started)
        expires=min(record['expires_at'],principal.expires_at,evidence['document']['observed_at']+policy['max_evidence_age_seconds'],started+policy['max_authorization_age_seconds'])
        require(end<expires,'Authorization expired before commit')
        doc=dict(schema_version=1,mode='bounded_resource_grant_authorization',authorization_id=str(uuid4()),publication_id=publication_id,receipt_id=record['receipt_id'],receipt_sha256=record['receipt_sha256'],generation=active['generation'],revision=active['revision'],policy_sha256=digest(policy),manifest_sha256=manifest['manifest_sha256'],evidence_sha256=evidence_hash,evidence_nonce=evidence['document']['nonce'],authorizer=principal.subject,submitter=policy['submitter_subject'],operations=ops,manifest=manifest,signed_evidence=evidence,recorded_at=end,expires_at=expires,reason=reason,authorization_recorded=True,live_submission_enabled=False,assessment_execution_authorized=False)
        doc['authorization_sha256']=digest(doc)
        require(authority.db.execute('SELECT 1 FROM '+TABLE+' WHERE publication_id=? OR evidence_nonce=?',(publication_id,doc['evidence_nonce'])).fetchone() is None,'Authorization replay rejected')
        authority.db.execute('INSERT INTO '+TABLE+' VALUES (?,?,?,?,?)',(doc['authorization_id'],publication_id,record['receipt_id'],doc['evidence_nonce'],canonical_json(doc)))
        require(authority._check_expiration(principal,started)<expires,'Authorization expired before commit')
        return doc
