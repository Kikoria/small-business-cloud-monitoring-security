"""Signed sequential SQL observations; no live transport or signer service.

The caller must be a protected collector. This module does not turn arbitrary
operator supplied SQL into independently authenticated evidence.
"""
from uuid import uuid4, UUID
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.exceptions import InvalidSignature
from adapters.greenbone.permission_application import identifier
from state import canonical_json, digest
from permission_execution_policy import check, fields, hex_value, ts
from permission_execution_delta import reconcile_prefix


def verify(envelope, *, reservation, manifest, policy, organization, ids, owner, now, minimum_observed_at, purpose="rehearsal_prefix_observation"):
    fields(envelope, {'document','signature'}); doc=envelope['document']
    fields(doc, {'schema_version','purpose','organization','generation','revision','reservation_id',
                 'reservation_sha256','manifest_sha256','mutation_owner_uuid','nonce','reconciliation'})
    check(type(doc['schema_version']) is int and doc['schema_version']==1 and purpose in ('rehearsal_prefix_observation','live_pilot_observation') and doc['purpose']==purpose, 'Unsupported prefix evidence purpose')
    check(doc['organization']==organization and doc['generation']==reservation['generation'] and doc['revision']==reservation['revision'] and doc['reservation_id']==reservation['reservation_id'] and doc['reservation_sha256']==reservation['reservation_sha256'] and doc['manifest_sha256']==manifest['manifest_sha256'] and doc['mutation_owner_uuid']==identifier(owner), 'Prefix evidence binding mismatch')
    check(UUID(identifier(doc['nonce'])).version==4, 'Invalid prefix nonce')
    r=doc['reconciliation']; fields(r, {'schema_version','manifest_sha256','acknowledged_permission_ids','verified_prefix_count','remaining_count','observed_at','sql_inventory_sha256','only_expected_sql_changes','effective_access_verified','permission_application_authorized','assessment_execution_authorized','reconciliation_sha256'})
    check(type(r['schema_version']) is int and r['schema_version']==1 and r['manifest_sha256']==manifest['manifest_sha256'] and r['acknowledged_permission_ids']==ids and type(r['verified_prefix_count']) is int and r['verified_prefix_count']==len(ids) and type(r['remaining_count']) is int and r['remaining_count']==len(manifest['operations'])-len(ids), 'Prefix mismatch')
    check(len(set(ids))==len(ids) and all(identifier(x)==x for x in ids) and 0<=len(ids)<=len(manifest['operations']), 'Invalid acknowledged IDs')
    check(ts(now) and ts(minimum_observed_at) and ts(r['observed_at']) and minimum_observed_at<=r['observed_at']<=now and now-r['observed_at']<=policy['max_evidence_age_seconds'], 'Stale or out-of-order prefix observation')
    check(r['only_expected_sql_changes'] is True and all(r[k] is False for k in ('effective_access_verified','permission_application_authorized','assessment_execution_authorized')), 'Unsafe reconciliation flags')
    check(hex_value(r['sql_inventory_sha256']) and digest({k:v for k,v in r.items() if k!='reconciliation_sha256'})==r['reconciliation_sha256'], 'Reconciliation digest mismatch')
    check(hex_value(envelope['signature'],128), 'Invalid prefix signature')
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(policy['evidence_public_key'])).verify(bytes.fromhex(envelope['signature']),canonical_json(doc).encode())
    except (InvalidSignature,ValueError) as exc:
        raise ValueError('Prefix signature rejected') from exc
    return digest(envelope)


def attest(before_raw, after_raw, *, reservation, manifest, policy, review, organization, ids, owner, key, now, minimum_observed_at, purpose="rehearsal_prefix_observation"):
    check(isinstance(key,Ed25519PrivateKey) and key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()==policy['evidence_public_key'], 'Signing key not pinned')
    check((reservation['generation'],reservation['revision'])==(manifest['selection']['generation'],manifest['selection']['revision']), 'Review generation drift')
    result=reconcile_prefix(before_raw,after_raw,manifest,policy,review,ids,mutation_owner_uuid=owner,now=now)
    doc=dict(schema_version=1,purpose=purpose,organization=organization,generation=reservation['generation'],revision=reservation['revision'],reservation_id=reservation['reservation_id'],reservation_sha256=reservation['reservation_sha256'],manifest_sha256=manifest['manifest_sha256'],mutation_owner_uuid=owner,nonce=str(uuid4()),reconciliation=result)
    envelope=dict(document=doc,signature=key.sign(canonical_json(doc).encode()).hex())
    verify(envelope,reservation=reservation,manifest=manifest,policy=policy,organization=organization,ids=ids,owner=owner,now=now,minimum_observed_at=minimum_observed_at,purpose=purpose)
    return envelope
