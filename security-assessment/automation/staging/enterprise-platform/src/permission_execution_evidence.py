"""Signer-side construction of a bounded evidence envelope.

Use only inside a protected collector process. No CLI, key generation, or key
storage is provided here. A caller-supplied SQL reader is a trust boundary,
not an authenticated data source; do not expose this function as a signing API.
"""
from uuid import uuid4
from state import canonical_json, digest
from adapters.greenbone.permission_reconciliation import parse_json, EXPECTED_FIELDS
from adapters.greenbone.permission_discovery import index_entities, canonical_uuid
from adapters.greenbone.permission_initialization import digest as row_digest
from permission_execution_policy import check, ts, validate_manifest, verify_evidence

COLLECTIONS = sorted(EXPECTED_FIELDS-{'schema_version','read_only','observed_at'})


def observe(raw, manifest, policy, review, *, now):
    validate_manifest(manifest, manifest['selection'], policy, review)
    s = parse_json(raw)
    check(type(s) is dict and set(s)==EXPECTED_FIELDS and type(s['schema_version']) is int and s['schema_version']==1 and s['read_only']=='on', 'Independent read-only snapshot required')
    check(ts(now) and ts(s['observed_at']) and 0<=now-s['observed_at']<=policy['max_evidence_age_seconds'], 'Stale source observation')
    check(all(type(s[k]) is list and all(type(r) is dict for r in s[k]) for k in COLLECTIONS), 'Invalid SQL collections')
    users=index_entities(s['users']); roles=index_entities(s['roles']); index_entities(s['groups'])
    matches=[r for r in roles.values() if r['name'].casefold()==review['inventory']['role_name'].casefold()]
    check(len(matches)==1,'Dedicated role missing or ambiguous')
    r=matches[0]; owner=users.get(r['owner']); check(owner is not None,'Role owner missing')
    check(r['name']==review['inventory']['role_name'] and r['uuid']==policy['role_uuid'] and owner['uuid']==policy['owner_uuid'],'Role identity or owner drift')
    check(not any(m['role']==r['id'] for m in s['role_memberships']), 'Role has members')
    for k in ('permissions','permissions_trash'):
        check(not any(p['subject_type']=='role' and p['subject']==r['id'] for p in s[k]), 'Role has grants')
    role=dict(role_name=r['name'],role_uuid=r['uuid'],owner_uuid=owner['uuid'],owner_name=owner['name'],member_count=0,active_grants_to_role=0,trashed_grants_to_role=0,empty_role_verified=True)
    resources={}
    for resource in s['resources']:
        uid=canonical_uuid(resource['uuid']); check(uid not in resources and type(resource['trashed']) is bool,'Ambiguous resource or location')
        resources[uid]=resource
    for task in s['tasks']:
        uid=canonical_uuid(task['uuid']); check(uid not in resources and type(task['hidden']) is int and task['hidden'] in (0,2),'Ambiguous task or location')
        resources[uid]=task
    selected=[]
    for expected in policy['resources']:
        x=resources.get(expected['resource_uuid']); check(x is not None and x.get('resource_type')==expected['resource_type'] and x.get('trashed') is False and users.get(x['owner'],{}).get('uuid')==policy['owner_uuid'],'Resource identity, owner or location drift')
        selected.append(dict(**expected,owner_uuid=policy['owner_uuid'],trashed=False))
    # Match the previous role-bound review's fingerprint convention exactly.
    fingerprint=digest({k:sorted(row_digest(row) for row in s[k]) for k in COLLECTIONS})
    check(fingerprint==manifest['sql_inventory_sha256'] and role==manifest['role'],'Independent snapshot differs from review')
    return s['observed_at'],role,selected,fingerprint


def attest(raw, manifest, policy, review, *, organization, generation, revision, key, now):
    """Sign the observed SQL evidence, not caller-provided attestation fields."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    check(isinstance(key,Ed25519PrivateKey) and key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()==policy['evidence_public_key'],'Signing key not pinned')
    check((generation,revision)==(manifest['selection']['generation'],manifest['selection']['revision']), 'Review generation drift')
    observed,role,resources,fingerprint=observe(raw,manifest,policy,review,now=now)
    doc=dict(schema_version=1,organization=organization,generation=generation,revision=revision,manifest_sha256=manifest['manifest_sha256'],nonce=str(uuid4()),observed_at=observed,sql_inventory_sha256=fingerprint,role=role,resources=resources)
    envelope=dict(document=doc,signature=key.sign(canonical_json(doc).encode('utf-8')).hex())
    verify_evidence(envelope,policy=policy,organization=organization,generation=generation,revision=revision,manifest=manifest,now=now)
    return envelope
