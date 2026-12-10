"""Narrow execution policy and independent evidence verification.

This is a candidate authority extension, not a Greenbone transport or launcher.
Existing review policies remain dry-run; a separately activated execution policy
is necessary but not sufficient for live submission.
"""
import math
import re
from uuid import UUID
from state import canonical_json, digest
from adapters.greenbone.permissions import validate_policy
from adapters.greenbone.permission_application import prepare_grant, identifier

NAME = 'permission-execution-policy.json'
AUTHORIZE = 'greenbone.permission.execution.authorize'
SUBMIT = 'greenbone.permission.execution.submit'
KINDS = {'config': 'get_configs', 'port_list': 'get_port_lists'}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def hex_value(value, n=64):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{'+str(n)+'}', value) is not None


def fields(value, expected):
    check(type(value) is dict and set(value) == set(expected), 'Unexpected fields')


def ts(value):
    return type(value) in (float,int) and math.isfinite(value) and value > 0


def validate_execution_policy(policy, review_policy):
    validate_policy(review_policy)
    fields(policy, {'schema_version','mode','enabled','role_uuid','owner_uuid','resources',
                    'authorizer_subject','submitter_subject','evidence_public_key','max_evidence_age_seconds',
                    'max_authorization_age_seconds','automatic_permission_removal','automatic_role_assignment',
                    'assessment_execution_allowed'})
    check(type(policy['schema_version']) is int and policy['schema_version']==1
          and policy['mode']=='controlled_resource_grants' and type(policy['enabled']) is bool,
          'Unsupported execution policy')
    role=identifier(policy['role_uuid']); owner=identifier(policy['owner_uuid'])
    check(role!=owner and owner in review_policy['inventory']['ownership_scope']['approved_owner_ids'], 'Owner not approved')
    check(all(policy[k] is False for k in ('automatic_permission_removal','automatic_role_assignment','assessment_execution_allowed')), 'Unsafe capability')
    for k in ('authorizer_subject','submitter_subject'):
        check(isinstance(policy[k],str) and bool(re.fullmatch(r'oidc:[0-9a-f]{64}',policy[k])), 'Pinned OIDC subject required')
    check(policy['authorizer_subject']!=policy['submitter_subject'], 'Independent submitter required')
    check(hex_value(policy['evidence_public_key']) and policy['evidence_public_key']!='0'*64, 'Pinned Ed25519 public key required')
    check(type(policy['max_evidence_age_seconds']) is int and 1<=policy['max_evidence_age_seconds']<=60, 'Unsafe evidence lifetime')
    check(type(policy['max_authorization_age_seconds']) is int and 1<=policy['max_authorization_age_seconds']<=120, 'Unsafe authorization lifetime')
    resources=policy['resources']; check(type(resources) is list and 1<=len(resources)<=17, 'Invalid resource allowlist')
    keys=[]
    for item in resources:
        fields(item,{'resource_type','resource_uuid'})
        kind=item['resource_type']; check(kind in KINDS and KINDS[kind] in review_policy['inventory']['allowed_commands'], 'Unsupported resource type')
        keys.append((kind,identifier(item['resource_uuid'])))
    check(len({uid for _,uid in keys})==len(keys) and keys==sorted(keys), 'Duplicate or noncanonical allowlist')
    return True


def validate_manifest(manifest, selection, policy, review_policy):
    """Reconstruct every request from the recorded selection; never trust provided arguments."""
    validate_execution_policy(policy, review_policy)
    check(policy['enabled'] is True, 'Execution policy disabled')
    fields(manifest, {'schema_version','mode','selection','role','operations','sql_inventory_sha256',
                     'evidence_authenticity_verified','executable','permission_application_authorized',
                     'assessment_execution_authorized','manifest_sha256'})
    check(type(manifest['schema_version']) is int and manifest['schema_version']==1 and manifest['mode']=='role_bound_review_only' and manifest['selection']==selection, 'Manifest selection mismatch')
    check(all(manifest[k] is False for k in ('evidence_authenticity_verified','executable','permission_application_authorized','assessment_execution_authorized')), 'Unexpected review flags')
    check(hex_value(manifest['sql_inventory_sha256']) and digest({k:v for k,v in manifest.items() if k!='manifest_sha256'})==manifest['manifest_sha256'], 'Manifest integrity mismatch')
    role=manifest['role']; fields(role, {'role_name','role_uuid','owner_uuid','owner_name','member_count','active_grants_to_role','trashed_grants_to_role','empty_role_verified'})
    check(all(type(role[k]) is int and role[k]==0 for k in ('member_count','active_grants_to_role','trashed_grants_to_role')), 'Unexpected role counts')
    check(role['role_uuid']==policy['role_uuid'] and role['owner_uuid']==policy['owner_uuid'] and role['role_name']==review_policy['inventory']['role_name'] and role['member_count']==0 and role['active_grants_to_role']==0 and role['trashed_grants_to_role']==0 and role['empty_role_verified'] is True, 'Unexpected role state')
    allowed={(r['resource_type'],r['resource_uuid']) for r in policy['resources']}
    ops=[]; seen=set()
    for item in selection['selected']:
        p=item['proposal']; kind=p['resource_type']; uid=identifier(p['resource_uuid'])
        check(p['operation']=='ensure_role_resource_read_permission' and p['role_name']==role['role_name'] and (kind,uid) in allowed and (kind,uid) not in seen and p['owner_uuid']==policy['owner_uuid'] and p['command']==KINDS[kind] and digest(p)==item['proposal_sha256'], 'Operation outside policy')
        seen.add((kind,uid))
        op=dict(command=p['command'],resource_type=kind,resource_id=uid,subject_type='role',subject_id=policy['role_uuid'])
        ops.append(dict(proposal_sha256=item['proposal_sha256'],operation=op,prepared_gmp_arguments=prepare_grant(op),operation_sha256=digest(op)))
    check(seen==allowed and manifest['operations']==ops,'Exact allowlist or request mismatch')
    return ops


def verify_evidence(envelope, *, policy, organization, generation, revision, manifest, now):
    """Verify signed fresh role/resource evidence using independently pinned public key.

    The signer must be deployed separately and attest actual source observations;
    this verifier does not claim that a signature alone proves SQL completeness.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    fields(envelope, {'document','signature'}); doc=envelope['document']
    fields(doc, {'schema_version','organization','generation','revision','manifest_sha256','nonce',
                 'observed_at','sql_inventory_sha256','role','resources'})
    check(type(doc['schema_version']) is int and doc['schema_version']==1 and doc['organization']==organization and type(doc['generation']) is int and doc['generation']==generation and doc['revision']==revision and doc['manifest_sha256']==manifest['manifest_sha256'], 'Evidence binding mismatch')
    nonce=identifier(doc['nonce']); check(UUID(nonce).version==4, 'Invalid evidence nonce')
    check(ts(now) and ts(doc['observed_at']) and 0<=now-doc['observed_at']<=policy['max_evidence_age_seconds'], 'Stale or future evidence')
    check(doc['sql_inventory_sha256']==manifest['sql_inventory_sha256'] and doc['role']==manifest['role'], 'Independent role/inventory drift')
    expected=[dict(resource_type=r['resource_type'],resource_uuid=r['resource_uuid'],owner_uuid=policy['owner_uuid'],trashed=False) for r in policy['resources']]
    check(doc['resources']==expected, 'Independent resource evidence mismatch')
    check(hex_value(envelope['signature'],128), 'Invalid evidence signature')
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(policy['evidence_public_key'])).verify(bytes.fromhex(envelope['signature']),canonical_json(doc).encode('utf-8'))
    except (InvalidSignature,ValueError) as exc:
        raise ValueError('Evidence signature rejected') from exc
    return digest(envelope)
