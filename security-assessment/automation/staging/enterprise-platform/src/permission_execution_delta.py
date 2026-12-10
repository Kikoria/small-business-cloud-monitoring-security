"""Independent SQL prefix reconciliation for future sequential resource grants.

This validates a captured snapshot against the reviewed empty-role baseline.
It does not perform GMP requests, release a reservation, or verify effective access.
"""
from collections import Counter
from state import digest
from adapters.greenbone.permission_reconciliation import parse_json, EXPECTED_FIELDS
from adapters.greenbone.permission_discovery import index_entities, canonical_uuid
from adapters.greenbone.permission_initialization import digest as row_digest
from permission_execution_policy import check, ts
from permission_execution_evidence import observe, COLLECTIONS


def reconcile_prefix(before_raw, after_raw, manifest, policy, review, acknowledged_ids, *, mutation_owner_uuid, now):
    """Require exactly the acknowledged ordered prefix, with no other observed changes.

    A future protected executor must establish mutation_owner_uuid from its
    independently authorized credential and acknowledge IDs from exact GMP
    responses, not from untrusted operator input. These are SQL record checks,
    not signatures, cross-system atomicity or effective-access proof.
    """
    baseline=parse_json(before_raw)
    observed,_,_,_=observe(before_raw,manifest,policy,review,now=baseline['observed_at'])
    after=parse_json(after_raw)
    check(type(after) is dict and set(after)==EXPECTED_FIELDS and type(after['schema_version']) is int and after['schema_version']==1 and after['read_only']=='on','Read-only post-state required')
    check(ts(now) and ts(after['observed_at']) and observed<=after['observed_at']<=now and now-after['observed_at']<=policy['max_evidence_age_seconds'],'Post-state stale or out of order')
    check(type(acknowledged_ids) is list and len(acknowledged_ids)<=len(manifest['operations']),'Invalid acknowledged prefix')
    ids=[canonical_uuid(x) for x in acknowledged_ids]; check(len(set(ids))==len(ids),'Duplicate acknowledgement')
    check(all(type(after[k]) is list and all(type(row) is dict for row in after[k]) for k in COLLECTIONS),'Invalid post-state collections')
    for k in COLLECTIONS:
        if k!='permissions':check(Counter(map(row_digest,baseline[k]))==Counter(map(row_digest,after[k])),'Unexpected collection drift: '+k)
    old={canonical_uuid(row['uuid']):row for row in baseline['permissions']};new={canonical_uuid(row['uuid']):row for row in after['permissions']}
    check(len(old)==len(baseline['permissions']) and len(new)==len(after['permissions']),'Duplicate permission UUID')
    check(all(new.get(uid)==row for uid,row in old.items()),'Existing permission removed or modified')
    check(set(new)-set(old)==set(ids),'Unexpected permission additions or missing acknowledgement')
    users=index_entities(after['users']); roles=index_entities(after['roles']); owner_matches=[r for r in users.values() if r['uuid']==canonical_uuid(mutation_owner_uuid)]
    check(len(owner_matches)==1,'Mutation owner unresolved')
    owner=owner_matches[0]['id']; role=next(r['id'] for r in roles.values() if r['uuid']==policy['role_uuid'])
    resources={r['uuid']:r for r in after['resources']}
    for i,uid in enumerate(ids):
        op=manifest['operations'][i]['operation']; row=new[uid]; target=resources[op['resource_id']]
        expected=dict(uuid=uid,name=op['command'],owner=owner,resource_type=op['resource_type'],resource=target['id'],resource_uuid=op['resource_id'],resource_location=0,subject_type='role',subject=role,subject_location=0)
        check(row==expected and all(type(row[k]) is int for k in ('owner','resource','resource_location','subject','subject_location')),'Permission record does not match exact acknowledged operation')
    result=dict(schema_version=1,manifest_sha256=manifest['manifest_sha256'],acknowledged_permission_ids=ids,verified_prefix_count=len(ids),remaining_count=len(manifest['operations'])-len(ids),observed_at=after['observed_at'],sql_inventory_sha256=digest({k:sorted(row_digest(r) for r in after[k]) for k in COLLECTIONS}),only_expected_sql_changes=True,effective_access_verified=False,permission_application_authorized=False,assessment_execution_authorized=False)
    result['reconciliation_sha256']=digest(result)
    return result
