"""Protected sequential observations for the existing non-executable rehearsal.

Root provisions job.json and prefix-request.json. The service itself captures
and stores the initial SQL baseline; no caller-supplied SQL is accepted. A
trusted root administrator can still fabricate requests or replace the service.
The authority must validate every resulting envelope and journal transition.
"""
import json
import os
from pathlib import Path
import sys
import time
from uuid import UUID
from adapters.greenbone.permission_application import identifier
from adapters.greenbone.permission_reconciliation import parse_json, MAX_EVIDENCE_BYTES
from state import canonical_json, digest
from permission_execution_policy import NAME, check, fields, ts, hex_value, verify_evidence
from permission_execution_evidence import attest, observe
from permission_execution_prefix import attest as attest_prefix
from permission_evidence_collector import ROOT, PRIVATE, acquire, protected_read, private_create, publish


def baseline_name(nonce):
    check(UUID(identifier(nonce)).version==4,'Invalid baseline nonce')
    return 'baseline-'+nonce+'.json'


def capture(root=ROOT, private=PRIVATE):
    job,raw,key=acquire(root,private);cfg=job['configuration'];now=time.time()
    e=attest(raw,job['manifest'],cfg[NAME],cfg['permission-policy.json'],organization=job['organization'],generation=job['generation'],revision=job['revision'],key=key,now=now)
    # Atomic create-only baseline before publication; orphan baseline on failure
    # is harmless. Raw SQL never leaves the protected directory via this API.
    b=dict(schema_version=1,job_sha256=digest(job),envelope=e,sql=parse_json(raw))
    data=canonical_json(b).encode();check(len(data)<=MAX_EVIDENCE_BYTES,'Baseline exceeds bound')
    private_create(private,baseline_name(e['document']['nonce']),data)
    path=publish(private,e)
    return dict(status='SIGNED_REHEARSAL_BASELINE',file=path.name,evidence_sha256=digest(e),simulation_only=True,permission_application_authorized=False,assessment_execution_authorized=False)


def reconcile_request(job, request, baseline, raw, key, *, now, live_pilot=False):
    fields(request,{'schema_version','reservation','acknowledged_permission_ids','minimum_observed_at'})
    check(type(request['schema_version']) is int and request['schema_version']==1,'Unsupported prefix request')
    r=request['reservation']; fields(r,{'schema_version','reservation_id','authorization_id','authorization_sha256','generation','revision','role_uuid','submitter','operation_sha256','fresh_evidence_sha256','signed_fresh_evidence','evidence_nonce','reserved_at','valid_until','reason','state','live_submission_enabled','permission_application_authorized','assessment_execution_authorized','reservation_sha256'})
    check(type(r['schema_version']) is int and r['schema_version']==1 and r['reservation_sha256']==digest({k:v for k,v in r.items() if k!='reservation_sha256'}),'Reservation integrity mismatch')
    check(r['state']=='HELD_NO_TRANSPORT' and all(r[k] is False for k in ('live_submission_enabled','permission_application_authorized','assessment_execution_authorized')),'Non-executable hold required')
    check(UUID(identifier(r['reservation_id'])).version==4 and UUID(identifier(r['authorization_id'])).version==4 and hex_value(r['authorization_sha256']),'Invalid reservation identity')
    cfg=job['configuration'];p=cfg[NAME];review=cfg['permission-policy.json'];m=job['manifest']
    check((r['generation'],r['revision'])==(job['generation'],job['revision']) and r['role_uuid']==p['role_uuid'] and r['submitter']==p['submitter_subject'] and r['operation_sha256']==[o['operation_sha256'] for o in m['operations']],'Reservation job mismatch')
    minimum=request['minimum_observed_at'];check(all(ts(x) for x in (minimum,now,r['reserved_at'],r['valid_until'])) and r['reserved_at']<=minimum<=now<r['valid_until'] and r['valid_until']-r['reserved_at']<=p['max_authorization_age_seconds'],'Reservation expired or time binding invalid')
    fields(baseline,{'schema_version','job_sha256','envelope','sql'})
    check(type(baseline['schema_version']) is int and baseline['schema_version']==1 and baseline['job_sha256']==digest(job),'Stored baseline job mismatch')
    e=baseline['envelope'];check(e==r['signed_fresh_evidence'] and e['document']['nonce']==r['evidence_nonce'],'Baseline does not match reservation')
    check(verify_evidence(e,policy=p,organization=job['organization'],generation=job['generation'],revision=job['revision'],manifest=m,now=r['reserved_at'])==r['fresh_evidence_sha256'],'Baseline signature or digest mismatch')
    before=canonical_json(baseline['sql']).encode();obs,role,resources,fingerprint=observe(before,m,p,review,now=r['reserved_at'])
    check((obs,role,resources,fingerprint)==tuple(e['document'][k] for k in ('observed_at','role','resources','sql_inventory_sha256')),'Stored baseline SQL differs from signed evidence')
    ids=request['acknowledged_permission_ids'];check(type(ids) is list and len(ids)<=len(m['operations']) and all(identifier(x)==x for x in ids) and len(set(ids))==len(ids),'Invalid acknowledgement list')
    if live_pilot:
        from permission_live_pilot_policy import NAME as PILOT_NAME, PURPOSE, validate_policy
        check(PILOT_NAME in cfg,'Live pilot policy absent')
        pilot=cfg[PILOT_NAME];validate_policy(pilot,p)
        check(pilot['enabled'] is True and pilot['operation_sha256']==m['operations'][0]['operation_sha256'] and len(ids)<=1,'Pilot scope mismatch')
        matches=[u for u in baseline['sql']['users'] if u['uuid']==pilot['mutation_user_uuid']]
        check(len(matches)==1 and matches[0]['name']==pilot['mutation_username'],'Dedicated mutation account identity mismatch')
        return attest_prefix(before,raw,reservation=r,manifest=m,policy=p,review=review,organization=job['organization'],ids=ids,owner=pilot['mutation_user_uuid'],key=key,now=now,minimum_observed_at=minimum,purpose=PURPOSE)
    return attest_prefix(before,raw,reservation=r,manifest=m,policy=p,review=review,organization=job['organization'],ids=ids,owner=p['owner_uuid'],key=key,now=now,minimum_observed_at=minimum)


def run_prefix(root=ROOT,private=PRIVATE,*,live_pilot=False):
    # Read only the fixed root-provisioned request; no arbitrary paths or SQL.
    request=parse_json(protected_read(root/('pilot-prefix-request.json' if live_pilot else 'prefix-request.json'),0));r=request['reservation']
    job,raw,key=acquire(root,private)
    b=parse_json(protected_read(private/baseline_name(r['evidence_nonce']),os.geteuid(),private=True))
    e=reconcile_request(job,request,b,raw,key,now=time.time(),live_pilot=live_pilot)
    path=publish(private,e)
    return dict(status='SIGNED_LIVE_PILOT_PREFIX' if live_pilot else 'SIGNED_REHEARSAL_PREFIX',file=path.name,evidence_sha256=digest(e),verified_prefix_count=e['document']['reconciliation']['verified_prefix_count'],simulation_only=not live_pilot,permission_application_authorized=False,assessment_execution_authorized=False)


def main():
    try:
        check(len(sys.argv)==2 and sys.argv[1] in ('capture','prefix','pilot-prefix'),'Only fixed collector modes accepted')
        result=capture() if sys.argv[1]=='capture' else run_prefix(live_pilot=sys.argv[1]=='pilot-prefix')
        print(canonical_json(result));return 0
    except Exception as exc:
        print(json.dumps(dict(status='REJECTED',exception_type=type(exc).__name__,simulation_only=True,permission_application_authorized=False,assessment_execution_authorized=False)));return 2

if __name__=='__main__':raise SystemExit(main())
