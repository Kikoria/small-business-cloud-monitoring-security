"""Authenticated execution-authority REHEARSAL interface. No live GMP transport.

Files are digest-pinned inputs; credentials never appear in command arguments.
Collector request exports derive from the durable journal, not caller-provided
permission IDs. Root-controlled transfer to the collector is still necessary.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path
from admin_cli import acquire_credential, failure_code
from admin_workflow import AdministrativeAuthority, DisabledIdentityProvider
from adapters.credentials.oidc import OIDCProvider
from bootstrap import load_bootstrap
from adapters.greenbone.permission_application import identifier
from adapters.greenbone.permission_reconciliation import parse_json, MAX_EVIDENCE_BYTES
from state import require
from permission_execution_policy import hex_value
import permission_execution_authority as auth
import permission_execution_reservation as res
import permission_execution_lifecycle as life


def pinned_bytes(path, expected, limit=MAX_EVIDENCE_BYTES):
    require(hex_value(expected),'Invalid input digest')
    with Path(path).open('rb') as stream:
        raw=stream.read(limit+1)
    require(0<len(raw)<=limit,'Invalid input size')
    require(hashlib.sha256(raw).hexdigest()==expected,'Input digest mismatch')
    return raw


def pinned_json(path, expected):
    return parse_json(pinned_bytes(path,expected))


def prefix_request(store,rid,credential,reason):
    """Export an exact, authenticated journal-derived collector request, no writes."""
    with store._transaction():
        r,a=life._load(store,identifier(rid)); h=life._history(store,r,a)
        principal,started=life._actor(store,credential,reason,r)
        life._active(store,r,a)
        require(h['phase'] in ('READY','ACKNOWLEDGED'),'No observation permitted in this phase')
        ids=list(h['ids']) if h['phase']=='READY' else h['ids']+[h['pending']]
        minimum=max(h['last'],h['observed'])
        now=store._check_expiration(principal,started)
        require(minimum<=now<r['valid_until'],'Reservation expired or clock regressed')
        return dict(request=dict(schema_version=1,reservation=r,acknowledged_permission_ids=ids,minimum_observed_at=minimum),phase=h['phase'],event_count=h['sequence'],journal_head_sha256=h['previous'],simulation_only=True,live_submission_enabled=False,permission_application_authorized=False,assessment_execution_authorized=False)


def parser():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bootstrap',required=True)
    p.add_argument('--bootstrap-sha256',required=True)
    p.add_argument('--database',required=True)
    p.add_argument('--browser',action='store_true')
    p.add_argument('--redirect-uri',default='http://127.0.0.1:8765/callback')
    sub=p.add_subparsers(dest='operation',required=True)
    def cmd(name):
        q=sub.add_parser(name);q.add_argument('--reason',required=True);return q
    def file(q,name):
        q.add_argument('--'+name,required=True);q.add_argument('--'+name+'-sha256',required=True)
    for name in ('initialize-authorization','initialize-reservation','initialize-rehearsal'):
        cmd(name)
    q=cmd('authorize-review');q.add_argument('--publication-id',required=True);file(q,'manifest');file(q,'evidence')
    q=cmd('reserve-hold');q.add_argument('--authorization-id',required=True);q.add_argument('--authorization-sha256',required=True);file(q,'evidence')
    for name in ('rehearsal-status','rehearsal-prefix-request','rehearsal-start','rehearsal-acknowledge','rehearsal-verify','rehearsal-recover'):
        q=cmd(name);q.add_argument('--reservation-id',required=True)
        if name in ('rehearsal-start','rehearsal-verify'):file(q,'evidence')
        if name=='rehearsal-acknowledge':
            file(q,'simulated-creation');file(q,'simulated-readback')
    return p


def dispatch(store,args,credential):
    op=args.operation;reason=args.reason
    def document(name):return pinned_json(getattr(args,name),getattr(args,name+'_sha256'))
    if op=='initialize-authorization':return auth.initialize(store,credential,reason)
    if op=='initialize-reservation':return res.initialize(store,credential,reason)
    if op=='initialize-rehearsal':return life.initialize(store,credential,reason)
    if op=='authorize-review':return auth.authorize(store,identifier(args.publication_id),document('manifest'),document('evidence'),credential,reason)
    if op=='reserve-hold':return res.reserve(store,identifier(args.authorization_id),args.authorization_sha256,document('evidence'),credential,reason)
    rid=identifier(args.reservation_id)
    if op=='rehearsal-status':return life.status(store,rid,credential,reason)
    if op=='rehearsal-prefix-request':return prefix_request(store,rid,credential,reason)
    if op=='rehearsal-start':return life.begin_rehearsal(store,rid,document('evidence'),credential,reason)
    if op=='rehearsal-verify':return life.verify_rehearsal(store,rid,document('evidence'),credential,reason)
    if op=='rehearsal-acknowledge':
        return life.acknowledge_rehearsal(store,rid,pinned_bytes(args.simulated_creation,args.simulated_creation_sha256,1048576),pinned_bytes(args.simulated_readback,args.simulated_readback_sha256,1048576),credential,reason)
    if op=='rehearsal-recover':return life.recover_rehearsal(store,rid,credential,reason)
    raise ValueError('Unsupported operation')


def main(argv=None):
    args=parser().parse_args(argv);phase='bootstrap'
    try:
        path=Path(args.bootstrap);raw=pinned_bytes(path,args.bootstrap_sha256)
        doc=load_bootstrap(path);require(path.read_bytes()==raw,'Bootstrap changed during load')
        phase='provider_configuration';trust=doc['authentication']['trust'];provider=OIDCProvider(trust)
        phase='credential_acquisition';credential=acquire_credential(args,trust)
        phase='authority_operation'
        with AdministrativeAuthority(args.database,create=False,organization=doc['organization'],principal_provider=provider,identity_provider=DisabledIdentityProvider()) as store:
            result=dispatch(store,args,credential)
        phase='result_output'
        print(json.dumps(dict(result=result,simulation_only=True,live_submission_enabled=False,permission_application_authorized=False,assessment_execution_authorized=False),allow_nan=False));return 0
    except Exception as exc:
        print(json.dumps(dict(error=failure_code(exc),phase=phase,operation=args.operation,state_may_have_changed=args.operation not in ('rehearsal-status','rehearsal-prefix-request') and phase in ('authority_operation','result_output'))),file=sys.stderr);return 1

if __name__=='__main__':raise SystemExit(main())
