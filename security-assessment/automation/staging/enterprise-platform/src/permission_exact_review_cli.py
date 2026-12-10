"""Authenticated exact resource review CLI. No transport or live execution."""
import argparse
import hashlib
import json
import sys
from pathlib import Path
from admin_cli import acquire_credential, failure_code
from admin_workflow import AdministrativeAuthority, DisabledIdentityProvider
from adapters.credentials.oidc import OIDCProvider
from bootstrap import load_bootstrap
from state import require
import permission_exact_review as exact


def parser():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bootstrap',required=True)
    p.add_argument('--bootstrap-sha256',required=True)
    p.add_argument('--database',required=True)
    p.add_argument('--browser',action='store_true')
    p.add_argument('--redirect-uri',default='http://127.0.0.1:8765/callback')
    sub=p.add_subparsers(dest='operation',required=True)
    sub.add_parser('initialize').add_argument('--reason',required=True)
    sub.add_parser('show').add_argument('--publication-id',required=True)
    for name in ('preview','record'):
        q=sub.add_parser(name)
        q.add_argument('--publication-id',required=True)
        q.add_argument('--publication-sha256',required=True)
        q.add_argument('--proposal-sha256',required=True,action='append')
        if name=='record':
            q.add_argument('--selection-sha256',required=True)
            q.add_argument('--reason',required=True)
    return p


def dispatch(store,args,credential):
    if args.operation=='initialize': return exact.initialize(store,credential,args.reason)
    if args.operation=='show': return exact.read(store,args.publication_id,credential)
    common=(store,args.publication_id,args.publication_sha256,args.proposal_sha256)
    if args.operation=='preview': return exact.preview(*common,credential)
    if args.operation=='record': return exact.record(*common,args.selection_sha256,credential,args.reason)
    raise ValueError('Unsupported operation')


def main(argv=None):
    args=parser().parse_args(argv); phase='bootstrap'
    try:
        path=Path(args.bootstrap); raw=path.read_bytes()
        require(hashlib.sha256(raw).hexdigest()==args.bootstrap_sha256,'Bootstrap digest mismatch')
        doc=load_bootstrap(path)
        require(path.read_bytes()==raw,'Bootstrap changed during load')
        phase='provider_configuration'
        trust=doc['authentication']['trust']; provider=OIDCProvider(trust)
        phase='credential_acquisition'; credential=acquire_credential(args,trust)
        phase='authority_operation'
        with AdministrativeAuthority(args.database,create=False,organization=doc['organization'],principal_provider=provider,identity_provider=DisabledIdentityProvider()) as store:
            result=dispatch(store,args,credential)
        phase='result_output'; print(json.dumps(result,allow_nan=False)); return 0
    except Exception as exc:
        print(json.dumps(dict(error=failure_code(exc),phase=phase,operation=args.operation,
                              state_may_have_changed=args.operation in ('initialize','record') and phase in ('authority_operation','result_output'))),file=sys.stderr)
        return 1

if __name__=='__main__': raise SystemExit(main())
