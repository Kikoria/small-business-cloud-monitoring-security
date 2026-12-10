"""Portable administrative CLI. Credentials are read from a non-echoing terminal."""
import argparse
import getpass
import hashlib
import json
import sys
from pathlib import Path
from configuration import load_configuration, strict_json_pairs, reject_constant
from bootstrap import load_bootstrap
from adapters.credentials.oidc import OIDCProvider
from admin_workflow import AdministrativeAuthority, DisabledIdentityProvider
from state import require, StateError, RevisionConflict
from configuration import ConfigurationError
import sqlite3
import time
from adapters.credentials.interactive_oidc import acquire


def parser():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bootstrap', required=True)
    p.add_argument('--bootstrap-sha256', required=True)
    p.add_argument('--database', required=True)
    p.add_argument('--browser', action='store_true')
    p.add_argument('--redirect-uri', default='http://127.0.0.1:8765/callback')
    sub=p.add_subparsers(dest='operation',required=True)
    for name in ('status','show','audit'):
        sub.add_parser(name)
    for name in ('initialize','register','approve','activate','review-register','review-approve','review-reject'):
        q=sub.add_parser(name)
        q.add_argument('--reason',required=True)
        if name=='register': q.add_argument('--config-dir',required=True)
        if name in ('approve','activate'): q.add_argument('--revision',required=True)
        if name=='activate':
            q.add_argument('--approval-id',required=True)
            q.add_argument('--expected-generation',type=int,required=True)
            q.add_argument('--rollback',action='store_true')
        if name=='review-register': q.add_argument('--publication',required=True)
        if name in ('review-approve','review-reject'):
            q.add_argument('--publication-id',required=True)
            q.add_argument('--publication-sha256',required=True)
    sub.add_parser('operator-journal-initialize').add_argument('--reason',required=True)
    q = sub.add_parser('operator-review-record')
    q.add_argument('--reason',required=True)
    q.add_argument('--publication-id',required=True)
    q.add_argument('--publication-sha256',required=True)
    sub.add_parser('operator-review-show').add_argument('--publication-id',required=True)
    return p


def dispatch(store,args,credential):
    op=args.operation
    if op in ('status','show','audit'): return store.read_administrative(op,credential)
    if op=='register':
        configs,_,_=load_configuration(args.config_dir,include_permissions=True)
        return store.register_configuration(configs,credential,args.reason)
    if op=='approve': return store.approve_configuration(args.revision,credential,args.reason)
    if op=='activate': return store.activate_configuration(args.revision,args.approval_id,credential,args.reason,args.expected_generation,rollback=args.rollback)
    if op=='review-register':
        with Path(args.publication).open('rb') as stream: raw=stream.read(33554433)
        require(len(raw)<=33554432,'Publication too large')
        doc=json.loads(raw.decode('utf-8'),object_pairs_hook=strict_json_pairs,parse_constant=reject_constant)
        return store.register_review(doc,credential,args.reason)
    if op in ('review-approve','review-reject'):
        return store.decide_review(args.publication_id,args.publication_sha256,op.split('-')[1],credential,args.reason)
    if op=='operator-journal-initialize':
        return store.initialize_operator_journal(credential,args.reason)
    if op=='operator-review-record':
        return store.record_operator_review(args.publication_id,args.publication_sha256,credential,args.reason)
    if op=='operator-review-show':
        return store.read_operator_review(args.publication_id,credential)
    raise ValueError('Unsupported operation')


def acquire_credential(args, trust):
    if args.browser:
        clients = trust.get('allowed_clients', [])
        require(len(clients) == 1, 'Browser flow requires exactly one trusted client')
        return acquire(trust['issuer'], clients[0], args.redirect_uri, trust.get('ca_file'))
    require(sys.stdin.isatty(), 'Interactive terminal required')
    return getpass.getpass('OIDC access token: ')


# Never print arbitrary exception messages, tokens, or tracebacks.
_SAFE_STATE_ERRORS = {
    'Configuration authentication failed': 'authentication_failed',
    'Configuration permission missing': 'permission_missing',
    'Configuration principal scope mismatch': 'scope_mismatch',
    'Configuration principal expired': 'credential_expired',
    'Configuration authority expired before commit': 'credential_expired',
    'Matching configuration approval required': 'approval_mismatch',
    'Configuration approval already consumed': 'approval_consumed',
    'Configuration separation of duties required': 'independent_actor_required',
    'Independent configuration actor required': 'independent_actor_required',
    'Authenticated registration missing': 'registration_missing',
    'Configuration revision already active': 'revision_already_active',
    'Bootstrap digest mismatch': 'bootstrap_digest_mismatch',
    'Bootstrap changed during load': 'bootstrap_changed',
}

def failure_code(exc):
    if isinstance(exc, RevisionConflict):
        return 'generation_conflict'
    if isinstance(exc, StateError):
        return _SAFE_STATE_ERRORS.get(str(exc), 'state_rejected')
    if isinstance(exc, ConfigurationError):
        return 'configuration_invalid'
    if isinstance(exc, sqlite3.Error):
        return 'database_error'
    if isinstance(exc, OSError):
        return 'io_error'
    return 'operation_failed'


def main(argv=None):
    args=parser().parse_args(argv)
    phase = "bootstrap"
    try:
        # The expected digest must come from trusted deployment administration.
        path=Path(args.bootstrap)
        raw=path.read_bytes()
        require(hashlib.sha256(raw).hexdigest()==args.bootstrap_sha256,'Bootstrap digest mismatch')
        doc=load_bootstrap(path)
        require(path.read_bytes()==raw,'Bootstrap changed during load')
        phase = "provider_configuration"
        provider=OIDCProvider(doc['authentication']['trust'])
        phase = "credential_acquisition"
        credential=acquire_credential(args,doc['authentication']['trust'])
        kwargs=dict(organization=doc['organization'],principal_provider=provider,identity_provider=DisabledIdentityProvider())
        phase = 'authority_operation'
        if args.operation=='initialize':
            # Authenticate before exclusive creation, using the same authority checks.
            gate=object.__new__(AdministrativeAuthority)
            gate.organization=doc['organization']; gate._principal_provider=provider; gate._clock=time.time
            principal,now=gate._authenticate_configuration_actor(credential,'authority.initialize',args.reason)
            gate._check_expiration(principal,now)
            with AdministrativeAuthority(args.database,create=True,**kwargs) as store:
                result={'initialized':True,'actor':principal.subject,'assessment_execution_authorized':False}
        else:
            with AdministrativeAuthority(args.database,create=False,**kwargs) as store:
                result=dispatch(store,args,credential)
        phase = "result_output"
        print(json.dumps(result,allow_nan=False))
        return 0
    except Exception as exc:
        print(json.dumps({'error': failure_code(exc), 'phase': phase,
                          'operation': args.operation,
                          'state_may_have_changed': phase in ('authority_operation', 'result_output')},
                         allow_nan=False), file=sys.stderr)
        return 1

if __name__=='__main__':
    raise SystemExit(main())
