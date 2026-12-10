"""Enroll two pre-provisioned review users into a candidate bootstrap, never overwrite trust."""
import argparse, copy, hashlib, json, sqlite3, sys, uuid
from pathlib import Path

ROLES = {'review-registrar':['greenbone.permission.review.register'], 'review-approver':['greenbone.permission.review.approve'], 'review-rejector':['greenbone.permission.review.reject']}

def candidate(old, subjects):
    doc=copy.deepcopy(old); trust=doc['authentication']['trust']
    if len(set(subjects)) != 2 or any(str(uuid.UUID(s)) != s or s in trust['subject_scopes'] for s in subjects):
        raise ValueError('New distinct canonical subjects required')
    for role, permissions in ROLES.items():
        if role in trust['role_mappings'] and trust['role_mappings'][role] != permissions:
            raise ValueError('Conflicting role mapping')
        trust['role_mappings'][role]=permissions
    for subject in subjects: trust['subject_scopes'][subject]=copy.deepcopy(doc['organization'])
    return doc

def main():
    from bootstrap import load_bootstrap
    from adapters.credentials.oidc import OIDCProvider
    from adapters.credentials.interactive_oidc import acquire
    p=argparse.ArgumentParser(); p.add_argument('--bootstrap',type=Path,required=True); p.add_argument('--sha256',required=True); p.add_argument('--database',type=Path,required=True); p.add_argument('--revision',required=True); p.add_argument('--output',type=Path,required=True); p.add_argument('--redirect-uri',default='http://127.0.0.1:8765/callback'); a=p.parse_args()
    raw=a.bootstrap.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=a.sha256.lower(): raise ValueError('Bootstrap digest mismatch')
    if a.output.parent.resolve()!=a.bootstrap.parent.resolve() or a.output.exists(): raise ValueError('Candidate must be new and in trust directory')
    def state():
        with sqlite3.connect(a.database.resolve().as_uri()+'?mode=ro',uri=True) as db:
            if db.execute('SELECT generation, revision FROM active_configuration').fetchall()!=[(1,a.revision)]: raise ValueError('Unexpected active revision')
    state(); before=hashlib.sha256(a.database.read_bytes()).hexdigest()
    old=load_bootstrap(a.bootstrap)
    subjects=[input('Review registrar Keycloak UUID: ').strip(),input('Review approver Keycloak UUID: ').strip()]
    doc=candidate(old,subjects); trust=doc['authentication']['trust']; provider=OIDCProvider(trust)
    for subject, name, permissions in zip(subjects,['permission-review-registrar','permission-review-approver'],[{'authority.read',*ROLES['review-registrar']},{'authority.read',*ROLES['review-approver'],*ROLES['review-rejector']}]):
        print('Sign in as '+name,flush=True)
        token=acquire(trust['issuer'],trust['allowed_clients'][0],a.redirect_uri,trust['ca_file'])
        try: principal=provider.authenticate(token)
        finally: del token
        expected='oidc:'+hashlib.sha256(json.dumps([trust['issuer'],subject],separators=(',',':')).encode()).hexdigest()
        if principal.subject!=expected or set(principal.permissions)!=permissions or principal.customer_id!=doc['organization']['customer_id'] or principal.environment!=doc['organization']['environment']: raise ValueError('Unexpected subject, scope or permissions')
        print('PASS: '+name+' exact permissions verified')
    state()
    if a.bootstrap.read_bytes()!=raw or hashlib.sha256(a.database.read_bytes()).hexdigest()!=before: raise ValueError('Original state changed')
    payload=json.dumps(doc,indent=2).encode('utf-8')
    with a.output.open('xb') as f: f.write(payload)
    print('Candidate bootstrap:',a.output); print('Candidate SHA256:',hashlib.sha256(payload).hexdigest()); print('PASS: Original bootstrap and authority database unchanged')
    print('PASS: Two review identities validated; candidate not activated')

if __name__=='__main__':
    try: main()
    except Exception as exc:
        print('FAIL: '+type(exc).__name__,file=sys.stderr); sys.exit(1)
