"""One-shot POSIX collector candidate; no public signing endpoint or mutation API.
Root provisions the fixed job and trusted runtime; the service UID owns its key.
A root/Docker administrator remains inside the trust boundary. Never pass raw
SQL observations to this entrypoint. Authority independently verifies evidence.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import sys
import time
from uuid import uuid4
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
from adapters.greenbone.permission_reconciliation import parse_json, MAX_EVIDENCE_BYTES
from configuration import validate_configuration
from permission_execution_policy import NAME, check, fields, hex_value, validate_manifest
from permission_execution_evidence import attest
from state import canonical_json, digest

SQL_SHA='a4e96f0b7b6ddcd619b2496a9e8af8f4fb6c91089990851272f203f9837966ea'
ROOT=Path('/etc/enterprise-evidence')
PRIVATE=Path('/var/lib/enterprise-evidence')
# Check the connection in the same read-only transaction as the fixed query.
GUARD="""SELECT json_build_object('login', session_user, 'effective', current_user,
 'database', current_database(), 'read_only', current_setting('transaction_read_only'),
 'privileged', (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls),
 'memberships', (SELECT count(*) FROM pg_catalog.pg_auth_members WHERE member = r.oid),
 'public_schema_create', has_schema_privilege(current_user, 'public', 'CREATE'),
 'database_create', has_database_privilege(current_user, current_database(), 'CREATE'),
 'public_write', EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','f') AND
 (has_table_privilege(current_user,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR
 has_any_column_privilege(current_user,c.oid,'INSERT,UPDATE,REFERENCES'))))
 FROM pg_catalog.pg_roles r WHERE r.rolname=current_user;
"""


def _ancestors(path, owner, private=False):
    check(path.is_absolute() and '..' not in path.parts,'Absolute protected path required')
    for p in reversed(path.parents):
        s=p.lstat()
        if private and p==path.parent:
            check(stat.S_ISDIR(s.st_mode) and s.st_uid==owner and stat.S_IMODE(s.st_mode)==0o700,'Unprotected private directory')
        else:
            check(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'Unprotected parent directory')


def protected_read(path, owner, *, private=False, limit=MAX_EVIDENCE_BYTES):
    _ancestors(path,owner,private)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno()); mode=stat.S_IMODE(s.st_mode)
        check(stat.S_ISREG(s.st_mode) and s.st_uid==owner and s.st_nlink==1 and
              (mode==0o600 if private else not mode&0o022) and 0<s.st_size<=limit,'Unprotected or invalid file')
        data=f.read(limit+1)
        check(len(data)==s.st_size and len(data)<=limit,'File changed or exceeded bound')
        return data


def checked_query(raw):
    check(hashlib.sha256(raw).hexdigest()==SQL_SHA,'SQL source digest mismatch')
    anchor=b"SET LOCAL lock_timeout = '3s';"
    check(raw.count(anchor)==1,'Unexpected SQL source')
    return raw.replace(anchor,anchor+b'\nSET LOCAL search_path=pg_catalog;\nSET LOCAL row_security=off;\n'+GUARD.encode())


def connection(job, root, private):
    fields(job,{'schema_version','organization','generation','revision','configuration','manifest','db_host','db_port','db_user','psql','psql_sha256','ca_sha256'})
    check(type(job['schema_version']) is int and job['schema_version']==1 and type(job['generation']) is int and job['generation']>0 and hex_value(job['revision']),'Invalid job identity')
    check(isinstance(job['db_host'],str) and bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',job['db_host'])) and not job['db_host'].endswith('.'),'Single DNS host required')
    check(type(job['db_port']) is int and 1<=job['db_port']<=65535 and job['db_user']=='enterprise_evidence_reader','Dedicated database identity required')
    check(hex_value(job['psql_sha256']) and hex_value(job['ca_sha256']),'Missing dependency digest')
    cfg=job['configuration']; validate_configuration(cfg)
    check(job['organization']==cfg['organization.json']['organization'],'Organization scope mismatch')
    check(digest(cfg)==job['revision'] and NAME in cfg,'Configuration revision mismatch')
    m=job['manifest']; validate_manifest(m,m['selection'],cfg[NAME],cfg['permission-policy.json'])
    check((m['selection']['generation'],m['selection']['revision'])==(job['generation'],job['revision']),'Manifest generation mismatch')
    # Do not inherit PG*, proxy, Python, shell or credential environment variables.
    return {'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','HOME':'/nonexistent','PGHOST':job['db_host'],'PGPORT':str(job['db_port']),'PGUSER':job['db_user'],'PGDATABASE':'gvmd','PGSSLMODE':'verify-full','PGSSLROOTCERT':str(root/'postgres-ca.pem'),'PGGSSENCMODE':'disable','PGPASSFILE':str(private/'pgpass'),'PGCONNECT_TIMEOUT':'5','PGCLIENTENCODING':'UTF8','PGOPTIONS':'-c default_transaction_read_only=on'}


def bounded_psql(path, query, env, timeout=25):
    # Fixed SQL is small enough to write before reading; use a temporary file
    # for stdin to avoid pipe deadlock. Never include secrets in argv or errors.
    import tempfile
    with tempfile.TemporaryFile() as inp:
        inp.write(query); inp.seek(0)
        with subprocess.Popen([str(path),'-X','-q','-A','-t','-w','-v','ON_ERROR_STOP=1'],stdin=inp,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=env,cwd='/',close_fds=True) as p:
            data=bytearray(); deadline=time.monotonic()+timeout
            try:
                with selectors.DefaultSelector() as sel:
                    sel.register(p.stdout,selectors.EVENT_READ)
                    while True:
                        left=deadline-time.monotonic(); check(left>0 and sel.select(left),'Database query timeout')
                        chunk=os.read(p.stdout.fileno(),65536)
                        if not chunk: break
                        data.extend(chunk); check(len(data)<=MAX_EVIDENCE_BYTES,'Database output exceeds bound')
                check(p.wait(timeout=max(0.01,deadline-time.monotonic()))==0,'Database query failed')
                return bytes(data)
            finally:
                if p.poll() is None: p.kill();p.wait()


def parse_response(raw, user):
    check(isinstance(raw,bytes) and len(raw)<=MAX_EVIDENCE_BYTES,'Invalid response size')
    lines=raw.splitlines(); check(len(lines)==2,'Unexpected database response framing')
    g=parse_json(lines[0]); fields(g,{'login','effective','database','read_only','privileged','memberships','public_schema_create','database_create','public_write'})
    check(g['login']==g['effective']==user and g['database']=='gvmd' and g['read_only']=='on' and type(g['memberships']) is int and g['memberships']==0 and all(g[k] is False for k in ('privileged','public_schema_create','database_create','public_write')),'Database principal is not narrowly read-only')
    return lines[1]


def private_create(private, name, data):
    # Atomic visibility, never overwrite. Private directory is service-owned.
    uid=os.geteuid(); _ancestors(private/'unused',uid,True)
    target=private/name
    temp=private/('.tmp-'+str(uuid4())); fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(data);f.flush();os.fsync(f.fileno())
        os.link(temp,target,follow_symlinks=False)
        d=os.open(private,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(d)
        finally: os.close(d)
    finally: temp.unlink(missing_ok=True)
    return target


def public_key(private=PRIVATE, *, create=False):
    check(os.name=='posix' and os.geteuid()!=0,'Dedicated unprivileged POSIX service required')
    os.umask(0o077)
    if create:
        key=Ed25519PrivateKey.generate()
        private_create(private,'ed25519.key',key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
    else:
        key=Ed25519PrivateKey.from_private_bytes(protected_read(private/'ed25519.key',os.geteuid(),private=True,limit=32))
    return {'evidence_public_key':key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex(),'private_key_exported':False,'permission_application_authorized':False,'assessment_execution_authorized':False}


def publish(private, envelope):
    name='evidence-'+envelope['document']['nonce']+'.json'
    return private_create(private,name,(canonical_json(envelope)+'\n').encode())


def acquire(root=ROOT,private=PRIVATE):
    check(os.name=='posix' and os.geteuid()!=0,'Dedicated unprivileged POSIX service required')
    uid=os.geteuid(); os.umask(0o077)
    job=parse_json(protected_read(root/'job.json',0)); env=connection(job,root,private)
    sql=checked_query(protected_read(root/'permissions.sql',0,limit=65536))
    ca=protected_read(root/'postgres-ca.pem',0,limit=1024*1024)
    check(hashlib.sha256(ca).hexdigest()==job['ca_sha256'],'PostgreSQL CA digest mismatch')
    psql=Path(job['psql']); executable=protected_read(psql,0,limit=MAX_EVIDENCE_BYTES)
    check(hashlib.sha256(executable).hexdigest()==job['psql_sha256'],'psql digest mismatch')
    # pgpass must exist and be protected, but never log or pass its contents.
    protected_read(private/'pgpass',uid,private=True,limit=65536)
    key=Ed25519PrivateKey.from_private_bytes(protected_read(private/'ed25519.key',uid,private=True,limit=32))
    raw=parse_response(bounded_psql(psql,sql,env),job['db_user'])
    return job, raw, key


def run(root=ROOT,private=PRIVATE):
    job,raw,key=acquire(root,private)
    cfg=job['configuration']; envelope=attest(raw,job['manifest'],cfg[NAME],cfg['permission-policy.json'],organization=job['organization'],generation=job['generation'],revision=job['revision'],key=key,now=time.time())
    # A deployment controller must still validate the active authority and receipt.
    path=publish(private,envelope)
    return {'status':'SIGNED_INITIAL_OBSERVATION','evidence_sha256':digest(envelope),'file':path.name,'permission_application_authorized':False,'assessment_execution_authorized':False}


def main():
    try:
        check(len(sys.argv)==1,'No caller-supplied arguments accepted')
        print(canonical_json(run()));return 0
    except Exception as exc:
        # Never emit SQL rows, connection configuration, credentials or keys.
        print(json.dumps({'status':'REJECTED','exception_type':type(exc).__name__,'permission_application_authorized':False,'assessment_execution_authorized':False}));return 2

if __name__=='__main__': raise SystemExit(main())
