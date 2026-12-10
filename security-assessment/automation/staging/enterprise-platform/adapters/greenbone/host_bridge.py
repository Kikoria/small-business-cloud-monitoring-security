"""Windows credential to isolated GMP Unix socket bridge, read operations only.
Trusted deployment must protect workspace, runtime image and Docker daemon.
No passwords in argv, environment, mounted files or diagnostic output.
"""
import argparse
import hashlib
import json
import re
import sqlite3
import subprocess
import sys
from pathlib import Path, PurePosixPath
from uuid import UUID
import xml.etree.ElementTree as ET
from adapters.credentials.providers import BasicCredential
from adapters.greenbone.connection import inventory_session, unix_connection

ROLES = ('inventory', 'provisioning', 'assessment', 'reporting')
METHODS = {'get_scanners':'get_scanners', 'get_scan_configs':'get_configs',
           'get_port_lists':'get_port_lists', 'get_targets':'get_targets',
           'get_tasks':'get_tasks', 'get_reports':'get_reports', 'get_report':'get_reports'}
REPORT_FILTER = 'first=1 rows=-1 levels=hmlgdf min_qod=0 apply_overrides=0'
MAX_XML = 32*1024*1024
class BridgeError(RuntimeError): pass

def require(ok, message):
    if not ok: raise BridgeError(message)

def checked_request(method, args, kwargs):
    require(method in METHODS and isinstance(args,(list,tuple)) and isinstance(kwargs,dict), 'Unsupported read request')
    if method == 'get_report':
        require(len(args)==1 and isinstance(args[0],str) and str(UUID(args[0]))==args[0], 'Invalid report identifier')
        require(all(type(kwargs[k]) is bool for k in ('details','ignore_pagination') if k in kwargs), 'Invalid report flags')
        require(kwargs in ({'filter_string':'first=1 rows=1','details':False},
                           {'filter_string':REPORT_FILTER,'ignore_pagination':True,'details':True}), 'Unsupported report request')
    else:
        require(not args and set(kwargs)<= {'filter_string','trash','details'}, 'Unsupported list request')
        require(kwargs.get('filter_string') in ('rows=-1','rows=1'), 'Unsupported filter')
        require(all(type(kwargs[k]) is bool for k in ('trash','details') if k in kwargs), 'Invalid read flags')
        require('details' not in kwargs or method=='get_tasks', 'Unsupported details flag')
        require(method!='get_reports' or set(kwargs)=={'filter_string'} and kwargs['filter_string']=='rows=1', 'Unsupported report list')
    return method

def validate_settings(settings):
    require(isinstance(settings,dict) and set(settings)=={'transport','socket_path','timeout_seconds'}, 'Invalid connection settings')
    path=settings['socket_path']; require(isinstance(path,str) and path.startswith('/') and '..' not in PurePosixPath(path).parts and str(PurePosixPath(path))==path and ',' not in path and '\x00' not in path, 'Invalid socket path')
    require(settings['transport']=='unix_socket' and type(settings['timeout_seconds']) is int and 1<=settings['timeout_seconds']<=120, 'Invalid transport settings')

def response_bytes(response, method):
    if isinstance(response,str): raw=response.encode('utf-8')
    elif isinstance(response,bytes): raw=response
    else:
        try: raw=ET.tostring(response,encoding='utf-8')
        except TypeError:
            from lxml import etree
            raw=etree.tostring(response,encoding='UTF-8')
    require(0<len(raw)<=MAX_XML and b'<!DOCTYPE' not in raw.upper() and b'<!ENTITY' not in raw.upper(),'Invalid response size or XML')
    node=ET.fromstring(raw)
    require(node.tag==METHODS[method]+'_response' and node.get('status')=='200', 'GMP read rejected')
    return raw

def worker(payload, *, connection=unix_connection, session=inventory_session):
    require(isinstance(payload,dict) and set(payload)=={'settings','username','password','method','args','kwargs'}, 'Invalid request envelope')
    validate_settings(payload['settings'])
    method=checked_request(payload['method'],payload['args'],payload['kwargs'])
    credential=BasicCredential(payload['username'],payload['password'])
    with session(connection(payload['settings']),credential) as client:
        return response_bytes(getattr(client,method)(*payload['args'],**payload['kwargs']),method)

def docker_json(argv, cwd, runner):
    r=runner(argv,cwd=str(cwd),capture_output=True,timeout=30,check=False)
    require(r.returncode==0 and 0<len(r.stdout)<=16*1024*1024,'Docker discovery failed')
    return json.loads(r.stdout)

def resolve_socket(deployment, *, runner=subprocess.run):
    """Derive exact named volume from the configured tools service and running gvmd.
    No assumption about project-prefixed Docker volume names.
    """
    settings=deployment['greenbone']['connection']; validate_settings(settings)
    runtime=deployment['runtime']; cwd=Path(runtime['compose_project_directory']).resolve(strict=True)
    require(cwd.is_dir() and runtime['adapter']=='docker_compose','Compose runtime unavailable')
    compose=docker_json(['docker','compose','config','--format','json'],cwd,runner)
    services=compose['services']; tools=services[runtime['tools_service']]
    socket=PurePosixPath(settings['socket_path'])
    matches=[v for v in tools.get('volumes',[]) if isinstance(v,dict) and v.get('type')=='volume' and PurePosixPath(v['target']) in socket.parents]
    require(len(matches)==1,'Unique tools socket volume required')
    volume=matches[0]; target=volume['target']; source=volume['source']
    name=compose['volumes'][source]['name']
    require(isinstance(name,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*',name) and ',' not in target and target.startswith('/') and str(PurePosixPath(target))==target and '..' not in PurePosixPath(target).parts,'Invalid socket mount')
    manager=[n for n,v in services.items() if re.search(r'(^|/)gvmd([:@]|$)',v.get('image',''))]
    require(len(manager)==1,'Unique gvmd service required')
    r=runner(['docker','compose','ps','-q',manager[0]],cwd=str(cwd),capture_output=True,timeout=30,check=False)
    ids=r.stdout.decode('ascii').split();require(r.returncode==0 and len(ids)==1 and re.fullmatch('[0-9a-f]{12,64}',ids[0]),'Running gvmd container required')
    info=docker_json(['docker','inspect',ids[0]],cwd,runner)
    require(len(info)==1 and info[0]['State']['Running'] is True and any(m.get('Type')=='volume' and m.get('Name')==name for m in info[0]['Mounts']),'Socket volume not mounted by running gvmd')
    return name,target

class HostGmpBridge:
    """Callable read-only GMP client compatible with existing inventory/report adapters."""
    def __init__(self, workspace, image_id, socket_mount, settings, credential, *, runner=subprocess.run):
        self.workspace=Path(workspace).resolve(strict=True)
        require(self.workspace.is_dir() and ',' not in str(self.workspace),'Invalid workspace mount')
        require(re.fullmatch('[0-9a-f]{64}',image_id.removeprefix('sha256:')) and image_id.startswith('sha256:'),'Pinned image required')
        validate_settings(settings); self.settings=dict(settings)
        name,target=socket_mount
        require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*',name) and target.startswith('/') and ',' not in target and str(PurePosixPath(target))==target and '..' not in PurePosixPath(target).parts and PurePosixPath(target) in PurePosixPath(settings['socket_path']).parents and target not in ('/','/workspace','/tmp') and PurePosixPath('/workspace') not in PurePosixPath(target).parents, 'Invalid socket mount')
        require(isinstance(credential,BasicCredential),'Credential provider required')
        require(all((self.workspace / d).is_dir() for d in ('src','adapters')), 'Source directories unavailable')
        self.credential=credential;self.runner=runner
        self.argv=['docker','run','--rm','-i','--pull','never','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--env','PYTHONDONTWRITEBYTECODE=1','--env','PYTHONPATH=/workspace:/workspace/src','--mount',f'type=bind,source={self.workspace / "src"},target=/workspace/src,readonly','--mount',f'type=bind,source={self.workspace / "adapters"},target=/workspace/adapters,readonly','--mount',f'type=volume,source={name},target={target},readonly,volume-nocopy','--workdir','/workspace','--entrypoint','python3',image_id,'-B','-m','adapters.greenbone.host_bridge','worker']
    def __getattr__(self, method):
        if method not in METHODS: raise AttributeError(method)
        def call(*args,**kwargs):
            try:
                checked_request(method,args,kwargs)
                payload=dict(settings=self.settings,username=self.credential.username,password=self.credential.password,method=method,args=args,kwargs=kwargs)
                result=self.runner(self.argv,input=json.dumps(payload).encode(),capture_output=True,timeout=self.settings['timeout_seconds']+30,check=False)
                require(result.returncode==0 and isinstance(result.stdout,bytes),'GMP worker rejected')
                return response_bytes(result.stdout,method)
            except Exception:
                raise BridgeError('Authenticated GMP read failed') from None
        return call

def probe(store, credential, resolver, workspace, image_id, generation, revision, *, bridge=HostGmpBridge, socket_resolver=resolve_socket):
    active=store.read_administrative('show',credential)
    require(active['generation']==generation and active['revision']==revision and active['assessment_execution_authorized'] is False,'Active configuration mismatch')
    cfg=active['configuration']; deployment=cfg['deployment.json']; settings=deployment['greenbone']['connection']
    mount=socket_resolver(deployment); results={}
    for role in ROLES:
        ref=deployment['greenbone']['credentials'][role]
        phase='credential_resolution'
        try:
            secret=resolver.resolve(ref); phase='authenticated_read'
            client=bridge(workspace,image_id,mount,settings,secret)
            method={'inventory':'get_scan_configs','provisioning':'get_targets','assessment':'get_tasks','reporting':'get_reports'}[role]
            kwargs={'filter_string':'rows=1'}
            if role!='reporting': kwargs['trash']=False
            raw=getattr(client,method)(**kwargs)
            response_bytes(raw,method)
            results[role]={'status':'AUTHENTICATED_READ_ACCEPTED','operation':method}
        except Exception:
            results[role]={'status':'WITHHELD','phase':phase}
    require(store.read_administrative('show',credential)==active,'Configuration changed during probe')
    return dict(status='GMP_ROLE_READS_COMPLETE' if all(r['status']=='AUTHENTICATED_READ_ACCEPTED' for r in results.values()) else 'GMP_ROLE_READS_WITHHELD',configuration_generation=generation,configuration_revision=revision,roles=results,global_visibility_verified=False,effective_mutation_permissions_verified=False,assessment_execution_authorized=False,mutations_performed=False)

def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='command',required=True);s.add_parser('worker');a=s.add_parser('probe')
    for k in ('workspace','bootstrap','database'):a.add_argument('--'+k,type=Path,required=True)
    for k in ('bootstrap-sha256','revision'):a.add_argument('--'+k,required=True)
    a.add_argument('--generation',type=int,required=True)
    args=p.parse_args();phase='worker' if args.command=='worker' else 'bootstrap'
    try:
        if args.command=='worker':
            data=sys.stdin.buffer.read(131073);require(0<len(data)<=131072,'Invalid worker input')
            sys.stdout.buffer.write(worker(json.loads(data)));return 0
        from bootstrap import load_bootstrap
        from admin_cli import acquire_credential
        from admin_workflow import AdministrativeAuthority, DisabledIdentityProvider
        from adapters.credentials.oidc import OIDCProvider
        from adapters.credentials.providers import CredentialResolver, WindowsCredentialProvider
        from configuration import strict_json_pairs,reject_constant
        raw=args.bootstrap.read_bytes();require(hashlib.sha256(raw).hexdigest()==args.bootstrap_sha256,'Bootstrap digest mismatch')
        doc=load_bootstrap(args.bootstrap);require(args.bootstrap.read_bytes()==raw,'Bootstrap drift')
        workspace=args.workspace.resolve(strict=True)
        runtime=json.loads((workspace/'config/runtime.json').read_text(encoding='utf-8-sig'),object_pairs_hook=strict_json_pairs,parse_constant=reject_constant)
        image=runtime['runtime']['image_id'];require(re.fullmatch('sha256:[0-9a-f]{64}',image),'Invalid pinned runtime')
        phase='runtime_image';r=subprocess.run(['docker','image','inspect','--format','{{.Id}}',image],capture_output=True,timeout=30,check=False);require(r.returncode==0 and r.stdout.decode().strip()==image,'Runtime unavailable')
        phase='authority_authentication';args.browser=True;args.redirect_uri='http://127.0.0.1:8765/callback';provider=OIDCProvider(doc['authentication']['trust']);token=acquire_credential(args,doc['authentication']['trust'])
        phase='role_probe'
        with AdministrativeAuthority(args.database,doc['organization'],principal_provider=provider,identity_provider=DisabledIdentityProvider(),create=False) as store:
            allowed={sqlite3.SQLITE_SELECT,sqlite3.SQLITE_READ,sqlite3.SQLITE_FUNCTION,sqlite3.SQLITE_TRANSACTION,sqlite3.SQLITE_SAVEPOINT}
            store.db.set_authorizer(lambda action,*_:sqlite3.SQLITE_OK if action in allowed else sqlite3.SQLITE_DENY)
            result=probe(store,token,CredentialResolver({'windows_credential_manager':WindowsCredentialProvider()}),workspace,image,args.generation,args.revision)
        print(json.dumps(result,indent=2));return 0 if result['status']=='GMP_ROLE_READS_COMPLETE' else 2
    except Exception as exc:
        if args.command!='worker':print(json.dumps(dict(status='GMP_BRIDGE_REJECTED',phase=phase,error_type=type(exc).__name__,assessment_execution_authorized=False)))
        return 1
if __name__=='__main__':raise SystemExit(main())
