"""Stage 5 read-only runtime composition. No cycle invocation or new authority.

Local readiness is a configuration review, not proof of active authority or live
permissions. Trusted deployment code must supply verified bootstrap, credentials,
SQL mapping and transport. Never pass caller-controlled settings to these APIs.
"""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time
from configuration import load_configuration, strict_json_pairs, reject_constant
from adapters.greenbone.connection import inventory_session, unix_connection
from adapters.greenbone.inventory import GreenboneInventory
from adapters.greenbone.postgresql import SQL, normalize_snapshot
from unified_enrollment import plan_from_authority
from assessment_planner import AssessmentPlanner, valid_time

class RuntimeCompositionError(RuntimeError): pass


def require(ok, message):
    if not ok: raise RuntimeCompositionError(message)


def inspect_workspace(workspace):
    """Inspect the file configuration only. No credentials, network or database."""
    directory = Path(workspace) / 'config'
    configs, hashes, revision = load_configuration(directory)
    path = directory / 'runtime.json'
    runtime_raw=path.read_bytes()
    runtime = json.loads(runtime_raw.decode('utf-8-sig'), object_pairs_hook=strict_json_pairs, parse_constant=reject_constant)
    require(all(hashlib.sha256((directory/name).read_bytes()).hexdigest()==h for name,h in hashes.items()) and path.read_bytes()==runtime_raw, 'Configuration changed during review')
    flags = runtime['operational']
    keys = ('enabled','live_authentication_enabled','permission_application_enabled','assessment_execution_enabled')
    require(type(runtime['schema_version']) is int and runtime['schema_version'] == 1 and all(type(flags[k]) is bool for k in keys), 'Invalid runtime operational flags')
    assessment = configs['assessment-policy.json']
    enrollment = configs['enrollment-policy.json']
    deployment = configs['deployment.json']
    checks = dict(grafana_query_url_configured=bool(deployment['grafana']['query_url']),
                  discovery_enabled=enrollment['discovery']['enabled'],
                  enrollment_authorization_mode=enrollment['authorization']['mode'],
                  target_task_provisioning_enabled=assessment['provisioning']['enabled'],
                  assessment_policy_enabled=assessment['execution']['enabled'],
                  scheduling_enabled=assessment['scheduling']['enabled'],
                  **{'runtime_'+k:flags[k] for k in keys})
    return dict(status='LOCAL_CONFIGURATION_REVIEW', configuration_revision=revision,
                checks=checks, active_authority_verified=False, identity_provider_verified=False,
                independent_inventory_verified=False, operation_authority_verified=False,
                assessment_execution_authorized=False, greenbone_requests_performed=False,
                workspace_modified=False)


class ComposeSqlTransport:
    """Fixed inventory query via existing Docker Compose database service.

    Role/OS identity must be provisioned and verified by the deployment owner.
    No role creation, SET ROLE, password arguments, shell or elevated fallback.
    SQL must be the pinned existing inventory.sql, not user-supplied text.
    """
    def __init__(self, project_directory, service, database, db_role, os_user, *, timeout=30, runner=subprocess.run):
        require(Path(project_directory).is_dir(), 'Compose directory unavailable')
        for name in (service,database,db_role,os_user):
            require(isinstance(name,str) and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]{0,127}',name), 'Invalid deployment selector')
        require(db_role.lower() not in ('postgres','gvmd','root') and os_user.lower() not in ('root','postgres'), 'Dedicated reader identity required')
        require(type(timeout) is int and 1 <= timeout <= 120, 'Invalid database timeout')
        self.cwd=str(Path(project_directory).resolve()); self.timeout=timeout; self.runner=runner
        self.argv=('docker','compose','exec','-T','--user',os_user,service,'psql','-X','-q','-A','-t','--no-password','--dbname='+database,'--username='+db_role,'--set=ON_ERROR_STOP=1')
    def __call__(self, sql):
        try:
            require(isinstance(sql,bytes) and sql==SQL.read_bytes(), 'Unexpected inventory query')
            result=self.runner(list(self.argv),cwd=self.cwd,input=sql,capture_output=True,timeout=self.timeout,check=False)
            require(result.returncode==0 and isinstance(result.stdout,bytes) and 0<len(result.stdout)<=16*1024*1024, 'Database evidence unavailable')
            return result.stdout
        except Exception:
            raise RuntimeCompositionError('Read-only database transport failed') from None


class IndependentInventoryReader:
    """Collect new independently normalized evidence on each invocation."""
    def __init__(self, transport, mapping, expected_sql_sha256, *, clock=time.time, max_age=60):
        require(callable(transport) and callable(clock) and type(max_age) is int and max_age>0, 'Invalid reader dependencies')
        require(isinstance(expected_sql_sha256,str) and re.fullmatch(r'[0-9a-f]{64}',expected_sql_sha256), 'Trusted SQL digest required')
        require(isinstance(mapping,dict) and set(mapping)=={'locations','statuses','alive_tests','hidden'} and all(isinstance(v,dict) and v and all(type(k) is int for k in v) for v in mapping.values()), 'Validated integer-key database mapping required')
        self.transport=transport; self.mapping=deepcopy(mapping); self.expected=expected_sql_sha256; self.clock=clock; self.max_age=max_age
    def __call__(self):
        try:
            sql=SQL.read_bytes()
            require(hashlib.sha256(sql).hexdigest()==self.expected,'Inventory SQL digest mismatch')
            start=self.clock(); raw=self.transport(sql); now=self.clock()
            require(isinstance(raw,(str,bytes)) and 0<len(raw)<=16*1024*1024,'Invalid database evidence size')
            data=json.loads(raw,object_pairs_hook=strict_json_pairs,parse_constant=reject_constant)
            require(all(valid_time(t) for t in (start,now,data['observed_at'])) and start<=data['observed_at']<=now and now-start<self.max_age,'Database evidence outside collection window')
            return normalize_snapshot(data,self.mapping,now,self.max_age)
        except Exception:
            raise RuntimeCompositionError('Independent inventory evidence rejected') from None


def read_only_runtime_snapshot(store, authority_credential, resolver, visibility_reader, *, generation, clock=time.time, query_url=None, connection_factory=unix_connection, session_factory=inventory_session, max_age=60, discovery_transport=None):
    """Compose real authority planning, credential resolver and strict GMP/SQL reads.

    Must run inside an environment that can reach both Grafana and the configured
    Unix socket. A preview query URL is never persisted or accepted as scan authority.
    The embedding service must protect the authority DB and bootstrap configuration.
    """
    require(type(generation) is int and generation>0,'Expected active generation required')
    active=store.read_administrative('show',authority_credential)
    require(active['generation']==generation,'Active generation mismatch')
    require(active['operational_policy_authorized'] is False and active['assessment_execution_authorized'] is False,'Unexpected authority flags')
    kwargs=dict(expected_generation=generation,query_url=query_url,clock=clock)
    if discovery_transport is not None: kwargs['transport']=discovery_transport
    preview=plan_from_authority(store,resolver,**kwargs)
    require(preview['plan']['configuration_revision']==active['revision'] and preview['provisioning_authorized'] is False and preview['assessment_execution_authorized'] is False,'Planning authority mismatch')
    greenbone=active['configuration']['deployment.json']['greenbone']
    credential=resolver.resolve(greenbone['credentials']['inventory'])
    with session_factory(connection_factory(greenbone['connection']),credential) as client:
        inventory=GreenboneInventory(client,visibility_reader,clock=clock,max_age=max_age).collect()
    validation=AssessmentPlanner(store,clock=clock).validate_plan(preview['plan'],preview['observations'])
    require(validation['valid'] is True and validation['assessment_execution_authorized'] is False and validation['provisioning_authorized'] is False,'Plan changed during composition')
    current=store.read_administrative('show',authority_credential)
    require(current==active,'Active authority changed during composition')
    # No raw endpoints, credentials, or resource UUIDs in the status report.
    return dict(status='READ_ONLY_RUNTIME_VERIFIED', configuration_generation=generation,
                configuration_revision=active['revision'], observed_endpoint_count=len(preview['observations']),
                candidate_count=len(preview['plan']['candidates']), target_count=len(inventory['targets']),
                task_count=len(inventory['tasks']), global_visibility_verified=True,
                assessment_execution_authorized=False, provisioning_authorized=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--workspace',required=True,type=Path)
    a=p.parse_args()
    try:
        print(json.dumps(inspect_workspace(a.workspace),indent=2,allow_nan=False));return 0
    except Exception:
        print(json.dumps({'status':'LOCAL_CONFIGURATION_REJECTED','assessment_execution_authorized':False}));return 1

if __name__=='__main__': raise SystemExit(main())
