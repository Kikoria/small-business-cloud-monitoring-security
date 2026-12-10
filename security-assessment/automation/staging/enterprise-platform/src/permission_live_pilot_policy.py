"""Separately activated opt-in for exactly one pilot resource grant."""
import re
from state import digest
from adapters.greenbone.permission_application import identifier
from permission_execution_policy import check, fields, KINDS

NAME='permission-live-pilot-policy.json'
SUBMIT='greenbone.permission.live_pilot.submit'
PURPOSE='live_pilot_observation'

def validate_policy(policy, execution):
    fields(policy, {'schema_version','mode','enabled','operation_sha256','mutation_user_uuid','mutation_username','assessment_execution_allowed'})
    check(type(policy['schema_version']) is int and policy['schema_version']==1 and policy['mode']=='single_resource_grant_pilot' and type(policy['enabled']) is bool,'Unsupported pilot policy')
    check(policy['assessment_execution_allowed'] is False,'Assessment capability forbidden')
    if policy['enabled']: check(execution['enabled'] is True,'Execution policy disabled')
    uid=identifier(policy['mutation_user_uuid'])
    check(uid not in (execution['role_uuid'],execution['owner_uuid']),'Dedicated mutation identity required')
    name=policy['mutation_username']
    check(isinstance(name,str) and re.fullmatch(r'enterprise-permission-[a-z0-9-]{1,40}',name) is not None,'Dedicated mutation username required')
    allowed=[digest(dict(command=KINDS[r['resource_type']],resource_type=r['resource_type'],resource_id=r['resource_uuid'],subject_type='role',subject_id=execution['role_uuid'])) for r in execution['resources']]
    check(policy['operation_sha256'] in allowed,'Pilot operation outside execution allowlist')
    return True
