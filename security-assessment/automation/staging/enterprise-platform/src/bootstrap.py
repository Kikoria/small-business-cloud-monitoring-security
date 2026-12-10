"""Trust document validation; filesystem protection is a deployment responsibility."""
import json
from pathlib import Path
from configuration import strict_json_pairs, reject_constant
from adapters.credentials.oidc import OIDCProvider, validate
from admin_workflow import AdministrativeAuthority, DisabledIdentityProvider
from state import require, valid_text


def load_bootstrap(path):
    with Path(path).open('rb') as stream:
        raw = stream.read(262145)
    require(len(raw)<=262144,'Bootstrap too large')
    doc=json.loads(raw.decode('utf-8'),object_pairs_hook=strict_json_pairs,parse_constant=reject_constant)
    require(isinstance(doc,dict) and set(doc)=={'schema_version','organization','authentication'},'Invalid bootstrap fields')
    require(type(doc['schema_version']) is int and doc['schema_version']==1,'Unsupported bootstrap version')
    scope=doc['organization']
    require(isinstance(scope,dict) and set(scope)=={'customer_id','environment'} and all(valid_text(v) for v in scope.values()),'Invalid bootstrap scope')
    auth=doc['authentication']
    require(isinstance(auth,dict) and set(auth)=={'provider','trust'} and auth['provider']=='oidc','Unsupported bootstrap provider')
    validate(auth['trust'])
    require(all(v==scope for v in auth['trust']['subject_scopes'].values()),'Bootstrap subject scope mismatch')
    return doc


def open_authority(path, bootstrap, *, create=False):
    doc=load_bootstrap(bootstrap)
    return AdministrativeAuthority(path,doc['organization'],principal_provider=OIDCProvider(doc['authentication']['trust']),identity_provider=DisabledIdentityProvider(),create=create)
