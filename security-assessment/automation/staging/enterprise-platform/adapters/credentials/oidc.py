"""JWT access-token provider. Trust settings must come from protected bootstrap storage."""
import hashlib
import json
import ssl
from urllib.request import build_opener, HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request
from urllib.parse import urlsplit
from authorization import Principal, PrincipalProvider, AuthorizationError


BASE_FIELDS = {'schema_version','issuer','audience','jwks_url','roles_claim','role_mappings','subject_scopes'}

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError('Redirect refused')

def validate(config):
    if not isinstance(config, dict) or set(config) not in (BASE_FIELDS, BASE_FIELDS | {'token_profile','allowed_clients','ca_file'}) or type(config['schema_version']) is not int or config['schema_version'] != 1:
        raise ValueError('Invalid OIDC trust configuration')
    if 'token_profile' in config:
        clients = config['allowed_clients']
        if config['token_profile'] not in ('rfc9068','keycloak_bearer') or not isinstance(clients,list) or not clients or any(not isinstance(x,str) or not x.strip() or '*' in x for x in clients):
            raise ValueError('Invalid token profile or clients')
        if config['ca_file'] is not None and (not isinstance(config['ca_file'],str) or not config['ca_file'].strip()):
            raise ValueError('Invalid CA path')
    for field in ('issuer','jwks_url'):
        u = urlsplit(config[field])
        if u.scheme != 'https' or not u.hostname or u.username is not None or u.password is not None or u.fragment or u.query:
            raise ValueError('HTTPS trust endpoint required')
    for field in ('audience','roles_claim'):
        if not isinstance(config[field],str) or not config[field].strip():
            raise ValueError('Missing trust setting')
    for field in ('role_mappings','subject_scopes'):
        if not isinstance(config[field],dict) or not config[field]:
            raise ValueError('Explicit mappings required')
    for role, permissions in config['role_mappings'].items():
        if not role.strip() or not isinstance(permissions,list) or not permissions or any(not isinstance(p,str) or not p.strip() or '*' in p for p in permissions):
            raise ValueError('Invalid role mapping')
    for subject, scope in config['subject_scopes'].items():
        if not subject.strip() or not isinstance(scope,dict) or set(scope) != {'customer_id','environment'} or any(not isinstance(v,str) or not v.strip() for v in scope.values()):
            raise ValueError('Invalid subject scope')


class OIDCProvider(PrincipalProvider):
    def __init__(self, config):
        import jwt
        validate(config)
        self._config = json.loads(json.dumps(config))
        self._jwt = jwt
        context = ssl.create_default_context(cafile=config.get('ca_file'))
        opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=context))
        class BoundedKeys(jwt.PyJWKClient):
            def fetch_data(self):
                with opener.open(Request(self.uri, headers={'Accept':'application/json'}), timeout=10) as response:
                    raw = response.read(1048577)
                if len(raw)>1048576:
                    raise ValueError('JWKS too large')
                data = json.loads(raw)
                if self.jwk_set_cache is not None:
                    self.jwk_set_cache.put(data)
                return data
        self._keys = BoundedKeys(config['jwks_url'], cache_keys=False, lifespan=60, timeout=10)

    def authenticate(self, credential):
        try:
            c = self._config
            if not isinstance(credential,str) or len(credential)>32768:
                raise ValueError()
            profile = c.get('token_profile','rfc9068')
            client_claim = 'azp' if profile == 'keycloak_bearer' else 'client_id'
            types = ('JWT',) if profile == 'keycloak_bearer' else ('at+jwt','application/at+jwt')
            header = self._jwt.get_unverified_header(credential)
            if header.get('alg') != 'RS256' or header.get('typ') not in types or not isinstance(header.get('kid'),str) or not header['kid'] or any(k in header for k in ('jku','jwk','x5u','crit')):
                raise ValueError()
            key = self._keys.get_signing_key_from_jwt(credential)
            if key.algorithm_name != 'RS256' or key.key.key_size < 2048:
                raise ValueError()
            claims = self._jwt.decode(credential,key.key,algorithms=['RS256'],issuer=c['issuer'],audience=c['audience'],options={'require':['iss','aud','sub','exp','iat','jti',client_claim]})
            if any(type(claims[k]) is not int for k in ('iat','exp')) or claims['exp'] <= claims['iat'] or claims['exp']-claims['iat']>900:
                raise ValueError()
            if not isinstance(claims[client_claim],str) or not claims[client_claim] or ('allowed_clients' in c and claims[client_claim] not in c['allowed_clients']):
                raise ValueError()
            if profile == 'keycloak_bearer' and (claims.get('typ') != 'Bearer' or ('client_id' in claims and claims['client_id'] != claims['azp'])):
                raise ValueError()
            subject = claims['sub']
            scope = c['subject_scopes'][subject]
            roles = claims[c['roles_claim']]
            if not isinstance(roles,list) or not roles or any(not isinstance(r,str) or r not in c['role_mappings'] for r in roles):
                raise ValueError()
            permissions = frozenset(p for r in roles for p in c['role_mappings'][r])
            identity = hashlib.sha256(json.dumps([c['issuer'],subject],separators=(',',':')).encode()).hexdigest()
            return Principal('oidc:'+identity,scope['customer_id'],scope['environment'],permissions,claims['exp'])
        except Exception:
            raise AuthorizationError('OIDC authentication failed') from None
