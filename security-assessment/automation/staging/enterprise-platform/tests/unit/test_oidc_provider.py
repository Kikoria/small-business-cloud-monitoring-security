import unittest,time
from unittest.mock import patch
try:
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
except ImportError:
    jwt = None
from adapters.credentials.oidc import OIDCProvider
from authorization import AuthorizationError

@unittest.skipIf(jwt is None,'Optional OIDC dependency unavailable')
class OIDCTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
    def setUp(self):
        self.config=dict(schema_version=1,issuer='https://issuer.example',audience='platform-api',jwks_url='https://issuer.example/keys',roles_claim='roles',role_mappings={'reviewer':['greenbone.permission.review.approve']},subject_scopes={'subject':{'customer_id':'test','environment':'test'}})
        self.provider=OIDCProvider(self.config)
        now=int(time.time())
        self.claims=dict(iss=self.config['issuer'],aud='platform-api',sub='subject',iat=now,exp=now+300,jti='test',client_id='test-client',roles=['reviewer'])
    def authenticate(self, **changes):
        token=jwt.encode(dict(self.claims,**changes),self.key,algorithm='RS256',headers={'typ':'at+jwt','kid':'test'})
        with patch.object(self.provider._keys,'get_signing_key_from_jwt',return_value=jwt.PyJWK.from_dict(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(),as_dict=True))):
            return self.provider.authenticate(token)
    def test_valid(self):
        self.assertEqual(self.authenticate().permissions,frozenset(['greenbone.permission.review.approve']))
    def test_wrong_audience(self):
        with self.assertRaises(AuthorizationError): self.authenticate(aud='wrong')
    def test_wrong_issuer(self):
        with self.assertRaises(AuthorizationError): self.authenticate(iss='https://wrong.example')
    def test_unknown_subject(self):
        with self.assertRaises(AuthorizationError): self.authenticate(sub='unknown')
    def test_unknown_role(self):
        with self.assertRaises(AuthorizationError): self.authenticate(roles=['unknown'])
    def test_expired(self):
        with self.assertRaises(AuthorizationError): self.authenticate(exp=1)
    def test_future(self):
        with self.assertRaises(AuthorizationError): self.authenticate(nbf=int(time.time())+100)
    def test_invalid_signature(self):
        token=jwt.encode(self.claims,rsa.generate_private_key(public_exponent=65537,key_size=2048),algorithm='RS256',headers={'typ':'at+jwt','kid':'test'})
        with patch.object(self.provider._keys,'get_signing_key_from_jwt',return_value=jwt.PyJWK.from_dict(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(),as_dict=True))):
            with self.assertRaises(AuthorizationError): self.provider.authenticate(token)

class ProfileTests(OIDCTests):
    def setUp(self):
        super().setUp()
        self.config.update(token_profile='keycloak_bearer',allowed_clients=['test-client'],ca_file=None)
        self.provider=OIDCProvider(self.config)
        self.claims.pop('client_id')
        self.claims.update(azp='test-client',typ='Bearer')
    def authenticate(self, **changes):
        token=jwt.encode(dict(self.claims,**changes),self.key,algorithm='RS256',headers={'typ':'JWT','kid':'test'})
        with patch.object(self.provider._keys,'get_signing_key_from_jwt',return_value=jwt.PyJWK.from_dict(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(),as_dict=True))):
            return self.provider.authenticate(token)
    def test_wrong_client(self):
        with self.assertRaises(AuthorizationError): self.authenticate(azp='other')
    def test_id_token(self):
        with self.assertRaises(AuthorizationError): self.authenticate(typ='ID')
    def test_conflicting_client(self):
        with self.assertRaises(AuthorizationError): self.authenticate(client_id='other')
    def test_missing_type(self):
        with self.assertRaises(AuthorizationError): self.authenticate(typ=None)
    def test_wrong_profile(self):
        self.config['token_profile']='rfc9068'
        self.provider=OIDCProvider(self.config)
        with self.assertRaises(AuthorizationError): self.authenticate()
