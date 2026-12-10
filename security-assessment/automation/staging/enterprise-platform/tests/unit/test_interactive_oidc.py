import unittest
from adapters.credentials.interactive_oidc import callback, endpoint, FlowError, b64
class InteractiveTests(unittest.TestCase):
    def test_callback(self): self.assertEqual(callback('/callback?state=s&code=c','/callback','s','https://issuer'),'c')
    def test_state(self): self.assertIsNone(callback('/callback?state=x&code=c','/callback','s','https://issuer'))
    def test_duplicate(self): self.assertIsNone(callback('/callback?state=s&code=c&code=d','/callback','s','https://issuer'))
    def test_issuer(self):
        with self.assertRaises(FlowError): callback('/callback?state=s&code=c&iss=wrong','/callback','s','https://issuer')
    def test_error(self):
        with self.assertRaises(FlowError): callback('/callback?state=s&error=denied','/callback','s','https://issuer')
    def test_path(self): self.assertIsNone(callback('/other?state=s&code=c','/callback','s','https://issuer'))
    def test_https(self):
        with self.assertRaises(FlowError): endpoint('http://issuer')
    def test_b64(self): self.assertEqual(b64(b'\xff'),'_w')
