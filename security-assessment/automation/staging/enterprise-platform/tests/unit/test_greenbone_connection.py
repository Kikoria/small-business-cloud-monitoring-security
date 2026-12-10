import unittest
from types import SimpleNamespace
from adapters.greenbone.connection import inventory_session, ConnectionError
class Client:
    def __enter__(self): return self
    def __exit__(self,*args): self.closed=True
    def authenticate(self,*args): return '<authenticate_response status="200"/>'
    def get_tasks(self): return []
class ConnectionTests(unittest.TestCase):
    def test_session(self):
        c=Client()
        with inventory_session(None,SimpleNamespace(username='u',password='p'),factory=lambda _:c) as session:
            self.assertEqual(session.get_tasks(),[])
            self.assertFalse(hasattr(session,'start_task'))
        self.assertTrue(c.closed)
    def test_rejected(self):
        c=Client(); c.authenticate=lambda *a:'<authenticate_response status="400"/>'
        with self.assertRaises(ConnectionError):
            with inventory_session(None,SimpleNamespace(username='u',password='p'),factory=lambda _:c): self.fail()
        self.assertTrue(c.closed)

    def test_body_error_preserved(self):
        c=Client()
        with self.assertRaisesRegex(ValueError,'inventory failure'):
            with inventory_session(None,SimpleNamespace(username='u',password='p'),factory=lambda _:c):
                raise ValueError('inventory failure')
        self.assertTrue(c.closed)
