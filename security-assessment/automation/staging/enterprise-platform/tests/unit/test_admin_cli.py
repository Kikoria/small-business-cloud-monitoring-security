import unittest
from unittest.mock import Mock, patch
from admin_cli import parser, dispatch, acquire_credential

class AdminCLITests(unittest.TestCase):
    def args(self,*args):
        return parser().parse_args(['--bootstrap','trust.json','--bootstrap-sha256','a'*64,'--database','state.db',*args])
    def test_status(self):
        store=Mock(); dispatch(store,self.args('status'),'token'); store.read_administrative.assert_called_once_with('status','token')
    def test_approve(self):
        store=Mock(); dispatch(store,self.args('approve','--revision','r','--reason','review'),'token'); store.approve_configuration.assert_called_once_with('r','token','review')
    def test_activate(self):
        store=Mock(); dispatch(store,self.args('activate','--revision','r','--approval-id','a','--expected-generation','0','--reason','review'),'token'); store.activate_configuration.assert_called_once_with('r','a','token','review',0,rollback=False)
    def test_review_reject(self):
        store=Mock(); dispatch(store,self.args('review-reject','--publication-id','p','--publication-sha256','h','--reason','review'),'token'); store.decide_review.assert_called_once_with('p','h','reject','token','review')

    def test_browser_uses_trusted_client(self):
        args=self.args('--browser','status')
        with patch('admin_cli.acquire',return_value='token') as flow:
            self.assertEqual(acquire_credential(args,{'issuer':'https://issuer','allowed_clients':['client'],'ca_file':'ca.pem'}),'token')
            flow.assert_called_once_with('https://issuer','client','http://127.0.0.1:8765/callback','ca.pem')
    def test_browser_rejects_ambiguous_clients(self):
        with patch('admin_cli.acquire') as flow:
            with self.assertRaises(Exception):
                acquire_credential(self.args('--browser','status'),{'allowed_clients':['a','b']})
            flow.assert_not_called()


class ReliabilityTests(unittest.TestCase):
    def test_safe_state_errors(self):
        from admin_cli import failure_code
        from state import StateError, RevisionConflict
        self.assertEqual(failure_code(StateError('Configuration permission missing')), 'permission_missing')
        self.assertEqual(failure_code(RevisionConflict('secret')), 'generation_conflict')
        self.assertEqual(failure_code(StateError('secret')), 'state_rejected')

    def test_main_activation_success_and_failure(self):
        import hashlib, tempfile, json, io
        from pathlib import Path
        from contextlib import redirect_stdout, redirect_stderr
        from admin_cli import main
        from state import StateError
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'trust.json'
            path.write_bytes(b'{}')
            argv = ['--bootstrap', str(path), '--bootstrap-sha256', hashlib.sha256(b'{}').hexdigest(), '--database', 'unused', '--browser', 'activate', '--revision', 'r', '--approval-id', 'a', '--expected-generation', '0', '--reason', 'review']
            doc = {'organization': {}, 'authentication': {'trust': {}}}
            with patch('admin_cli.load_bootstrap', return_value=doc), patch('admin_cli.OIDCProvider'), patch('admin_cli.acquire_credential', return_value='secret-token'), patch('admin_cli.AdministrativeAuthority') as authority:
                store = authority.return_value.__enter__.return_value
                store.activate_configuration.return_value = {'generation': 1}
                out = io.StringIO()
                with redirect_stdout(out):
                    self.assertEqual(main(argv), 0)
                self.assertEqual(json.loads(out.getvalue()), {'generation': 1})
                store.activate_configuration.assert_called_once_with('r', 'a', 'secret-token', 'review', 0, rollback=False)
                store.activate_configuration.side_effect = StateError('secret-token')
                err = io.StringIO()
                with redirect_stderr(err):
                    self.assertEqual(main(argv), 1)
                self.assertNotIn('secret-token', err.getvalue())
                self.assertEqual(json.loads(err.getvalue())['phase'], 'authority_operation')
