import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid
import endpoint_identity_collector as c

class IdentityCollectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name) / 'state'
        self.metrics = Path(self.tmp.name) / 'metrics'
        self.state.mkdir(mode=0o700)
        self.metrics.mkdir(mode=0o755)
        self.identity = self.state / 'identity.json'
        self.output = self.metrics / 'endpoint_network.prom'

    def collect(self, addresses=('192.168.1.1',), at=1000, name='host', os_name='linux'):
        return c.collect(self.state, self.metrics, 'lab', 'development', discover=lambda: (name, os_name, addresses, at))

    def test_uuid4(self):
        ident = self.collect()
        self.assertEqual(uuid.UUID(ident).version, 4)
        self.assertEqual(json.loads(self.identity.read_text())['schema_version'], 1)

    def test_restart_and_ip_change(self):
        first = self.collect()
        original = self.identity.read_bytes()
        self.assertEqual(first, self.collect(('10.0.0.7',), at=2000))
        self.assertEqual(original, self.identity.read_bytes())
        self.assertNotIn('192.168.1.1', self.output.read_text())
        self.assertIn('10.0.0.7', self.output.read_text())

    def test_corrupt_identity_preserved(self):
        self.collect()
        self.identity.write_text('bad')
        old = self.output.read_bytes()
        with self.assertRaises(c.CollectionError): self.collect()
        self.assertEqual(self.identity.read_text(), 'bad')
        self.assertEqual(self.output.read_bytes(), old)

    def test_missing_identity_with_prior_metrics(self):
        self.collect()
        self.identity.unlink()
        with self.assertRaises(c.CollectionError): self.collect()
        self.assertFalse(self.identity.exists())

    def test_multiple_addresses_and_filter(self):
        self.collect(('10.0.0.2','10.0.0.1','10.0.0.2','127.0.0.1','169.254.1.1','0.0.0.0','224.0.0.1'))
        lines = [s for s in self.output.read_text().splitlines() if not s.startswith('#')]
        self.assertEqual(len(lines),4)
        self.assertIn('ip="10.0.0.1"', lines[0])
        self.assertEqual(lines[0].split('{',1)[1].split('}',1)[0], lines[1].split('{',1)[1].split('}',1)[0])

    def test_discovery_failure_no_refresh(self):
        self.collect()
        old = self.output.read_bytes()
        def fail(): raise c.CollectionError('failed')
        with self.assertRaises(c.CollectionError): c.collect(self.state,self.metrics,'lab','development',discover=fail)
        self.assertEqual(self.output.read_bytes(),old)

    def test_no_addresses_no_refresh(self):
        self.collect()
        old = self.output.read_bytes()
        with self.assertRaises(c.CollectionError): self.collect(('127.0.0.1',),at=2000)
        self.assertEqual(self.output.read_bytes(),old)

    def test_timestamp_and_os(self):
        self.collect(at=1234.5,os_name='windows')
        self.assertIn('os="windows"',self.output.read_text())
        self.assertIn('} 1234.500000',self.output.read_text())

    def test_lock_contention(self):
        with c.identity_lock(self.state):
            with self.assertRaises(c.CollectionError): self.collect()
        self.assertFalse(self.identity.exists())
        self.collect()

    def test_failed_atomic_replace_preserves_metrics(self):
        self.collect()
        old = self.output.read_bytes()
        with patch.object(c.os,'replace',side_effect=OSError('test failure')):
            with self.assertRaises(OSError): self.collect(at=2000)
        self.assertEqual(self.output.read_bytes(),old)
        self.assertEqual(list(self.metrics.glob('*.tmp')),[])

    def test_linux_parser(self):
        data=[{'flags':['UP'],'addr_info':[{'family':'inet','scope':'global','local':'10.1.2.3'},{'family':'inet','scope':'global','local':'10.1.2.4','tentative':True}]},{'flags':[],'addr_info':[]}]
        self.assertEqual(c.linux_addresses(data),['10.1.2.3'])

    def test_windows_discovery_mock(self):
        with patch.object(c.sys,'platform','win32'), patch.dict(c.os.environ,{'SystemRoot':r'C:\Windows'}), patch.object(c.subprocess,'run',return_value=type('Result',(),{'stdout':b'["10.1.2.3"]'})()), patch.object(c.time,'time',return_value=1234):
            _, name, addresses, timestamp=c.discover_network()
        self.assertEqual((name,addresses,timestamp),('windows',['10.1.2.3'],1234))

    def test_label_escaping(self):
        self.collect(name='host"\\x')
        self.assertIn(r'hostname="host\"\\x"',self.output.read_text())

    def test_invalid_schema(self):
        self.collect()
        obj=json.loads(self.identity.read_text()); obj['schema_version']=True
        self.identity.write_text(json.dumps(obj))
        with self.assertRaises(c.CollectionError): self.collect()

    def test_duplicate_fields(self):
        self.collect()
        self.identity.write_text(self.identity.read_text().replace('"schema_version": 1','"schema_version": 1, "schema_version": 1'))
        with self.assertRaises(c.CollectionError): self.collect()

    @unittest.skipUnless(os.name=='posix','POSIX mode check')
    def test_permissions(self):
        self.collect()
        self.assertEqual(self.identity.stat().st_mode & 0o777,0o600)
        self.assertEqual(self.output.stat().st_mode & 0o777,0o644)
        self.state.chmod(0o755)
        with self.assertRaises(c.CollectionError): self.collect()

    @unittest.skipUnless(os.name=='posix','POSIX symlink test')
    def test_identity_symlink(self):
        other=Path(self.tmp.name)/'elsewhere'; other.write_text('original')
        self.identity.symlink_to(other)
        with self.assertRaises(c.CollectionError): self.collect()
        self.assertEqual(other.read_text(),'original')
