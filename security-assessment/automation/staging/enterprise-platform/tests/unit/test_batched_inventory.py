import copy
import json
import unittest
from types import SimpleNamespace
from adapters.greenbone import batched_inventory as b
from adapters.greenbone.inventory import GreenboneInventory, InventoryMismatch, InventoryError
from adapters.greenbone.host_bridge import BridgeError
import test_greenbone_host_bridge as fixture
import test_greenbone_inventory_adapter as inv

class BatchTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.HostBridgeTests();self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.calls=[]
        def runner(argv,**kw):
            self.calls.append((argv,kw))
            return SimpleNamespace(returncode=0,stdout=b.worker(json.loads(kw['input']),connection=lambda x:x,session=self.f.session))
        self.bridge=self.f.bridge(runner=runner);self.client=b.BatchedInventoryClient(self.bridge)
    def collect(self):return GreenboneInventory(self.client,lambda:copy.deepcopy(self.f.fixture.evidence),clock=lambda:inv.NOW).collect()
    def test_exact_inventory_single_session(self):
        self.assertEqual(self.collect(),self.f.fixture.evidence);self.assertEqual(len(self.calls),1);self.assertEqual(self.f.closed,1)
    def test_new_collection_never_reuses_snapshot(self):
        self.collect();self.collect();self.assertEqual(len(self.calls),2)
    def test_abandoned_batch_restarted(self):
        self.client.get_scanners(filter_string='rows=-1',trash=False);self.collect();self.assertEqual(len(self.calls),2)
    def test_mismatch_still_rejected(self):
        self.f.fixture.evidence['tasks'].append(dict(self.f.fixture.evidence['tasks'][0],id=inv.uid()))
        with self.assertRaises(InventoryMismatch):self.collect()
    def test_invalid_sequence(self):
        with self.assertRaises(BridgeError):self.client.get_targets(filter_string='rows=-1',trash=False)
        self.assertFalse(self.calls)
    def test_invalid_filter(self):
        with self.assertRaises(BridgeError):self.client.get_scanners(filter_string='rows=1',trash=False)
        self.assertFalse(self.calls)
    def test_no_mutation_methods(self):
        for m in ('start_task','create_target','create_task','delete_target'):
            with self.assertRaises(AttributeError):getattr(self.client,m)
    def test_secrets_not_in_argv(self):
        self.collect();argv,kw=self.calls[0];self.assertNotIn('fixture-secret',' '.join(argv));self.assertIn('--read-only',argv);self.assertIn('none',argv);self.assertEqual(json.loads(kw['input'])['password'],'fixture-secret')
    def test_incomplete_response(self):
        self.bridge.runner=lambda *a,**kw:SimpleNamespace(returncode=0,stdout=b'[]')
        with self.assertRaises(InventoryError):self.collect()
    def test_worker_rejects_extra_fields(self):
        with self.assertRaises(BridgeError):b.worker(dict(settings=self.f.settings,username='reader',password='secret',method='start_task'),connection=lambda x:self.fail())
    def test_expiry(self):
        t=iter([0,61]);self.client=b.BatchedInventoryClient(self.bridge,clock=lambda:next(t))
        with self.assertRaises(InventoryError):self.collect()
    def test_failed_worker_no_response_leak(self):
        self.bridge.runner=lambda *a,**kw:SimpleNamespace(returncode=1,stdout=b'fixture-secret')
        with self.assertRaisesRegex(BridgeError,'^Authenticated inventory batch failed$'):self.client.get_scanners(filter_string='rows=-1',trash=False)
class BatchProvisioningTests(unittest.TestCase):
    def setUp(self):
        from test_greenbone_provisioning_bridge import ProvisioningBridgeTests
        from contextlib import contextmanager
        self.f=ProvisioningBridgeTests();self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.batches=0
        def runner(argv,**kw):
            if argv[-2:] == ['adapters.greenbone.batched_inventory','worker']:
                self.batches+=1
                @contextmanager
                def session(conn, credential):
                    self.assertEqual(credential.username,'inventory');yield self.f.t.f.client
                return SimpleNamespace(returncode=0,stdout=b.worker(json.loads(kw['input']),connection=lambda x:x,session=session))
            return self.f.runner(argv,**kw)
        self.f.read.runner=runner
    def test_target_task_coordinators_with_batches(self):
        from target_operation import TargetOperationCoordinator
        from task_operation import TaskOperationCoordinator
        import test_task_operation as task
        m=self.f.bridge();client=b.BatchedProvisioningClient(b.BatchedInventoryClient(self.f.read),m)
        t=self.f.t;co=TargetOperationCoordinator(t.planner,t.journal,client,t.evidence,clock=t.clock)
        self.assertEqual(co.submit(t.provider,1,t.endpoint,authorize=m.authorize)['status'],'VERIFIED')
        self.assertEqual(len(self.f.writes),1)
        other=task.TaskOperationTests();other.t=t;other.writes=[];other.failure=None;t.f.client.create_task=other.create_task
        m=self.f.bridge();client=b.BatchedProvisioningClient(b.BatchedInventoryClient(self.f.read),m)
        co=TaskOperationCoordinator(t.planner,t.journal,client,t.evidence,clock=t.clock)
        result=co.submit(t.provider,1,t.endpoint,authorize=m.authorize)
        self.assertEqual(result['status'],'VERIFIED');self.assertEqual(len(self.f.writes),2)
        self.assertEqual(t.journal.bindings()[0]['task_id'],result['task_id']);self.assertGreaterEqual(self.batches,6)
    def test_no_scan_or_delete_in_composite(self):
        client=b.BatchedProvisioningClient(b.BatchedInventoryClient(self.f.read),self.f.bridge())
        for method in ('start_task','delete_target','modify_task','create_permission'):
            with self.assertRaises(AttributeError):getattr(client,method)
        self.assertFalse(self.f.writes)
if __name__=='__main__':unittest.main()
