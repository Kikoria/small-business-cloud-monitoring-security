"""Exact selections, real SQLite authority, and simulated multi-operation journal."""
import copy
import json
import unittest
from pathlib import Path
from uuid import uuid4
from unittest.mock import patch
import test_operator_review_integration as fixture
from state import StateError,digest,canonical_json
from adapters.greenbone.permission_publication import create_publication
from permission_application_state import ApplicationJournal
import permission_exact_review as exact
import permission_exact_review_cli as cli

class ExactTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.OperatorIntegrationTests(); self.f.setUp(); self.addCleanup(self.f.doCleanups)
        f=self.f; self.store=f.store
        self.owner=str(uuid4()); cfg=copy.deepcopy(f.configs)
        cfg['permission-policy.json']['inventory']['ownership_scope']['approved_owner_ids']=[self.owner]
        self.rev=self.store.register_configuration(cfg,'registrar','owner scope')['revision']
        ap=self.store.approve_configuration(self.rev,'approver','owner approval')
        self.store.activate_configuration(self.rev,ap['approval_id'],'activator','owner activation',1)
        f.actor('reader','authority.read'); self.policy=cfg['permission-policy.json']
        resources=[dict(resource_type=kind,resource_uuid=str(uuid4()),owner_uuid=self.owner,trashed=False) for kind,n in [('config',14),('port_list',3)] for _ in range(n)]
        self.trash=str(uuid4()); resources.append(dict(resource_type='task',resource_uuid=self.trash,owner_uuid=self.owner,trashed=True))
        report=dict(schema_version=1,mode='dry_run',principal_id=str(uuid4()),evidence_sha256='a'*64,evidence_observed_at=f.now-1,evidence_freshness_verified=True,permission_application_authorized=False,assessment_execution_authorized=False,mutations_performed=False,assigned_roles=['Observer'],assigned_groups=[],resource_owner_ids=[self.owner],explicit_commands=['authenticate','modify_setting'],super_permission_ids=[],unresolved_permission_ids=[],resources_without_explicit_read_grants=resources,resource_grants=[])
        self.pub=create_publication(report,self.policy,now=f.now); self.uid=self.pub['publication_id']; self.sha=self.pub['publication_sha256']
        self.ids=[digest(p) for p in self.pub['plan']['proposals'] if p['operation']=='ensure_role_resource_read_permission']
        self.assertEqual(len(self.ids),17)
        self.store.register_review(self.pub,'registrar','register review'); self.store.decide_review(self.uid,self.sha,'approve','approver','approve review')
    def initialize(self):
        self.f.init(); return exact.initialize(self.store,'migration','exact selection schema')
    def preview(self,ids=None): return exact.preview(self.store,self.uid,self.sha,self.ids if ids is None else ids,'reader')
    def record(self,ids=None,actor='operator',hash=None):
        ids=self.ids if ids is None else ids; p=self.preview(ids)
        return exact.record(self.store,self.uid,self.sha,ids,hash or p['selection_sha256'],actor,'exact selection review')
    def journal(self):
        j=ApplicationJournal(Path(self.f.tmp.name)/'simulation.sqlite3',fixture.SCOPE,create=True,clock=lambda:self.f.now)
        self.addCleanup(j.close); return j
    def test_full_selection_and_audit(self):
        self.initialize(); r=self.record(); self.assertEqual(len(r['selection']['selected']),17)
        self.assertFalse(r['permission_application_authorized']); self.assertFalse(r['selection']['role_uuid_resolved'])
        self.assertEqual(exact.read(self.store,self.uid,'auditor'),r)
        self.assertEqual(self.store.get_active_configuration()['generation'],2)
    def test_subset(self):
        self.initialize(); r=self.record(self.ids[:2]); self.assertEqual(len(r['selection']['selected']),2)
    def test_order_independent(self): self.assertEqual(self.preview(),self.preview(self.ids[::-1]))
    def test_non_grant_not_selectable(self):
        for p in self.pub['plan']['proposals']:
            if p['operation']!='ensure_role_resource_read_permission':
                with self.assertRaises(StateError): self.preview([digest(p)])
    def test_unknown_duplicate_empty(self):
        for ids in [[],['0'*64],[self.ids[0],self.ids[0]]]:
            with self.assertRaises(StateError): self.preview(ids)
    def test_wrong_selection_digest(self):
        self.initialize()
        with self.assertRaises(StateError): self.record(hash='0'*64)
        self.assertEqual(self.f.count(),0)
    def test_schema_explicit(self):
        self.f.init()
        with self.assertRaises(StateError): self.record()
        with self.assertRaises(StateError): exact.initialize(self.store,'operator','not migration')
        self.assertIsNone(self.store.db.execute('SELECT value FROM metadata WHERE key=?',(exact.KEY,)).fetchone())
        exact.initialize(self.store,'migration','migration')
        with self.assertRaises(StateError): exact.initialize(self.store,'migration','duplicate')
    def test_independent_actor(self):
        self.initialize()
        for actor in ('registrar','approver'):
            old=self.f.provider.principals[actor]; self.f.actor(actor,*old.permissions,fixture.OPERATOR_PERMISSION)
            with self.assertRaises(StateError): self.record(actor=actor)
        self.assertEqual(self.f.count(),0)
    def test_missing_scope(self):
        self.initialize()
        with self.assertRaises(StateError): self.record(actor='unprivileged')
        self.assertEqual(self.f.count(),0)
    def test_replay(self):
        self.initialize(); self.record()
        with self.assertRaises(StateError): self.record(self.ids[:1])
        self.assertEqual(self.f.count(),1)
    def test_atomic_rollback(self):
        self.initialize(); p=self.preview(); real=exact.operator.persist
        def expire(*a,**kw):
            r=real(*a,**kw); self.f.now=r['expires_at']; return r
        with patch.object(exact.operator,'persist',side_effect=expire):
            with self.assertRaises(StateError): exact.record(self.store,self.uid,self.sha,self.ids,p['selection_sha256'],'operator','expires')
        self.assertEqual(self.f.count(),0); self.assertEqual(self.store.db.execute('SELECT count(*) FROM '+exact.TABLE).fetchone()[0],0)
    def test_historical_read_and_no_expired_rehearsal(self):
        self.initialize(); r=self.record(); self.f.now=r['expires_at']+1; self.f.actor('auditor',fixture.AUDIT_PERMISSION,expires=self.f.now+300)
        self.assertEqual(exact.read(self.store,self.uid,'auditor'),r)
        with self.assertRaises(StateError): exact.rehearse(self.store,self.journal(),self.uid,'auditor')
    def test_tampered_record(self):
        self.initialize(); r=self.record(); r['selection']['selected'][0]['proposal']['command']='get_tasks'
        self.store.db.execute('UPDATE '+exact.TABLE+' SET document=?',(canonical_json(r),))
        with self.assertRaises(StateError): exact.read(self.store,self.uid,'auditor')
    def test_simulation_all_17(self):
        self.initialize(); self.record(); j=self.journal(); r=exact.rehearse(self.store,j,self.uid,'auditor')
        self.assertEqual(r['state'],'VERIFIED'); self.assertFalse(r['effective_access_verified']); self.assertEqual(len(j.operations(r['application_id'])),17)
        with self.assertRaises(Exception): exact.rehearse(self.store,j,self.uid,'auditor')
    def test_simulation_uncertain_stops_remaining(self):
        self.initialize(); self.record(); j=self.journal(); r=exact.rehearse(self.store,j,self.uid,'auditor',uncertain_index=1)
        self.assertEqual(r['state'],'SUBMISSION_UNCERTAIN'); self.assertEqual([x['state'] for x in j.operations(r['application_id'])],['VERIFIED','SUBMISSION_UNCERTAIN']+['INTENT_RECORDED']*15)
        with self.assertRaises(Exception): exact.rehearse(self.store,j,self.uid,'auditor')
    def test_configuration_drift_blocks_rehearsal(self):
        self.initialize(); self.record(); cfg=self.store.get_active_configuration()['configuration']; cfg['assessment-policy.json']['scheduling']['start_time']='04:00'
        rev=self.store.register_configuration(cfg,'registrar','changed')['revision']; ap=self.store.approve_configuration(rev,'approver','changed'); self.store.activate_configuration(rev,ap['approval_id'],'activator','changed',2)
        with self.assertRaises(ValueError): exact.rehearse(self.store,self.journal(),self.uid,'auditor')
    def test_cli_dispatch(self):
        self.initialize(); p=cli.parser().parse_args(['--bootstrap','unused','--bootstrap-sha256','unused','--database','unused','preview','--publication-id',self.uid,'--publication-sha256',self.sha,'--proposal-sha256',self.ids[0]])
        self.assertEqual(cli.dispatch(self.store,p,'reader'),self.preview(self.ids[:1]))

if __name__=='__main__': unittest.main()
