"""Offline tests for terminal report retrieval using real execution journal."""
import copy
import hashlib
import unittest
import xml.etree.ElementTree as ET
from report_retrieval import ReportRetrieval, RetrievalError, FILTER
import test_assessment_completion as completion

class RetrievalTests(unittest.TestCase):
    def setUp(self):
        f=completion.CompletionTests(); f.setUp(); self.addCleanup(f.doCleanups)
        self.f=f; self.store=f.store; self.reader=f.reader
        self.finish(); self.reader.calls.clear()
        self.retriever=ReportRetrieval(self.store,self.reader,clock=lambda:f.now)
        self.inner=self.reader.response.find('report/report')
        self.results=ET.SubElement(self.inner,'results',start='1',max='-1')
        self.rc=ET.SubElement(self.inner,'result_count')
        ET.SubElement(self.rc,'full').text='1'; ET.SubElement(self.rc,'filtered').text='1'
        self.result=ET.SubElement(self.results,'result',id=completion.uid())
        ET.SubElement(self.result,'host').text=f.request['address']
        ET.SubElement(self.result,'description').text='sensitive fixture'
    def finish(self): self.f.poll()
    def get(self,**kwargs): return self.retriever.retrieve(self.f.i,**kwargs)
    def reject(self,**kwargs):
        with self.assertRaises(RetrievalError): self.get(**kwargs)
    def test_retrieve(self):
        before=list(self.store.db.iterdump()); r=self.get()
        self.assertEqual(r.manifest['result_count'],1)
        self.assertEqual(r.manifest['report_id'],self.f.row['report'])
        self.assertEqual(r.manifest['endpoint_id'],self.f.request['endpoint_id'])
        self.assertEqual(r.manifest['xml_sha256'],hashlib.sha256(r.xml).hexdigest())
        self.assertEqual(r.manifest['xml_bytes'],len(r.xml))
        self.assertFalse(r.manifest['scan_coverage_verified']); self.assertFalse(r.manifest['assessment_execution_authorized'])
        self.assertEqual(self.reader.calls,[(self.f.row['report'],dict(filter_string=FILTER,ignore_pagination=True,details=True))])
        self.assertEqual(before,list(self.store.db.iterdump())); self.assertNotIn('sensitive',repr(r))
    def test_empty_report(self):
        self.results.remove(self.result); self.rc.find('full').text=self.rc.find('filtered').text='0'
        self.assertEqual(self.get().manifest['result_count'],0)
    def test_partial_filtered(self): self.rc.find('full').text='2'; self.reject()
    def test_partial_page(self): self.rc.find('full').text=self.rc.find('filtered').text='2'; self.reject()
    def test_bad_page_start(self): self.results.set('start','2'); self.reject()
    def test_missing_count(self): self.inner.remove(self.rc); self.reject()
    def test_duplicate_count(self): self.rc.append(copy.deepcopy(self.rc.find('full'))); self.reject()
    def test_invalid_count(self): self.rc.find('full').text='-1'; self.reject()
    def test_duplicate_result(self):
        self.results.append(copy.deepcopy(self.result)); self.rc.find('full').text=self.rc.find('filtered').text='2'; self.reject()
    def test_bad_result_id(self): self.result.set('id','x'); self.reject()
    def test_wrong_host(self): self.result.find('host').text='10.0.0.2'; self.reject()
    def test_host_asset(self):
        ET.SubElement(self.result.find('host'),'asset',asset_id=completion.uid()); self.assertEqual(self.get().manifest['result_count'],1)
    def test_wrong_report(self): self.inner.set('id',completion.uid()); self.reject()
    def test_wrong_task(self): self.inner.find('task').set('id',completion.uid()); self.reject()
    def test_wrong_target(self): self.inner.find('task/target').set('id',completion.uid()); self.reject()
    def test_missing_target(self):
        task=self.inner.find('task'); task.remove(task.find('target')); self.reject()
    def test_status_drift(self): self.inner.find('scan_run_status').text='Stopped'; self.reject()
    def test_end_after_terminal(self):
        self.f.now=1300; self.inner.find('scan_end').text=completion.iso(1250); self.reject()
    def test_pending_no_read(self):
        self.store.db.execute("UPDATE executions SET state='SUBMITTED'"); self.reject(); self.assertFalse(self.reader.calls)
    def test_uncertain_no_read(self):
        self.store.db.execute("UPDATE executions SET state='SUBMISSION_UNCERTAIN'"); self.reject(); self.assertFalse(self.reader.calls)
    def test_audit_drift(self):
        self.store.db.execute("DELETE FROM audit WHERE state='SUBMISSION_STARTED'"); self.reject(); self.assertFalse(self.reader.calls)
    def test_concurrent_drift(self):
        self.reader.callback=lambda:self.store.db.execute("UPDATE executions SET state='ACTIVE'"); self.reject()
    def test_expired(self): self.reader.callback=lambda:setattr(self.f,'now',1320); self.reject()
    def test_clock_regression(self): self.reader.callback=lambda:setattr(self.f,'now',1199); self.reject()
    def test_bad_xml(self): self.reader.response=b'<!DOCTYPE x><x/>'; self.reject()
    def test_raw_bytes_preserved(self):
        raw=ET.tostring(self.reader.response); self.reader.response=raw; self.assertEqual(self.get().xml,raw)
    def test_size(self):
        self.retriever=ReportRetrieval(self.store,self.reader,clock=lambda:self.f.now,max_bytes=100); self.reject()
    def test_transport_error_redacted(self):
        self.reader.response=OSError('secret token')
        with self.assertRaises(RetrievalError) as err: self.get()
        self.assertNotIn('secret',str(err.exception))
    def test_repeat_read(self): self.assertEqual(self.get().xml,self.get().xml)
    def test_reopen(self):
        from assessment_execution_state import ExecutionStore
        other=ExecutionStore(self.f.path,self.f.scope,clock=lambda:self.f.now); self.addCleanup(other.close)
        self.assertEqual(ReportRetrieval(other,self.reader,clock=lambda:self.f.now).retrieve(self.f.i).manifest['terminal_state'],'COMPLETED')

class IncompleteTests(unittest.TestCase):
    def fixture(self, status):
        # Construct the same real journal fixture, changing the server outcome
        # before the completion tracker records the terminal transition.
        f=RetrievalTests()
        def finish():
            f.reader.response.find('report/report/scan_run_status').text=status
            f.f.poll()
        f.finish=finish
        self.addCleanup(f.doCleanups)
        f.setUp()
        return f
    def test_stopped_requires_opt_in(self):
        f=self.fixture('Stopped'); f.reject(); self.assertFalse(f.reader.calls)
        self.assertEqual(f.get(include_incomplete=True).manifest['terminal_state'],'STOPPED')
    def test_interrupted_requires_opt_in(self):
        f=self.fixture('Interrupted'); f.reject(); self.assertFalse(f.reader.calls)
        self.assertEqual(f.get(include_incomplete=True).manifest['terminal_state'],'INTERRUPTED')
