import copy
import hashlib
import tempfile
import unittest
from pathlib import Path
import xml.etree.ElementTree as ET
from reporting import ReportArchive, ReportingError, verify_report, severity
from report_retrieval import RetrievedReport
import test_report_retrieval as retrieval
import test_assessment_completion as completion

class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.f=retrieval.RetrievalTests(); self.f.setUp(); self.addCleanup(self.f.doCleanups)
        self.scope=self.f.f.scope; d=tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup)
        self.path=Path(d.name)/'reports.db'; self.archive=ReportArchive(self.path,self.scope,create=True); self.addCleanup(self.archive.close)
        ET.SubElement(self.f.result,'severity').text='9.8'
        self.report=self.f.get()
    def rewrite(self, edit, **fields):
        root=ET.fromstring(self.report.xml); edit(root); raw=ET.tostring(root)
        return RetrievedReport(dict(self.report.manifest,xml_sha256=hashlib.sha256(raw).hexdigest(),xml_bytes=len(raw),**fields),raw)
    def reject(self,r):
        with self.assertRaises(ReportingError): self.archive.publish(r)
        self.assertEqual(self.archive.overview()['archived_report_count'],0)
    def test_roundtrip(self):
        self.assertEqual(self.archive.publish(self.report),'STORED'); self.assertEqual(self.archive.read(self.report.manifest['execution_id']),self.report)
        s=self.archive.overview(); self.assertEqual(s['severity_counts']['critical'],1); self.assertEqual(s['completed_result_count'],1); self.assertFalse(s['scan_coverage_verified'])
    def test_reopen(self):
        self.archive.publish(self.report); a=ReportArchive(self.path,self.scope); self.addCleanup(a.close); self.assertEqual(a.read(self.report.manifest['execution_id']),self.report)
    def test_duplicate(self):
        self.archive.publish(self.report); self.assertEqual(self.archive.publish(self.report),'ALREADY_STORED'); self.assertEqual(self.archive.overview()['archived_report_count'],1)
    def test_retry_time(self):
        self.archive.publish(self.report); r=RetrievedReport(dict(self.report.manifest,retrieved_at=1300),self.report.xml); self.assertEqual(self.archive.publish(r),'ALREADY_STORED')
    def test_conflict(self):
        self.archive.publish(self.report); r=self.rewrite(lambda x:setattr(x.find('report/report/results/result/severity'),'text','2'))
        with self.assertRaises(ReportingError): self.archive.publish(r)
        self.assertEqual(self.archive.read(self.report.manifest['execution_id']),self.report)
    def test_scope(self): self.reject(RetrievedReport(dict(self.report.manifest,organization=dict(customer_id='other',environment='lab')),self.report.xml))
    def test_wrong_scope_open(self):
        with self.assertRaises(ReportingError): ReportArchive(self.path,dict(customer_id='other',environment='lab'))
    def test_existing_create(self):
        with self.assertRaises(FileExistsError): ReportArchive(self.path,self.scope,create=True)
    def test_bad_hash(self): self.reject(RetrievedReport(dict(self.report.manifest,xml_sha256='0'*64),self.report.xml))
    def test_bad_count(self): self.reject(RetrievedReport(dict(self.report.manifest,result_count=9),self.report.xml))
    def test_bad_claim(self): self.reject(RetrievedReport(dict(self.report.manifest,scan_coverage_verified=True),self.report.xml))
    def test_wrong_task(self): self.reject(RetrievedReport(dict(self.report.manifest,task_id=completion.uid()),self.report.xml))
    def test_wrong_host(self): self.reject(self.rewrite(lambda x:setattr(x.find('report/report/results/result/host'),'text','10.0.0.2')))
    def test_duplicate_result(self):
        def edit(x):
            r=x.find('report/report/results'); r.append(copy.deepcopy(r[0])); c=x.find('report/report/result_count'); c.find('full').text=c.find('filtered').text='2'
        self.reject(self.rewrite(edit,result_count=2))
    def test_unknown_severity(self):
        r=self.rewrite(lambda x:setattr(x.find('report/report/results/result/severity'),'text','invalid')); self.archive.publish(r); self.assertEqual(self.archive.overview()['severity_counts']['unknown'],1)
    def test_empty(self):
        def edit(x):
            r=x.find('report/report/results'); r.remove(r[0]); c=x.find('report/report/result_count'); c.find('full').text=c.find('filtered').text='0'
        self.archive.publish(self.rewrite(edit,result_count=0)); s=self.archive.overview(); self.assertEqual(s['completed_endpoint_count'],1); self.assertEqual(s['completed_result_count'],0); self.assertFalse(s['scan_coverage_verified'])
    def test_incomplete(self):
        r=self.rewrite(lambda x:setattr(x.find('report/report/scan_run_status'),'text','Stopped'),terminal_state='STOPPED',scan_status='Stopped'); self.archive.publish(r); s=self.archive.overview(); self.assertEqual(s['incomplete_endpoint_count'],1); self.assertEqual(s['completed_result_count'],0); self.assertTrue(s['latest_reports'][0]['incomplete'])
    def test_integrity(self):
        self.archive.publish(self.report); self.archive.db.execute("UPDATE reports SET summary='{}'")
        with self.assertRaises(ReportingError): self.archive.overview()
    def test_rollback(self):
        self.archive.db.execute("CREATE TRIGGER fail BEFORE INSERT ON reports BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(Exception): self.archive.publish(self.report)
        self.assertEqual(self.archive.overview()['archived_report_count'],0)
    def test_latest_attempt(self):
        self.archive.publish(self.report)
        def edit(x):
            for p in ('report','report/report'): x.find(p).set('id',rid)
            x.find('report/report/scan_end').text=completion.iso(1150)
            x.find('report/report/results/result/severity').text='4.5'
        rid=completion.uid(); r=self.rewrite(edit,report_id=rid,execution_id=completion.uid(),scan_ended_at=1150,occurrence_id='2026-12-07'); self.archive.publish(r)
        s=self.archive.overview(); self.assertEqual(s['archived_report_count'],2); self.assertEqual(s['reported_endpoint_count'],1); self.assertEqual(s['severity_counts']['medium'],1); self.assertEqual(s['severity_counts']['critical'],0)
    def test_multiple_endpoints(self):
        self.archive.publish(self.report); rid=completion.uid()
        def edit(x):
            for p in ('report','report/report'): x.find(p).set('id',rid)
            x.find('report/report/results/result/host').text='10.0.0.2'
        self.archive.publish(self.rewrite(edit,report_id=rid,execution_id=completion.uid(),endpoint_id=completion.uid(),address='10.0.0.2'))
        self.assertEqual(self.archive.overview()['completed_result_count'],2)
    def test_band_boundaries(self):
        for score,band in [('-1','false_positive'),('0','log'),('0.1','low'),('3.9','low'),('4','medium'),('6.9','medium'),('7','high'),('8.9','high'),('9','critical'),('10','critical'),('10.1','unknown'),('-2','unknown'),('NaN','unknown')]:
            n=ET.Element('result'); ET.SubElement(n,'severity').text=score; self.assertEqual(severity(n),band)
    def test_missing_severity(self):
        r=self.rewrite(lambda x:x.find('report/report/results/result').remove(x.find('report/report/results/result/severity'))); self.archive.publish(r)
        self.assertEqual(self.archive.overview()['severity_counts']['unknown'],1)
    def test_latest_incomplete_excluded(self):
        self.archive.publish(self.report); rid=completion.uid()
        def edit(x):
            for p in ('report','report/report'): x.find(p).set('id',rid)
            x.find('report/report/scan_end').text=completion.iso(1150)
            x.find('report/report/scan_run_status').text='Interrupted'
        self.archive.publish(self.rewrite(edit,report_id=rid,execution_id=completion.uid(),scan_ended_at=1150,occurrence_id='2026-12-07',terminal_state='INTERRUPTED',scan_status='Interrupted'))
        s=self.archive.overview(); self.assertEqual(s['incomplete_endpoint_count'],1); self.assertEqual(s['completed_result_count'],0); self.assertEqual(s['archived_report_count'],2)
    def test_execution_conflict(self):
        self.archive.publish(self.report)
        with self.assertRaises(ReportingError): self.archive.publish(RetrievedReport(dict(self.report.manifest,execution_id=completion.uid()),self.report.xml))
    def test_xml_corruption(self):
        self.archive.publish(self.report); self.archive.db.execute("UPDATE reports SET xml=?",(b'<invalid/>',))
        with self.assertRaises(ReportingError): self.archive.read(self.report.manifest['execution_id'])
    def test_execution_journal_unchanged(self):
        before=list(self.f.store.db.iterdump()); self.archive.publish(self.report); self.archive.overview(); self.assertEqual(before,list(self.f.store.db.iterdump()))
