"""Offline report status and persistent execution tracking tests."""
import copy
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest
from uuid import uuid4
import xml.etree.ElementTree as ET
import sqlite3
from assessment_execution_state import ExecutionStore, ExecutionError
from assessment_completion import AssessmentCompletion, CompletionError, parse_report
import test_assessment_submission as submission


def uid(): return str(uuid4())
def iso(value): return datetime.fromtimestamp(value, timezone.utc).isoformat()


class ReportReader:
    def __init__(self): self.calls=[]; self.response=None; self.callback=None
    def get_report(self, report_id, **kwargs):
        self.calls.append((report_id,kwargs))
        if self.callback: self.callback()
        if isinstance(self.response, Exception): raise self.response
        return copy.deepcopy(self.response)


def report(row, requested, status='Done', start=None, end=None):
    root=ET.Element('get_reports_response',status='200')
    outer=ET.SubElement(root,'report',id=row['report'])
    ET.SubElement(outer,'task',id=row['task'])
    inner=ET.SubElement(outer,'report',id=row['report'])
    task=ET.SubElement(inner,'task',id=row['task'])
    ET.SubElement(ET.SubElement(task,'target',id=row['target']),'trash').text='0'
    ET.SubElement(inner,'scan_run_status').text=status
    ET.SubElement(inner,'timestamp').text=iso(requested)
    ET.SubElement(inner,'scan_start').text=iso(start) if start is not None else ''
    ET.SubElement(inner,'scan_end').text=iso(end) if end is not None else ''
    count=ET.SubElement(root,'report_count'); count.text='99'
    ET.SubElement(count,'filtered').text='1'; ET.SubElement(count,'page').text='1'
    return root


class CompletionTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup)
        self.path=Path(d.name)/'execution.db'; self.scope=dict(customer_id='test',environment='lab')
        self.now=1000.5; self.store=ExecutionStore(self.path,self.scope,create=True,clock=lambda:self.now); self.addCleanup(self.store.close)
        self.cap=dict(max_active_assessments=1,max_active_assessments_per_endpoint=1,prevent_overlapping_target_scope=True)
        self.request=dict(endpoint_id=uid(),address='10.0.0.1',task_id=uid(),target_id=uid(),occurrence_id='2026-12-06',configuration_revision='a'*64,endpoint_revision=1,binding_revision=1,valid_until=1100,enrollment_id='fixture')
        self.i=self.store.reserve(self.request,self.cap); self.store.transition(self.i,'SUBMISSION_STARTED'); self.store.transition(self.i,'SUBMITTED',uid())
        self.row=self.store.get(self.i); self.now=1200
        self.reader=ReportReader(); self.tracker=AssessmentCompletion(self.store,self.reader,clock=lambda:self.now)
        self.reader.response=report(self.row,1000,start=1001,end=1100)
    def inner(self): return self.reader.response.find('report/report')
    def poll(self): return self.tracker.poll(self.i)
    def unchanged(self):
        self.assertEqual(self.poll()['status'],'UNVERIFIED_REPORT'); self.assertEqual(self.store.get(self.i),self.row)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM audit').fetchone()[0],3)
    def test_done_and_capacity(self):
        r=self.poll(); self.assertEqual(r['status'],'COMPLETED'); self.assertEqual(r['evidence']['scan_ended_at'],1100)
        self.assertEqual(self.reader.calls,[(self.row['report'],dict(filter_string='first=1 rows=1',details=False))]); self.assertFalse(r['assessment_execution_authorized'])
        with self.assertRaises(ExecutionError): self.store.reserve(dict(self.request,valid_until=1300),self.cap)
        self.store.reserve(dict(self.request,occurrence_id='2026-12-07',valid_until=1300),self.cap)
    def test_running_then_done(self):
        done=self.reader.response; self.reader.response=report(self.row,1000,'Running',1001)
        self.assertEqual(self.poll()['status'],'ACTIVE'); self.assertEqual(self.poll()['status'],'ACTIVE')
        self.reader.response=done; self.assertEqual(self.poll()['status'],'COMPLETED')
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM audit').fetchone()[0],5)
    def test_requested_and_queued(self):
        for status in ('Requested','Queued'):
            self.reader.response=report(self.row,1000,status)
            self.assertEqual(self.poll()['status'],'PENDING'); self.assertEqual(self.store.get(self.i),self.row)
    def test_stopped(self):
        self.inner().find('scan_run_status').text='Stopped'; self.assertEqual(self.poll()['journal_state'],'STOPPED')
        self.assertEqual(self.store.get(self.i)['state'],'STOPPED')
        self.store.reserve(dict(self.request,occurrence_id='2026-12-07',valid_until=1300),self.cap)
    def test_interrupted(self):
        self.inner().find('scan_run_status').text='Interrupted'; self.assertEqual(self.poll()['status'],'INTERRUPTED')
    def test_terminal_no_second_read(self):
        self.poll(); self.assertEqual(self.poll()['status'],'NOT_TRACKABLE'); self.assertEqual(len(self.reader.calls),1)
    def test_restart(self):
        self.poll(); other=ExecutionStore(self.path,self.scope,clock=lambda:self.now); self.addCleanup(other.close)
        self.assertEqual(other.get(self.i)['state'],'COMPLETED'); self.assertEqual(other.get(self.i)['report'],self.row['report'])
    def test_missing_report(self):
        self.reader.response=ET.Element('get_reports_response',status='200'); self.unchanged()
    def test_wrong_outer_id(self):
        self.reader.response.find('report').set('id',uid()); self.unchanged()
    def test_wrong_inner_id(self): self.inner().set('id',uid()); self.unchanged()
    def test_wrong_task(self): self.inner().find('task').set('id',uid()); self.unchanged()
    def test_wrong_target(self): self.inner().find('task/target').set('id',uid()); self.unchanged()
    def test_outer_task_conflict(self): self.reader.response.find('report/task').set('id',uid()); self.unchanged()
    def test_duplicate_report(self): self.reader.response.append(copy.deepcopy(self.reader.response.find('report'))); self.unchanged()
    def test_count_conflict(self): self.reader.response.find('report_count/page').text='2'; self.unchanged()
    def test_unknown_status(self): self.inner().find('scan_run_status').text='New'; self.unchanged()
    def test_missing_end(self): self.inner().find('scan_end').text=''; self.unchanged()
    def test_old_report(self): self.inner().find('timestamp').text=iso(999); self.unchanged()
    def test_future_end(self): self.inner().find('scan_end').text=iso(1201); self.unchanged()
    def test_naive_timestamp(self): self.inner().find('scan_end').text='1970-01-01T00:18:20'; self.unchanged()
    def test_nonterminal_end(self): self.inner().find('scan_run_status').text='Running'; self.unchanged()
    def test_transport_failure(self): self.reader.response=OSError('secret'); self.unchanged()
    def test_expired_read(self): self.reader.callback=lambda:setattr(self,'now',1260); self.unchanged()
    def test_clock_regression(self): self.reader.callback=lambda:setattr(self,'now',1199); self.unchanged()
    def test_xml_and_no_details_variant(self):
        self.reader.response.find('report').remove(self.reader.response.find('report/task')); self.inner().find('task').remove(self.inner().find('task/target'))
        self.reader.response=ET.tostring(self.reader.response); self.assertEqual(self.poll()['status'],'COMPLETED')
    def test_unsafe_xml(self): self.reader.response=b'<!DOCTYPE x><x/>'; self.unchanged()
    def test_concurrent_transition(self):
        self.reader.callback=lambda:self.store.transition(self.i,'ACTIVE')
        with self.assertRaises(ExecutionError): self.poll()
        self.assertEqual(self.store.get(self.i)['state'],'ACTIVE')
    def test_audit_rollback(self):
        self.store.db.execute("CREATE TRIGGER reject BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(sqlite3.IntegrityError): self.poll()
        self.assertEqual(self.store.get(self.i),self.row)
    def test_uncertain_no_read(self):
        self.poll(); j=self.store.reserve(dict(self.request,occurrence_id='2026-12-07',valid_until=1300),self.cap)
        self.store.transition(j,'SUBMISSION_STARTED'); self.store.transition(j,'SUBMISSION_UNCERTAIN')
        self.reader.calls.clear(); self.assertEqual(self.tracker.poll_all()[0]['status'],'UNRESOLVED_SUBMISSION'); self.assertEqual(self.reader.calls,[])
    def test_expired_before_commit(self):
        original=self.store.transition
        def delayed(*args,**kwargs):
            self.now=1260
            return original(*args,**kwargs)
        self.store.transition=delayed
        with self.assertRaises(ExecutionError): self.poll()
        self.assertEqual(self.store.get(self.i),self.row)
    def test_stopped_requires_observation(self):
        with self.assertRaises(ExecutionError): self.store.transition(self.i,'STOPPED')
        self.assertEqual(self.store.get(self.i),self.row)
    def test_audit_drift(self):
        self.store.db.execute("DELETE FROM audit WHERE state='SUBMISSION_STARTED'")
        with self.assertRaises(CompletionError): self.poll()
        self.assertEqual(self.reader.calls,[])


class SubmissionCompletionTests(unittest.TestCase):
    def test_actual_submission_to_completion(self):
        fixture=submission.SubmissionTests(); fixture.setUp(); self.addCleanup(fixture.doCleanups)
        result=fixture.submit(); row=fixture.j.get(result['execution_id']); reader=ReportReader()
        now=fixture.t.now
        reader.response=report(row,now,start=now,end=now)
        tracker=AssessmentCompletion(fixture.j,reader,clock=fixture.t.clock)
        self.assertEqual(tracker.poll_all()[0]['status'],'COMPLETED')
        self.assertEqual(fixture.j.get(result['execution_id'])['report'],result['report_id'])
        self.assertEqual(len(fixture.calls),1)
