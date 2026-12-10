import unittest
from uuid import uuid4
from adapters.greenbone.permission_application import (prepare_grant, validate_creation_response, validate_readback, PermissionAdapterError)

class PermissionApplicationAdapterTests(unittest.TestCase):
    def setUp(self):
        self.op=dict(command='get_targets',resource_type='target',resource_id=str(uuid4()),subject_type='role',subject_id=str(uuid4()))
        self.pid=str(uuid4())
    def xml(self):
        o=self.op
        return f'<get_permissions_response status="200"><permission id="{self.pid}"><name>{o["command"]}</name><resource id="{o["resource_id"]}"><type>{o["resource_type"]}</type></resource><subject id="{o["subject_id"]}"><type>role</type></subject></permission></get_permissions_response>'
    def test_prepare(self):
        self.assertEqual(prepare_grant(self.op),dict(name='get_targets',resource_id=self.op['resource_id'],subject_type='role',subject_id=self.op['subject_id']))
    def test_forbidden_commands(self):
        for command in ('modify_target','Super','get_tasks','get_credentials','delete_permission'):
            with self.subTest(command=command), self.assertRaises(PermissionAdapterError):
                prepare_grant(dict(self.op,command=command))
    def test_subject(self):
        with self.assertRaises(PermissionAdapterError): prepare_grant(dict(self.op,subject_type='user'))
    def test_uuid(self):
        for value in (None,'','0'*32,self.op['resource_id'].upper()):
            with self.assertRaises(PermissionAdapterError): prepare_grant(dict(self.op,resource_id=value))
    def test_extra_fields(self):
        with self.assertRaises(PermissionAdapterError): prepare_grant(dict(self.op,authorized=True))
    def test_acknowledgement(self):
        self.assertEqual(validate_creation_response(f'<create_permission_response status="201" id="{self.pid}"/>'),self.pid)
    def test_invalid_acknowledgement(self):
        for xml in ('<bad/>','<create_permission_response status="400"/>','<create_permission_response status="201"/>','<!DOCTYPE x><x/>'):
            with self.assertRaises(PermissionAdapterError): validate_creation_response(xml)
    def test_readback(self):
        result=validate_readback(self.op,self.pid,self.xml())
        self.assertTrue(result['record_matches'])
        self.assertFalse(result['effective_access_verified'])
        self.assertFalse(result['permission_application_authorized'])
    def test_readback_mismatch(self):
        for old,new in ((self.pid,str(uuid4())),(self.op['resource_id'],str(uuid4())),(self.op['subject_id'],str(uuid4())),('get_targets','get_tasks'),('<type>role','<type>user')):
            with self.assertRaises(PermissionAdapterError): validate_readback(self.op,self.pid,self.xml().replace(old,new))
    def test_duplicate_record(self):
        xml=self.xml().replace('</get_permissions_response>','<permission/></get_permissions_response>')
        with self.assertRaises(PermissionAdapterError): validate_readback(self.op,self.pid,xml)
