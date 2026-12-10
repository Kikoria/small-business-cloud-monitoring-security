import unittest
from adapters.credentials.providers import BasicCredential, CredentialResolver, EnvironmentProvider, CredentialError
from adapters.grafana.inventory import GrafanaInventory, InventoryError, selector

class GrafanaTests(unittest.TestCase):
    def setUp(self):
        self.scope={'customer_id':'example','environment':'test'}
        self.org={'inventory':{'scope_labels':self.scope,'identity_metric':'identity','collection_timestamp_metric':'collection','identity_labels':{'endpoint_id':'id','hostname':'host','address':'ip','operating_system':'os'}}}
        self.dep={'grafana':{'query_url':'https://example.invalid/api/v1/query','timeout_seconds':10,'authentication':{'provider':'env','reference':'test'}}}
        self.resolver=CredentialResolver({'env':EnvironmentProvider({'test':('U','P')},{'U':'user','P':'secret'})})
        self.rows=[dict(self.scope,id='one',host='a',ip='10.0.0.1',os='windows'),dict(self.scope,id='two',host='b',ip='10.0.0.2',os='linux')]
        self.calls=[]
    def transport(self,url,expr,at,cred,timeout):
        self.calls.append((expr,at))
        value=990 if expr.startswith('timestamp(') else 980 if expr.startswith('collection') else 1
        return {'status':'success','data':{'resultType':'vector','result':[{'metric':r,'value':[at,str(value)]} for r in self.rows]}}
    def adapter(self,transport=None):
        return GrafanaInventory(self.dep,self.org,self.resolver,transport=transport or self.transport,clock=lambda:1000)
    def test_mixed(self):
        rows=self.adapter().observations(); self.assertEqual(len(rows),2); self.assertEqual(rows[0]['sample_timestamp'],990); self.assertEqual(rows[0]['collection_timestamp'],980); self.assertEqual(len(self.calls),4)
    def test_empty(self):
        self.rows=[]; self.assertEqual(self.adapter().observations(),[])
    def test_duplicate(self):
        self.rows.append(self.rows[0]); self.assertRaises(InventoryError,self.adapter().observations)
    def test_scope(self):
        self.rows[0]['customer_id']='other'; self.assertRaises(InventoryError,self.adapter().observations)
    def test_missing_label(self):
        del self.rows[0]['id']; self.assertRaises(InventoryError,self.adapter().observations)
    def test_mismatch(self):
        def transport(*args):
            result=self.transport(*args)
            if args[1].startswith('collection'): result['data']['result'].pop()
            return result
        self.assertRaises(InventoryError,self.adapter(transport).observations)
    def test_warning(self):
        def transport(*args):
            result=self.transport(*args); result['warnings']=['partial']; return result
        self.assertRaises(InventoryError,self.adapter(transport).observations)
    def test_nonfinite(self):
        def transport(*args):
            result=self.transport(*args); result['data']['result'][0]['value'][1]='NaN'; return result
        self.assertRaises(InventoryError,self.adapter(transport).observations)
    def test_secret_repr(self):
        self.assertNotIn('secret',repr(self.resolver.resolve(self.dep['grafana']['authentication'])))
    def test_missing_secret(self):
        self.assertRaises(CredentialError,EnvironmentProvider({'x':('U','P')},{}).resolve,'x')
    def test_selector_escape(self):
        self.assertEqual(selector('metric',{'label':'a"b'}),'metric{label="a\\"b"}')
    def test_hundred(self):
        self.rows=[dict(self.scope,id=str(i),host=str(i),ip='10.0.0.'+str(i+1),os=('linux' if i%2 else 'windows')) for i in range(100)]
        self.assertEqual(len(self.adapter().observations()),100)
