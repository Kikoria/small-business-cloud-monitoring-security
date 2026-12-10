"""Read-only Prometheus instant-query adapter. No enrollment or scan authorization."""
import base64
import json
import math
import re
import time
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler

class InventoryError(RuntimeError):
    pass

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def query_https(url, expression, at, credential, timeout):
    try:
        parsed = urlsplit(url)
        if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or not parsed.path.endswith('/api/v1/query'):
            raise ValueError()
        auth = base64.b64encode((credential.username+':'+credential.password).encode()).decode('ascii')
        request = Request(url, data=urlencode({'query':expression,'time':str(at)}).encode(), headers={'Authorization':'Basic '+auth,'Content-Type':'application/x-www-form-urlencoded','Accept':'application/json'}, method='POST')
        with build_opener(NoRedirect()).open(request,timeout=timeout) as response:
            raw = response.read(16*1024*1024+1)
        if len(raw)>16*1024*1024:
            raise ValueError()
        return json.loads(raw)
    except Exception:
        raise InventoryError('Grafana query failed') from None

def number(value):
    if isinstance(value,bool):
        raise InventoryError('Invalid metric number')
    try:
        n=float(value)
    except (ValueError,TypeError,OverflowError):
        raise InventoryError('Invalid metric number') from None
    if not math.isfinite(n):
        raise InventoryError('Nonfinite metric number')
    return n

def selector(metric, scope):
    if not re.fullmatch(r'[a-zA-Z_:][a-zA-Z0-9_:]*',metric):
        raise InventoryError('Invalid metric name')
    if not scope or any(not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_]*',k) or not isinstance(v,str) for k,v in scope.items()):
        raise InventoryError('Invalid scope labels')
    return metric+'{'+','.join(k+'='+json.dumps(v,ensure_ascii=False) for k,v in sorted(scope.items()))+'}'

class GrafanaInventory:
    def __init__(self, deployment, organization, resolver, *, transport=query_https, clock=time.time):
        self.settings=deployment['grafana']
        self.inventory=organization['inventory']
        self.resolver=resolver
        self.transport=transport
        self.clock=clock
    def observations(self):
        at=number(self.clock())
        if at<=0: raise InventoryError('Invalid query time')
        scope=self.inventory['scope_labels']
        labels=self.inventory['identity_labels']
        if set(labels)!={'endpoint_id','hostname','address','operating_system'} or len(set(labels.values()))!=4:
            raise InventoryError('Invalid identity mapping')
        credential=self.resolver.resolve(self.settings['authentication'])
        identity=selector(self.inventory['identity_metric'],scope)
        collection=selector(self.inventory['collection_timestamp_metric'],scope)
        def fetch(expr):
            try:
                payload=self.transport(self.settings['query_url'],expr,at,credential,self.settings['timeout_seconds'])
                if payload['status']!='success' or payload.get('warnings') or payload.get('infos') or payload['data']['resultType']!='vector': raise ValueError()
                rows=payload['data']['result']
                if not isinstance(rows,list): raise ValueError()
                result={}
                for row in rows:
                    metric=row['metric']
                    if any(metric.get(k)!=v for k,v in scope.items()): raise ValueError()
                    key=tuple(metric[labels[k]] for k in ('endpoint_id','hostname','address','operating_system'))
                    if any(not isinstance(v,str) or not v.strip() for v in key) or key in result: raise ValueError()
                    stamp,value=row['value']
                    if abs(number(stamp)-at)>0.001: raise ValueError()
                    result[key]=number(value)
                return result
            except Exception:
                raise InventoryError('Invalid or unavailable Grafana inventory') from None
        values=fetch(identity)
        samples=fetch('timestamp('+identity+')')
        collected=fetch(collection)
        collection_samples=fetch('timestamp('+collection+')')
        if not (values.keys()==samples.keys()==collected.keys()==collection_samples.keys()):
            raise InventoryError('Inventory metric sets do not match')
        return [dict(zip(('endpoint_id','hostname','address','operating_system'),key),customer_id=scope['customer_id'],environment=scope['environment'],identity_value=values[key],sample_timestamp=samples[key],collection_timestamp=collected[key],collection_sample_timestamp=collection_samples[key]) for key in sorted(values)]
