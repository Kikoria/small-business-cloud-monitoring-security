"""One isolated authenticated session per strict inventory collection.
No SQL evidence, mutation authorization or policy activation is supplied here.
Use only with GreenboneInventory's fixed collection sequence; no cross-cycle cache.
"""
import base64
import json
import sys
import time
from adapters.credentials.providers import BasicCredential
from adapters.greenbone.host_bridge import (HostGmpBridge, BridgeError, require,
    validate_settings, response_bytes, unix_connection, MAX_XML)
from adapters.greenbone.connection import inventory_session

METHODS = ('get_scanners','get_scan_configs','get_port_lists','get_targets','get_tasks')
SEQUENCE = tuple((m, {'filter_string':'rows=-1','trash':trash,
                       **({'details':True} if m=='get_tasks' and not trash else {})})
                 for m in METHODS for trash in (False,True))
MAX_BATCH = 64*1024*1024


def worker(payload, *, connection=unix_connection, session=inventory_session):
    require(type(payload) is dict and set(payload)=={'settings','username','password'}, 'Invalid batch envelope')
    validate_settings(payload['settings'])
    credential=BasicCredential(payload['username'],payload['password'])
    results=[]; size=0
    with session(connection(payload['settings']),credential) as client:
        for method, kwargs in SEQUENCE:
            raw=response_bytes(getattr(client,method)(**kwargs),method)
            size+=len(raw);require(size<=MAX_BATCH,'Batch response too large')
            results.append(base64.b64encode(raw).decode('ascii'))
    return json.dumps(results,separators=(',',':')).encode('ascii')


class BatchedInventoryClient:
    """Adapter for the existing strict inventory collector, not a general GMP client.

    A first request always starts a new batch, even after an abandoned collection.
    Subsequent requests must exactly match the fixed sequence. Final response clears
    the batch. The caller must serialize collections (same as provisioning journal).
    """
    def __init__(self, bridge, *, clock=time.monotonic, max_age=60):
        require(type(bridge) is HostGmpBridge and callable(clock) and type(max_age) is int and 0<max_age<=60,'Invalid batch deployment')
        self.bridge=bridge; self.clock=clock; self.max_age=max_age;self._clear()
    def _clear(self):
        self._rows=None;self._index=0;self._started=None
    def _fetch(self):
        started=self.clock()
        payload=dict(settings=self.bridge.settings,username=self.bridge.credential.username,password=self.bridge.credential.password)
        argv=self.bridge.argv[:-2]+['adapters.greenbone.batched_inventory','worker']
        r=self.bridge.runner(argv,input=json.dumps(payload,allow_nan=False).encode(),capture_output=True,timeout=self.max_age,check=False)
        require(r.returncode==0 and type(r.stdout) is bytes and 0<len(r.stdout)<=MAX_BATCH*2,'Batch worker rejected')
        values=json.loads(r.stdout);require(type(values) is list and len(values)==len(SEQUENCE),'Incomplete batch')
        rows=[];size=0
        for (method,_), encoded in zip(SEQUENCE,values):
            require(type(encoded) is str and len(encoded)<=MAX_XML*2,'Invalid batch row')
            raw=base64.b64decode(encoded,validate=True);size+=len(raw)
            require(size<=MAX_BATCH,'Batch response too large')
            rows.append(response_bytes(raw,method))
        require(0<=self.clock()-started<self.max_age,'Batch expired')
        self._rows=rows;self._started=started
    def __getattr__(self, method):
        if method not in METHODS:raise AttributeError(method)
        def call(*args,**kwargs):
            try:
                require(not args and all(type(kwargs[k]) is bool for k in ('trash','details') if k in kwargs),'Invalid inventory request')
                if (method,kwargs)==SEQUENCE[0]:
                    self._clear();self._fetch()
                require(self._rows is not None and (method,kwargs)==SEQUENCE[self._index],'Unexpected inventory sequence')
                require(0<=self.clock()-self._started<self.max_age,'Batch expired')
                raw=self._rows[self._index];self._index+=1
                if self._index==len(SEQUENCE):self._clear()
                return raw
            except Exception:
                self._clear();raise BridgeError('Authenticated inventory batch failed') from None
        return call


class BatchedProvisioningClient:
    """Combine strict batched reads with the already authorized mutation adapter."""
    def __init__(self, batch, mutation):
        from adapters.greenbone.provisioning_bridge import ProvisioningGmpBridge
        require(type(batch) is BatchedInventoryClient and type(mutation) is ProvisioningGmpBridge and mutation._read is batch.bridge,'Mismatched provisioning deployment')
        self._batch=batch;self._mutation=mutation
    def __getattr__(self, method):
        if method in METHODS:return getattr(self._batch,method)
        if method in ('create_target','create_task'):return getattr(self._mutation,method)
        raise AttributeError(method)


def main():
    try:
        require(sys.argv[1:]==['worker'],'Unsupported batch operation')
        raw=sys.stdin.buffer.read(65537);require(len(raw)<=65536,'Invalid request size')
        sys.stdout.buffer.write(worker(json.loads(raw)));return 0
    except Exception:
        print('Authenticated inventory batch rejected',file=sys.stderr);return 1
if __name__=='__main__':raise SystemExit(main())
