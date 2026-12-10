"""Single-use GMP scan submission transport for the protected assessment coordinator.
Requires a real external authorization provider. Worker is not an authority.
No public scan CLI, retries, task modification or policy activation.
"""
import json
import hashlib
import re
import sys
import time
from copy import deepcopy
import xml.etree.ElementTree as ET
from adapters.credentials.providers import BasicCredential
from adapters.greenbone.host_bridge import HostGmpBridge, BridgeError, require, validate_settings, unix_connection
from adapters.greenbone.batched_inventory import BatchedInventoryClient, METHODS
from assessment_execution_state import ExecutionStore, ACTIVE, validate
from assessment_submission import parse_start_response
from state import digest


def raw_xml(response):
    if isinstance(response, bytes): return response
    if isinstance(response, str): return response.encode('utf-8')
    try: return ET.tostring(response, encoding='utf-8')
    except TypeError:
        from lxml import etree
        return etree.tostring(response, encoding='UTF-8')


PHASES = {'envelope','connect','authenticate','start_task','acknowledgement','worker_transport'}
CODES = {'worker_error','gmp_response','invalid_response','worker_exit','transport_failure','invalid_worker_failure'}
# Only known protocol text is retained verbatim. Arbitrary server messages may
# contain user-controlled data or secrets; fingerprint those instead.
SAFE_MESSAGES = {'Permission denied','Access denied','Authentication failed',
                 'Failed to start task','Task is already active','Service unavailable',
                 'Internal error','Syntax error','OK','OK, request submitted'}

def failure(phase, code, status=None, message=None):
    status = str(status) if type(status) in (str,int) else None
    if status is not None and not re.fullmatch(r'[1-5][0-9]{2}',status): status=None
    known = message if type(message) is str and message in SAFE_MESSAGES else None
    fingerprint = hashlib.sha256(message.encode('utf-8',errors='replace')).hexdigest() if type(message) is str else None
    return dict(phase=phase,code=code,gmp_status=status,status_text=known,status_text_sha256=fingerprint)

def validate_failure(value):
    require(type(value) is dict and set(value)=={'phase','code','gmp_status','status_text','status_text_sha256'},'Invalid worker failure')
    require(value['phase'] in PHASES and value['code'] in CODES,'Invalid worker failure category')
    status=value['gmp_status']; msg=value['status_text']; h=value['status_text_sha256']
    require(status is None or (type(status) is str and re.fullmatch(r'[1-5][0-9]{2}',status)), 'Invalid GMP status')
    require(msg is None or (type(msg) is str and msg in SAFE_MESSAGES),'Unsafe GMP status text')
    require(h is None or (type(h) is str and re.fullmatch(r'[0-9a-f]{64}',h)),'Invalid message fingerprint')
    require(msg is None or h==hashlib.sha256(msg.encode()).hexdigest(),'Invalid message fingerprint')
    return value

class SubmissionFailure(BridgeError):
    def __init__(self, detail):
        self.detail=validate_failure(detail)
        super().__init__('GMP submission acknowledgement unavailable; do not retry')

def response_node(raw, tag, phase):
    if not (0<len(raw)<=65536 and b'<!' not in raw):
        raise SubmissionFailure(failure(phase,'invalid_response'))
    try: node=ET.fromstring(raw)
    except ET.ParseError: raise SubmissionFailure(failure(phase,'invalid_response')) from None
    if node.tag!=tag: raise SubmissionFailure(failure(phase,'invalid_response'))
    return node

def worker(payload, *, connection=unix_connection, factory=None, clock=time.time):
    phase='envelope'
    try:
        require(type(payload) is dict and set(payload)=={'settings','username','password','request'}, 'Invalid submission envelope')
        validate_settings(payload['settings']); request=payload['request']; validate(request)
        require(clock()<request['valid_until'], 'Expired submission')
        credential=BasicCredential(payload['username'],payload['password'])
        phase='connect'
        if factory is None:
            from gvm.protocols.gmp import Gmp
            factory=Gmp
        with factory(connection(payload['settings'])) as client:
            phase='authenticate'
            auth=raw_xml(client.authenticate(credential.username, credential.password))
            node=response_node(auth,'authenticate_response',phase)
            if node.get('status')!='200': raise SubmissionFailure(failure(phase,'gmp_response',node.get('status'),node.get('status_text')))
            require(clock()<request['valid_until'],'Expired submission after authentication')
            phase='start_task'
            raw=raw_xml(client.start_task(request['task_id']))
            phase='acknowledgement'
            node=response_node(raw,'start_task_response',phase)
            if node.get('status')!='202': raise SubmissionFailure(failure('start_task','gmp_response',node.get('status'),node.get('status_text')))
            try: parse_start_response(raw)
            except Exception: raise SubmissionFailure(failure(phase,'invalid_response',node.get('status'),node.get('status_text'))) from None
            return raw
    except SubmissionFailure: raise
    except Exception as exc:
        # python-gvm may raise rather than return an error response. Never
        # serialize the exception or arbitrary arguments into a log.
        if type(exc).__module__.startswith('gvm.') and type(exc).__name__ in ('GvmResponseError','GvmServerError'):
            raise SubmissionFailure(failure(phase,'gmp_response',getattr(exc,'status',None),str(exc))) from None
        raise SubmissionFailure(failure(phase,'worker_error')) from None


class AssessmentGmpBridge:
    """Use authorize with AssessmentSubmission.submit; never call worker directly.
    The authority must independently approve the envelope. The coordinator and
    caller must serialize operations under the deployment lock. No scan result
    is inferred from an acknowledgement. This bridge consumes even on failure.
    """
    def __init__(self, batch, executor, journal, *, authorize, clock=time.time):
        require(type(batch) is BatchedInventoryClient and type(executor) is HostGmpBridge,'Trusted read/write bridges required')
        read=batch.bridge
        require(read.credential.username.casefold()!=executor.credential.username.casefold() and read.argv==executor.argv and read.settings==executor.settings and read.workspace==executor.workspace,'Distinct identities on same deployment required')
        require(type(journal) is ExecutionStore and callable(authorize) and callable(clock),'Trusted journal and authority required')
        self.batch,self.executor,self.journal,self.authority,self.clock=batch,executor,journal,authorize,clock
        self.scope=json.loads(journal.db.execute('SELECT scope FROM metadata').fetchone()[0]);self.armed=None;self.reservation=None;self.consumed=False;self.last_failure=None
    def __getattr__(self, method):
        if method not in METHODS: raise AttributeError(method)
        return getattr(self.batch,method)
    def _pending(self):
        return [dict(r) for r in self.journal.db.execute('SELECT * FROM executions') if r['state'] in ('INTENT_RECORDED','SUBMISSION_STARTED','SUBMISSION_UNCERTAIN')]
    def authorize(self, scope, envelope):
        try:
            require(not self.consumed and self.reservation is None,'Single-use submission bridge')
            require(type(envelope) is dict and envelope.get('purpose')=='scheduled_assessment_submission' and scope==self.scope==envelope.get('organization'),'Submission scope mismatch')
            r=envelope['request'];validate(r); h=digest(envelope)
            require(self.clock()<r['valid_until'],'Expired submission')
            ep=envelope['execution_policy'];sp=envelope['scheduling_policy']
            require(ep['enabled'] is True and ep['mode']=='live' and sp['enabled'] is True,'Execution policy disabled')
            pending=self._pending()
            if self.armed is None: require(not pending,'Unresolved execution blocks authorization')
            else:
                require(self.armed==h and len(pending)==1 and pending[0]['state']=='INTENT_RECORDED' and json.loads(pending[0]['request'])==r,'Exact reservation required')
            require(self.authority(deepcopy(scope),deepcopy(envelope))==h,'Independent authorization rejected')
            require(self._pending()==pending and self.clock()<r['valid_until'],'Authorization evidence changed')
            self.armed=h;self.reservation=pending[0]['id'] if pending else None
            self.request=deepcopy(r);return h
        except BaseException:
            self.consumed=True;raise
    def start_task(self, task_id):
        require(not self.consumed and self.reservation is not None,'Fresh reservation authorization required')
        self.consumed=True
        pending=self._pending();r=self.request
        require(len(pending)==1 and pending[0]['id']==self.reservation and pending[0]['state']=='SUBMISSION_STARTED' and json.loads(pending[0]['request'])==r and task_id==r['task_id'] and self.clock()<r['valid_until'],'Durable exact submission boundary required')
        detail=None
        try:
            payload=dict(settings=self.executor.settings,username=self.executor.credential.username,password=self.executor.credential.password,request=r)
            argv=self.executor.argv[:-2]+['adapters.greenbone.assessment_bridge','worker']
            result=self.executor.runner(argv,input=json.dumps(payload,allow_nan=False).encode(),capture_output=True,timeout=self.executor.settings['timeout_seconds']+30,check=False)
            if result.returncode!=0:
                detail=failure('worker_transport','worker_exit')
                if result.returncode==2 and type(result.stdout) is bytes and 0<len(result.stdout)<=4096:
                    try: detail=validate_failure(json.loads(result.stdout))
                    except Exception: detail=failure('worker_transport','invalid_worker_failure')
                raise SubmissionFailure(detail)
            if type(result.stdout) is not bytes: raise SubmissionFailure(failure('acknowledgement','invalid_response'))
            node=response_node(result.stdout,'start_task_response','acknowledgement')
            if node.get('status')!='202': raise SubmissionFailure(failure('start_task','gmp_response',node.get('status'),node.get('status_text')))
            try: parse_start_response(result.stdout)
            except Exception: raise SubmissionFailure(failure('acknowledgement','invalid_response',node.get('status'),node.get('status_text'))) from None
            return result.stdout
        except Exception as exc:
            if isinstance(exc,SubmissionFailure): detail=exc.detail
            if detail is None: detail=failure('worker_transport','transport_failure')
            self.last_failure=detail
            try:
                with self.journal.transaction():
                    require(self.journal.get(self.reservation)['state']=='SUBMISSION_STARTED','Submission state changed')
                    self.journal.db.execute('CREATE TABLE IF NOT EXISTS submission_failure_evidence (execution_id TEXT PRIMARY KEY REFERENCES executions(id), observed_at REAL NOT NULL, detail TEXT NOT NULL)')
                    self.journal.db.execute('INSERT INTO submission_failure_evidence VALUES (?,?,?)',(self.reservation,self.journal.now(),json.dumps(detail,sort_keys=True,allow_nan=False)))
            except Exception:
                # The coordinator must still preserve uncertainty even if
                # supplemental diagnostics cannot be persisted.
                self.last_failure=dict(detail,diagnostic_persisted=False)
            else: self.last_failure=dict(detail,diagnostic_persisted=True)
            raise BridgeError('GMP submission acknowledgement unavailable; do not retry') from None


if __name__=='__main__':
    try:
        require(sys.argv[1:]==['worker'],'Internal worker only')
        raw=sys.stdin.buffer.read(65537);require(0<len(raw)<=65536,'Invalid worker input')
        sys.stdout.buffer.write(worker(json.loads(raw)))
    except SubmissionFailure as exc:
        sys.stdout.buffer.write(json.dumps(exc.detail,allow_nan=False).encode());raise SystemExit(2) from None
    except Exception: raise SystemExit(1) from None
