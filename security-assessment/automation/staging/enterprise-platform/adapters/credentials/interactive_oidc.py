"""Portable public-client authorization code flow; no persistent token storage."""
import argparse
import base64
import hashlib
import hmac
import json
import secrets
import ssl
import time
import webbrowser
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlencode, urlsplit, parse_qs
from urllib.request import build_opener, HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request

class FlowError(Exception): pass

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise FlowError('Redirect refused')

def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')

def endpoint(value):
    u = urlsplit(value)
    if u.scheme != 'https' or not u.hostname or u.username is not None or u.password is not None or u.query or u.fragment:
        raise FlowError('Invalid HTTPS endpoint')
    return value

def callback(path, expected_path, state, issuer):
    u = urlsplit(path)
    if u.path != expected_path or u.netloc or u.scheme: return None
    q = parse_qs(u.query, keep_blank_values=True, max_num_fields=20)
    if any(len(v)!=1 for v in q.values()) or not hmac.compare_digest(q.get('state',[''])[0].encode(),state.encode()): return None
    if q.get('iss',[issuer])[0] != issuer or 'error' in q or not q.get('code',[''])[0]:
        raise FlowError('Authorization rejected')
    return q['code'][0]

def request_json(opener, url, data=None):
    req = Request(endpoint(url), data=data, headers={'Accept':'application/json','Content-Type':'application/x-www-form-urlencoded'})
    with opener.open(req, timeout=15) as response:
        raw = response.read(1048577)
    if len(raw)>1048576: raise FlowError('Response too large')
    def pairs(items):
        result={}
        for k,v in items:
            if k in result: raise FlowError('Duplicate JSON field')
            result[k]=v
        return result
    return json.loads(raw,object_pairs_hook=pairs)

def acquire(issuer, client_id, redirect_uri, ca_file=None, timeout=180):
    endpoint(issuer)
    u=urlsplit(redirect_uri)
    if u.scheme!='http' or u.hostname!='127.0.0.1' or not u.port or u.username is not None or u.password is not None or u.query or u.fragment or not u.path: raise FlowError('Loopback redirect required')
    opener=build_opener(ProxyHandler({}),NoRedirect(),HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)))
    discovery=request_json(opener,issuer.rstrip('/')+'/.well-known/openid-configuration')
    if discovery['issuer']!=issuer or 'S256' not in discovery.get('code_challenge_methods_supported',[]): raise FlowError('Discovery mismatch')
    auth=endpoint(discovery['authorization_endpoint']); token_url=endpoint(discovery['token_endpoint'])
    verifier=b64(secrets.token_bytes(64)); state=b64(secrets.token_bytes(32)); result=[]
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(3); super().setup()
        def log_message(self,*args): pass
        def do_GET(self):
            try:
                code=callback(self.path,u.path,state,issuer) if self.headers.get('Host')==u.netloc else None
                if code: result.append(code)
            except Exception:
                code=None
            self.send_response(200 if code else 400)
            self.send_header('Cache-Control','no-store'); self.send_header('Referrer-Policy','no-referrer'); self.send_header('Content-Type','text/plain'); self.end_headers()
            self.wfile.write(b'Callback received. Close this tab.' if code else b'Invalid callback.')
    with HTTPServer(('127.0.0.1',u.port),Handler) as server:
        server.timeout=1
        query=urlencode(dict(client_id=client_id,redirect_uri=redirect_uri,response_type='code',scope='openid',code_challenge=b64(hashlib.sha256(verifier.encode()).digest()),code_challenge_method='S256',state=state,prompt='login'))
        if not webbrowser.open(auth+'?'+query): raise FlowError('Browser unavailable')
        deadline=time.monotonic()+timeout
        while not result and time.monotonic()<deadline: server.handle_request()
        if not result: raise FlowError('Callback timed out')
    doc=request_json(opener,token_url,urlencode(dict(grant_type='authorization_code',client_id=client_id,redirect_uri=redirect_uri,code=result[0],code_verifier=verifier)).encode())
    token=doc.get('access_token')
    if str(doc.get('token_type','')).lower()!='bearer' or not isinstance(token,str) or not 0<len(token)<=32768: raise FlowError('Invalid token response')
    return token

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('issuer','client-id','redirect-uri','ca-file'): p.add_argument('--'+name,required=name!='ca-file')
    a=p.parse_args()
    try:
        token=acquire(a.issuer,a.client_id,a.redirect_uri,a.ca_file)
        # Diagnostic only: never treat unverified claims as authorization.
        parts=token.split('.')
        if len(parts)!=3: raise FlowError('Not a JWT')
        def decode(s): return json.loads(base64.urlsafe_b64decode(s+'='*(-len(s)%4)))
        header,claims=map(decode,parts[:2])
        print(json.dumps({'token_exchange':True,'signature_verified':False,'header_type':header.get('typ'),'algorithm':header.get('alg'),'client_id_present':'client_id' in claims,'audience':claims.get('aud'),'authority_roles':claims.get('authority_roles'),'subject':claims.get('sub'),'issuer':claims.get('iss')},indent=2))
        return 0
    except Exception:
        print('FAIL: interactive authentication or token inspection failed'); return 1
if __name__=='__main__': raise SystemExit(main())
