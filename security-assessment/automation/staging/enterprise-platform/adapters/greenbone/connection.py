"""Negotiated GMP session; no mutation interface is exported."""
from contextlib import contextmanager

class ConnectionError(RuntimeError):
    pass

class ReadOnlyGmp:
    def __init__(self, client):
        self._client = client
    def __getattr__(self, name):
        if name not in {'get_scanners','get_scan_configs','get_port_lists','get_targets','get_tasks','get_reports','get_report'}:
            raise AttributeError(name)
        return getattr(self._client, name)

@contextmanager
def inventory_session(connection, credential, *, factory=None):
    if factory is None:
        from gvm.protocols.gmp import Gmp
        factory = Gmp
    entered = False
    try:
        with factory(connection) as client:
            import xml.etree.ElementTree as ET
            response = client.authenticate(credential.username, credential.password)
            if isinstance(response, (str, bytes)):
                response = ET.fromstring(response)
            if response.tag != 'authenticate_response' or response.get('status') != '200':
                raise ConnectionError('Authentication rejected')
            entered = True
            yield ReadOnlyGmp(client)
    except Exception:
        if entered:
            raise
        raise ConnectionError('GMP inventory session failed') from None

def unix_connection(settings):
    from gvm.connections import UnixSocketConnection
    if settings['transport'] != 'unix_socket':
        raise ConnectionError('Unsupported connection transport')
    return UnixSocketConnection(path=settings['socket_path'], timeout=settings['timeout_seconds'])
