"""Credential resolution; secrets never appear in repr or error messages."""
import os
from dataclasses import dataclass, field

class CredentialError(RuntimeError):
    pass

@dataclass(frozen=True)
class BasicCredential:
    username: str = field(repr=False)
    password: str = field(repr=False)
    def __post_init__(self):
        if not all(isinstance(x, str) and x and not any(c in x for c in '\r\n\x00') for x in (self.username, self.password)) or ':' in self.username:
            raise CredentialError('Invalid basic credential')

class EnvironmentProvider:
    def __init__(self, mapping, environ=None):
        self.mapping = dict(mapping)
        self.environ = os.environ if environ is None else environ
    def resolve(self, reference):
        try:
            username, password = self.mapping[reference]
            return BasicCredential(self.environ[username], self.environ[password])
        except (KeyError, ValueError, TypeError):
            raise CredentialError('Credential unavailable') from None

class WindowsCredentialProvider:
    def resolve(self, reference):
        if os.name != 'nt':
            raise CredentialError('Windows credential provider requires Windows host')
        import ctypes as c
        from ctypes import wintypes as w
        class Credential(c.Structure):
            _fields_ = [('Flags',w.DWORD),('Type',w.DWORD),('TargetName',w.LPWSTR),('Comment',w.LPWSTR),('LastWritten',w.FILETIME),('CredentialBlobSize',w.DWORD),('CredentialBlob',c.POINTER(c.c_ubyte)),('Persist',w.DWORD),('AttributeCount',w.DWORD),('Attributes',c.c_void_p),('TargetAlias',w.LPWSTR),('UserName',w.LPWSTR)]
        api = c.WinDLL('Advapi32', use_last_error=True)
        ptr = c.POINTER(Credential)()
        api.CredReadW.argtypes = [w.LPCWSTR,w.DWORD,w.DWORD,c.POINTER(c.POINTER(Credential))]
        api.CredReadW.restype = w.BOOL
        api.CredFree.argtypes = [c.c_void_p]
        api.CredFree.restype = None
        if not api.CredReadW(reference,1,0,c.byref(ptr)):
            raise CredentialError('Windows credential unavailable')
        try:
            item = ptr.contents
            password = c.string_at(item.CredentialBlob,item.CredentialBlobSize).decode('utf-16-le').rstrip('\x00')
            return BasicCredential(item.UserName,password)
        except (UnicodeError, ValueError, TypeError):
            raise CredentialError('Invalid Windows credential') from None
        finally:
            api.CredFree(ptr)

class CredentialResolver:
    def __init__(self, providers):
        self.providers = dict(providers)
    def resolve(self, authentication):
        try:
            provider = self.providers[authentication['provider']]
            result = provider.resolve(authentication['reference'])
        except Exception:
            raise CredentialError('Credential resolution failed') from None
        if not isinstance(result, BasicCredential):
            raise CredentialError('Invalid credential provider response')
        return result
