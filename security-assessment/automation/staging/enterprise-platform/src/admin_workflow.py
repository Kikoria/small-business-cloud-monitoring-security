"""Staged administrative authority; no endpoint identity or execution access."""
from authorization import IdentityProvider, AuthorizationError
from permission_review_authority import PermissionReviewAuthorityStore
from state import require
from uuid import uuid4
import operator_review_integration as operator_journal

class DisabledIdentityProvider(IdentityProvider):
    def verify(self, evidence):
        raise AuthorizationError('Endpoint identity verification disabled')

class AdministrativeAuthority(PermissionReviewAuthorityStore):
    def _initialize(self):
        super()._initialize()
        with self._transaction():
            self.db.execute("INSERT INTO metadata VALUES ('administrative_schema_version','1')")
            self.db.execute('''CREATE TABLE configuration_registrations (
                event_id TEXT PRIMARY KEY, revision TEXT NOT NULL REFERENCES configuration_revisions(revision),
                actor TEXT NOT NULL, reason TEXT NOT NULL, recorded_at REAL NOT NULL)''')

    def _validate_database(self):
        super()._validate_database()
        row = self.db.execute("SELECT value FROM metadata WHERE key='administrative_schema_version'").fetchone()
        require(row is not None and row[0]=='1', 'Explicit administrative schema migration required')
        require(self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='configuration_registrations'").fetchone() is not None, 'Registration ledger missing')

        operator_journal.validate_schema(self)

    def initialize_operator_journal(self, credential, reason):
        return operator_journal.initialize(self, credential, reason)

    def record_operator_review(self, publication_id, publication_sha256, credential, reason):
        return operator_journal.persist(self, publication_id, publication_sha256, credential, reason)

    def read_operator_review(self, publication_id, credential):
        return operator_journal.read(self, publication_id, credential)

    def record_configuration(self, configs):
        raise AuthorizationError('Authenticated registration required')

    def register_configuration(self, configs, credential, reason):
        with self._transaction():
            principal, now = self._authenticate_configuration_actor(credential, 'configuration.register', reason)
            revision = super().record_configuration(configs)
            event_id = str(uuid4())
            self.db.execute('INSERT INTO configuration_registrations VALUES (?,?,?,?,?)', (event_id,revision,principal.subject,reason,now))
            self._check_expiration(principal,now)
        return dict(revision=revision,event_id=event_id,active=False,assessment_execution_authorized=False)

    def approve_configuration(self, revision, credential, reason):
        with self._transaction():
            require(self.db.execute('SELECT 1 FROM configuration_registrations WHERE revision=?',(revision,)).fetchone() is not None, 'Authenticated registration missing')
            result = super().approve_configuration(revision,credential,reason)
            self._require_independent_registrant(revision, result['actor'])
            return result

    def _require_independent_registrant(self, revision, actor):
        require(self.db.execute('SELECT 1 FROM configuration_registrations WHERE revision=? AND actor=?', (revision,actor)).fetchone() is None, 'Independent configuration actor required')

    def activate_configuration(self, revision, approval_id, credential, reason, expected_generation, *, rollback=False):
        with self._transaction():
            require(self.db.execute('SELECT 1 FROM configuration_registrations WHERE revision=?',(revision,)).fetchone() is not None, 'Authenticated registration missing')
            result = super().activate_configuration(revision,approval_id,credential,reason,expected_generation,rollback=rollback)
            actor = self.db.execute('SELECT actor FROM configuration_activations WHERE approval_id=?',(approval_id,)).fetchone()[0]
            self._require_independent_registrant(revision,actor)
            return result

    def read_administrative(self, operation, credential):
        with self._transaction():
            permission = 'authority.audit.read' if operation == 'audit' else 'authority.read'
            principal, now = self._authenticate_configuration_actor(credential,permission,'Administrative read')
            if operation == 'status':
                result = self._read_active()
            elif operation == 'show':
                result = self.get_active_configuration()
            elif operation == 'audit':
                result = {table: [dict(row) for row in self.db.execute('SELECT * FROM '+table)] for table in ('configuration_registrations','configuration_approvals','configuration_activations','permission_review_events')}
            else:
                raise AuthorizationError('Unknown administrative read')
            self._check_expiration(principal,now)
            return result

    def authorize_active(self,*args,**kwargs):
        raise AuthorizationError('Endpoint authorization disabled in administrative staging')

    def register_endpoint(self,*args,**kwargs):
        raise AuthorizationError('Endpoint registration disabled in administrative staging')

    def update_pending_endpoint(self,*args,**kwargs):
        raise AuthorizationError('Endpoint updates disabled in administrative staging')
