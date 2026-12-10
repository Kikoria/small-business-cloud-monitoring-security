"""Review-only authority; no GMP operations or execution receipts."""
import json
from configuration_authority import ConfigurationAuthorityStore
from state import require, canonical_json, digest
from adapters.greenbone.permission_publication import validate_publication

PREFIX = "greenbone.permission.review."

class PermissionReviewAuthorityStore(ConfigurationAuthorityStore):
    def _initialize(self):
        super()._initialize()
        with self._transaction():
            self.db.execute("INSERT INTO metadata VALUES (?, ?)", ("permission_review_schema_version", "1"))
            self.db.execute("""CREATE TABLE permission_reviews (
                publication_id TEXT PRIMARY KEY, document TEXT NOT NULL,
                revision TEXT NOT NULL REFERENCES configuration_revisions(revision),
                generation INTEGER NOT NULL REFERENCES configuration_activations(generation),
                registrant TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('pending','approved','rejected','consumed')),
                reviewer TEXT)""")
            self.db.execute("""CREATE TABLE permission_review_events (
                publication_id TEXT NOT NULL REFERENCES permission_reviews(publication_id),
                operation TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL,
                recorded_at REAL NOT NULL, PRIMARY KEY(publication_id,operation))""")

    def _validate_database(self):
        super()._validate_database()
        row = self.db.execute("SELECT value FROM metadata WHERE key='permission_review_schema_version'").fetchone()
        require(row is not None and row[0] == '1', 'Explicit review schema migration required')
        for name in ('permission_reviews','permission_review_events'):
            require(self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None, 'Review ledger missing')

    def _policy(self):
        active = self.get_active_configuration()
        require('permission-policy.json' in active['configuration'], 'Permission-aware configuration required')
        return active, active['configuration']['permission-policy.json']

    def _event(self, identifier, operation, principal, reason, now):
        self.db.execute('INSERT INTO permission_review_events VALUES (?,?,?,?,?)', (identifier,operation,principal.subject,reason,now))

    def register_review(self, publication, credential, reason):
        with self._transaction():
            principal, now = self._authenticate_configuration_actor(credential, PREFIX+'register', reason)
            active, policy = self._policy()
            validate_publication(publication, policy, now=now)
            identifier = publication['publication_id']
            require(self.db.execute('SELECT 1 FROM permission_reviews WHERE publication_id=?', (identifier,)).fetchone() is None, 'Review already registered')
            self.db.execute('INSERT INTO permission_reviews VALUES (?,?,?,?,?,?,?)', (identifier,canonical_json(publication),active['revision'],active['generation'],principal.subject,'pending',None))
            self._event(identifier,'register',principal,reason,now)
            validate_publication(publication,policy,now=self._check_expiration(principal,now))
        return self._result(identifier,'pending')

    def decide_review(self, identifier, expected_publication_sha256, operation, credential, reason):
        require(operation in ('approve','reject','consume'), 'Unsupported review operation')
        with self._transaction():
            principal, now = self._authenticate_configuration_actor(credential,PREFIX+operation,reason)
            active, policy = self._policy()
            row = self.db.execute('SELECT * FROM permission_reviews WHERE publication_id=?',(identifier,)).fetchone()
            require(row is not None,'Review not found')
            require(row['revision']==active['revision'] and row['generation']==active['generation'],'Review configuration changed')
            publication=json.loads(row['document'])
            validate_publication(publication,policy,now=now)
            require(publication['publication_id']==identifier and publication['publication_sha256']==expected_publication_sha256,'Review binding mismatch')
            require(principal.subject != row['registrant'],'Review separation of duties required')
            if operation=='consume':
                require(row['status']=='approved' and principal.subject != row['reviewer'],'Independent approved review required')
                status='consumed'
                reviewer=row['reviewer']
            else:
                require(row['status']=='pending','Review already decided')
                status={'approve':'approved','reject':'rejected'}[operation]
                reviewer=principal.subject
            self.db.execute('UPDATE permission_reviews SET status=?,reviewer=? WHERE publication_id=?',(status,reviewer,identifier))
            self._event(identifier,operation,principal,reason,now)
            validate_publication(publication,policy,now=self._check_expiration(principal,now))
        return self._result(identifier,status)

    @staticmethod
    def _result(identifier,status):
        return dict(publication_id=identifier,status=status,review_only=True,permission_application_authorized=False,assessment_execution_authorized=False)
