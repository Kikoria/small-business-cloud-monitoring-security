"""Read-only application readiness planning; never issues execution authority."""
import json
import sqlite3
import time
from pathlib import Path
from adapters.greenbone.permission_initialization import digest
from adapters.greenbone.permissions import validate_policy
from adapters.greenbone.permission_publication import validate_publication, numeric


def require(condition, message):
    if not condition:
        raise ValueError(message)


def plan_application(database, publication_id, publication_sha256, *, now=None):
    """Inspect the durable approved review in one read-only SQLite snapshot.

    Database trust is inherited from the protected authority deployment.
    No caller-provided approval flags or execution credentials are accepted.
    """
    now = time.time() if now is None else now
    require(numeric(now) and now > 0, 'Invalid planning time')
    db = sqlite3.connect(Path(database).resolve().as_uri() + '?mode=ro', uri=True)
    db.row_factory = sqlite3.Row
    try:
        db.execute('BEGIN')
        active = db.execute('SELECT generation, revision FROM active_configuration').fetchall()
        require(len(active) == 1, 'Active configuration required')
        row = db.execute('SELECT * FROM permission_reviews WHERE publication_id=?', (publication_id,)).fetchone()
        require(row is not None and row['status'] == 'approved', 'Approved review required')
        require(row['registrant'] and row['reviewer'] and row['registrant'] != row['reviewer'], 'Independent review required')
        require((row['generation'], row['revision']) == tuple(active[0]), 'Review configuration changed')
        events = db.execute('SELECT operation, actor FROM permission_review_events WHERE publication_id=?', (publication_id,)).fetchall()
        require(sorted(map(tuple, events)) == sorted([('register',row['registrant']),('approve',row['reviewer'])]), 'Review audit mismatch')
        publication = json.loads(row['document'])
        require(publication['publication_id'] == publication_id and publication['publication_sha256'] == publication_sha256, 'Review binding mismatch')
        # Policy is supplied by the active configuration snapshot, not the caller.
        snapshot = db.execute('SELECT document FROM configuration_revisions WHERE revision=?', (row['revision'],)).fetchone()
        require(snapshot is not None, 'Configuration snapshot missing')
        config = json.loads(snapshot[0])
        from state import digest as authority_digest
        require(authority_digest(config) == row['revision'], 'Configuration digest mismatch')
        policy = config['permission-policy.json']
        validate_policy(policy)
        validate_publication(publication, policy, now=now)
        plan = publication['plan']
        blockers = set(plan['blockers']) | {'application_policy_disabled', 'independent_application_authorization_required', 'fresh_authenticated_evidence_required', 'execution_journal_required', 'exact_operation_authorization_required'}
        result = dict(schema_version=1, mode='application_readiness_only', publication_id=publication_id, publication_sha256=publication_sha256, generation=row['generation'], revision=row['revision'], policy_sha256=publication['policy_sha256'], review_status='approved', blockers=sorted(blockers), proposal_count=len(plan['proposals']), withheld_count=len(plan['withheld_resources']), executable_operations=[], executable=False, permission_application_authorized=False, assessment_execution_authorized=False, mutations_performed=False)
        result['readiness_sha256'] = digest(result)
        return result
    finally:
        db.close()
