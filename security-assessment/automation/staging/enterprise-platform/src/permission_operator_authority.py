"""Authenticated operator review receipt; deliberately not a live execution grant."""
from uuid import uuid4
import json

OPERATOR_PERMISSION = 'greenbone.permission.application.authorize'


def record_operator_review(authority, publication_id, publication_sha256, credential, reason):
    """Use the existing authority transaction and authentication boundary.

    Return a non-executable receipt; no schema migration or transport access.
    """
    from permission_application_planning import plan_application
    from state import require, digest
    with authority._transaction():
        principal, now = authority._authenticate_configuration_actor(credential, OPERATOR_PERMISSION, reason)
        active = authority._read_active()
        row = authority.db.execute('SELECT * FROM permission_reviews WHERE publication_id=?', (publication_id,)).fetchone()
        require(row is not None and row['status']=='approved', 'Approved review required')
        require(principal.subject not in (row['registrant'], row['reviewer']), 'Independent operator required')
        path = authority.db.execute('PRAGMA database_list').fetchone()[2]
        require(bool(path), 'Persistent authority required')
        readiness = plan_application(path, publication_id, publication_sha256, now=now)
        require((readiness['generation'], readiness['revision']) == (active['generation'], active['revision']), 'Configuration drift')
        require(readiness['executable_operations']==[] and readiness['permission_application_authorized'] is False, 'Unexpected executable plan')
        doc = json.loads(row['document'])
        end = authority._check_expiration(principal, now)
        require(end < doc['expires_at'], 'Review expired')
        receipt = dict(receipt_id=str(uuid4()), operator=principal.subject, reason=reason, publication_id=publication_id, publication_sha256=publication_sha256, plan_sha256=doc['plan_sha256'], generation=active['generation'], revision=active['revision'], readiness_sha256=readiness['readiness_sha256'], blockers=readiness['blockers'], recorded_at=end, expires_at=min(principal.expires_at, doc['expires_at']), durable=False, permission_application_authorized=False, assessment_execution_authorized=False)
        receipt['receipt_sha256']=digest(receipt)
        return receipt
