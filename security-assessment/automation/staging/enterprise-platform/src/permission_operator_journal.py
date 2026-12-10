"""Durable non-executable operator review records in the authority transaction."""
import json
from permission_operator_authority import record_operator_review


def persist_operator_review(authority, publication_id, publication_sha256, credential, reason):
    from state import digest, require
    with authority._transaction():
        receipt = record_operator_review(authority, publication_id, publication_sha256, credential, reason)
        require(receipt['permission_application_authorized'] is False and receipt['assessment_execution_authorized'] is False, 'Executable receipt prohibited')
        original = receipt.pop('receipt_sha256')
        require(digest(receipt) == original, 'Receipt integrity mismatch')
        receipt['durable'] = True
        receipt['receipt_sha256'] = digest(receipt)
        authority.db.execute('''CREATE TABLE IF NOT EXISTS operator_review_receipts_v1 (
            publication_id TEXT PRIMARY KEY, receipt_id TEXT NOT NULL UNIQUE,
            document TEXT NOT NULL)''')
        require(authority.db.execute('SELECT 1 FROM operator_review_receipts_v1 WHERE publication_id=?', (publication_id,)).fetchone() is None, 'Operator review already recorded')
        authority.db.execute('INSERT INTO operator_review_receipts_v1 VALUES (?,?,?)', (publication_id, receipt['receipt_id'], json.dumps(receipt, sort_keys=True, allow_nan=False)))
        return receipt
