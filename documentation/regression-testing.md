# Regression Testing

## Preserved Test Source

The initial capstone release review collected 83 Python test files,
including all 69 identified enterprise-platform test files.

These file counts are distinct from the number of individual test cases.

## Test Coverage

The collected tests address:

- Configuration validation
- Endpoint identity
- Inventory and freshness
- Authentication and authorization
- Greenbone permissions
- Resource reconciliation
- Assessment provisioning
- Assessment scheduling and execution
- Completion tracking
- Report retrieval and publication
- Runtime composition and recovery
- Integration and negative testing

## Enterprise Test Directory

security-assessment/automation/staging/enterprise-platform/tests/

## Scheduler Regression Tests

Three scheduler regression files retain their original relative
locations under enterprise-platform/state/scheduler-runtime/.

The surrounding runtime state is intentionally excluded.

## Dependencies

The enterprise runtime dependency manifests are located under:

security-assessment/automation/staging/enterprise-platform/deploy/containers/automation-runtime/

Review requirements.in and requirements.resolved.txt.

## Safe Test Execution

Inspect test runners, imports, fixtures, and environment requirements
before executing tests.

Run offline unit and simulated integration tests separately from
live-service tests.

Live assessment, provisioning, permission modification, account
creation, and scheduled task operations require explicit authorization
and a dedicated test environment.

The source collection preserves tests but does not independently
establish that all historical test executions can be reproduced
from the sanitized release.

Generated sandboxes and operational state are not distributed.

## Test Evidence

Record the exact source commit, test command, environment,
execution date, test count, failures, and skipped tests when
performing final release validation.

Historical regression results must be distinguished from tests
executed against the published release.