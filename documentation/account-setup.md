# Authentication and Account Configuration

## Keycloak

Keycloak provides OIDC authentication and identity management for
the enterprise application.

### Configuration files

See identity-management/keycloak/ for the collected Compose
configuration, realm definition, role mappings, startup script,
and enrollment review utility.

### Account creation

1. Configure a new administrator credential securely.
2. Start the identity provider using reviewed deployment settings.
3. Configure or import the sanitized realm definition.
4. Configure the application OIDC client and approved redirect URIs.
5. Create separate user identities for required administrative roles.
6. Assign only the roles required by each identity.
7. Configure application trust and organization scope.
8. Validate authentication and effective application permissions.
9. Verify that unauthorized operations are rejected.

### Application authority roles

| Role | Intended responsibility |
|---|---|
| configuration-registrar | Register configuration revisions |
| configuration-approver | Independently approve configuration |
| endpoint-registrar | Register endpoint identities |
| endpoint-verifier | Verify endpoint identity |
| endpoint-approver | Approve endpoint authorization |

Role assignment alone does not establish effective application
authorization. Token validation, subject scope, role mappings, and
application policy must also be evaluated.

## Greenbone Community Edition

Greenbone accounts are separate from Keycloak application identities.

### Account creation

1. Deploy Greenbone using reviewed container configuration.
2. Establish a secure administrative account.
3. Confirm scanner and vulnerability feed readiness.
4. Create dedicated operational accounts.
5. Assign the minimum required roles and resource permissions.
6. Configure protected credential storage.
7. Validate authentication independently for each account.
8. Verify effective resource visibility and permitted operations.
9. Confirm that operations outside the assigned authority are rejected.

### Operational accounts

| Account | Intended purpose |
|---|---|
| grafana-report-reader | Retrieve vulnerability reports |
| greenbone-scan-provisioner | Provision authorized assessment resources |
| greenbone-inventory-reader | Retrieve assessment resource inventory |

These are account responsibilities, not a declaration that every
possible permission combination was validated in production.

Resource ownership, effective permissions, and account visibility
must be reviewed during deployment.

## Credential Handling

Do not commit administrator passwords, API tokens, client secrets,
private keys, or active authentication databases.

Create new credentials for each deployment and store them using
appropriate protected credential mechanisms.