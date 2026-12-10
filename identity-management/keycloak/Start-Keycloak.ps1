param([Parameter(Mandatory=$true)][string]$Image,[int]$Port=8443)
$ErrorActionPreference='Stop'
if ($Image -notmatch '^quay\.io/keycloak/keycloak:(\d+\.\d+\.\d+)$' -and $Image -notmatch '^quay\.io/keycloak/keycloak@sha256:[a-f0-9]{64}$') { throw 'Use an explicit Keycloak release or digest' }
Push-Location $PSScriptRoot
try {
 if (!(Test-Path tls/server.crt) -or !(Test-Path tls/server.key)) { throw 'Supply TLS certificate and private key first' }
 $env:KEYCLOAK_IMAGE=$Image
 $env:OIDC_PORT="$Port"
 $env:OIDC_BASE_URL="https://localhost:$Port"
 $env:KC_ADMIN_USERNAME=Read-Host 'Temporary bootstrap administrator username'
 $secret=Read-Host 'Temporary bootstrap administrator password' -AsSecureString
 $ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
 try { $env:KC_ADMIN_PASSWORD=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
 docker compose -p enterprise-identity config --quiet
 if ($LASTEXITCODE -ne 0) { throw 'Compose validation failed' }
 docker compose -p enterprise-identity up -d
 if ($LASTEXITCODE -ne 0) { throw 'Keycloak startup failed' }
 docker compose -p enterprise-identity ps
 if ($LASTEXITCODE -ne 0) { throw 'Compose status failed' }
 Write-Host "Discovery URL: $env:OIDC_BASE_URL/realms/enterprise-automation/.well-known/openid-configuration"
} finally {
 Remove-Item Env:KC_ADMIN_PASSWORD,Env:KC_ADMIN_USERNAME,Env:KEYCLOAK_IMAGE,Env:OIDC_PORT,Env:OIDC_BASE_URL -ErrorAction SilentlyContinue
 Pop-Location
}
