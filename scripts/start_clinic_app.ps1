param(
    [string]$KmsAddr = "https://kms.local:8443",
    [string]$Listen = ":8090",
    [string]$DbPath = "data/clinic.db"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$requiredCerts = @("certs\ca.crt", "certs\client.crt", "certs\client.key")
foreach ($cert in $requiredCerts) {
    if (-not (Test-Path $cert)) {
        Write-Error "Missing mTLS client certificate file: $cert`nCopy ca.crt, client.crt, client.key from Raspberry Pi (~/hardware-kms/certs/) into $RepoRoot\certs\"
        exit 1
    }
}

if (-not (Test-Path "clinic-app.exe")) {
    Write-Host "[Clinic EMR] Building clinic-app.exe..."
    $env:CGO_ENABLED = "0"
    go build -o clinic-app.exe ./cmd/clinic-app
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

Write-Host "[Clinic EMR] Starting Web App on http://localhost$Listen -> KMS Vault $KmsAddr (DB: $DbPath)"
& .\clinic-app.exe --addr $KmsAddr --listen $Listen --db $DbPath
