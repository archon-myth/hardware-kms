param(
    [string]$KmsAddr = "https://kms.local:8443",
    [string]$Listen = ":8080",
    [string]$DbPath = "data/encrypted.db"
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

if (-not (Test-Path "mock-client.exe")) {
    Write-Host "[App Server] Building mock-client.exe..."
    $env:CGO_ENABLED = "0"
    go build -o mock-client.exe ./cmd/mock-client
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

Write-Host "[App Server] Starting Web UI on http://localhost$Listen -> KMS Vault $KmsAddr (DB: $DbPath)"
& .\mock-client.exe --addr $KmsAddr --web $Listen --db $DbPath
