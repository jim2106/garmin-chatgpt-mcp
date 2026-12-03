param([string]$ExpiresOn, [string]$SourceFile)
$ErrorActionPreference = 'Stop'
try {
    if (-not $ExpiresOn) { $ExpiresOn = Read-Host 'Key expiry date (YYYY-MM-DD)' }
    $expiry = [DateTime]::ParseExact($ExpiresOn, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    if ($SourceFile) {
        $rawKey = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $SourceFile)).Trim()
        if ($rawKey -notmatch '^[A-Za-z0-9._~+/=-]{16,4096}$') { throw 'Invalid key file format' }
        $secureKey = ConvertTo-SecureString $rawKey -AsPlainText -Force
    } else {
        $secureKey = Read-Host 'Garmin Personal API Key (hidden input)' -AsSecureString
    }
    # Test the replacement before overwriting the working key.
    $credential = New-Object PSCredential 'garmin', $secureKey
    $rawKey = $credential.GetNetworkCredential().Password
    if ($rawKey -notmatch '^[A-Za-z0-9._~+/=-]{16,4096}$') { throw 'Invalid key format' }
    $response = Invoke-WebRequest -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 25 -Method Post -Uri 'https://personal.connectapi.garmin.com/personalapitoken-service/personal-api/personal-api-key/token' -Headers @{Authorization=('ApiKey ' + $rawKey)}
    if ($response.StatusCode -ne 200) { throw 'Key validation failed' }
    $privatePath = Join-Path $env:LOCALAPPDATA 'GarminHealthMCP'
    New-Item -ItemType Directory -Force -Path $privatePath | Out-Null
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls.exe $privatePath /inheritance:r /grant:r "*${sid}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot restrict directory permissions' }
    $encrypted = $secureKey | ConvertFrom-SecureString
    $tempPath = Join-Path $privatePath 'personal-api-key.dpapi.new'
    [IO.File]::WriteAllText($tempPath, $encrypted)
    Move-Item -LiteralPath $tempPath -Destination (Join-Path $privatePath 'personal-api-key.dpapi') -Force
    @{ key_expires_on=$ExpiresOn; timezone='Asia/Shanghai'; renewal_reminder_on=$expiry.AddMonths(-1).ToString('yyyy-MM-dd') } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $privatePath 'metadata.json') -Encoding UTF8
    Write-Output 'Key validated and encrypted for this Windows user. Restart the MCP service and update the reminder to the new expiry date.'
} catch {
    Write-Output 'Setup failed. Key contents and upstream response are intentionally hidden; the existing key may remain unchanged. Check the source file, connection and expiry date.'
    exit 1
} finally {
    $rawKey = $null; $secureKey = $null; $credential = $null; $response = $null
}
