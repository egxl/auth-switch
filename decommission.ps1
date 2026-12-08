param(
    [string]$Url = $env:ASW_URL,
    [string]$Pin = $env:ASW_PIN,
    [string]$Passphrase = $env:ASW_PASSPHRASE,
    [switch]$SamePassphrase,
    [switch]$SkipBackup,
    [switch]$KeepLive,
    [switch]$Yes,
    [string]$Repo = "egxl/auth-switch"
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("asw-decomm-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null

try {
    $apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
    $headers = @{ "User-Agent" = "auth-switch-decommission" }
    $release = Invoke-RestMethod -Uri $apiUrl -Headers $headers -Method Get

    $slimName = "asw-decommission-x86_64-pc-windows-msvc.exe"
    $zipName = "auth-switch-x86_64-pc-windows-msvc.zip"

    $slimAsset = $release.assets | Where-Object { $_.name -eq $slimName } | Select-Object -First 1
    $usingFallback = $false

    if ($slimAsset) {
        $exePath = Join-Path $tmp $slimName
        Write-Host "Downloading $($release.tag_name) ($slimName)..."
        Invoke-WebRequest -Uri $slimAsset.browser_download_url -OutFile $exePath -Headers $headers
        $cliArgs = @()
    } else {
        $zipAsset = $release.assets | Where-Object { $_.name -eq $zipName } | Select-Object -First 1
        if (-not $zipAsset) {
            throw "No Windows release asset found on $Repo ($($release.tag_name))."
        }
        $usingFallback = $true
        $zipPath = Join-Path $tmp $zipName
        Write-Host "Downloading $($release.tag_name) ($zipName)..."
        Invoke-WebRequest -Uri $zipAsset.browser_download_url -OutFile $zipPath -Headers $headers
        Expand-Archive -Path $zipPath -DestinationPath $tmp -Force
        $exePath = Join-Path $tmp "asw.exe"
        $cliArgs = @("decommission", "--keep-binary")
    }

    if ($Url) { $cliArgs += @("--url", $Url) }
    if ($Pin) { $cliArgs += @("--pin", $Pin) }
    if ($Passphrase) { $cliArgs += @("--passphrase", $Passphrase) }
    if ($SamePassphrase -and -not $usingFallback) { $cliArgs += "--same-passphrase" }
    if ($SkipBackup) { $cliArgs += "--skip-backup" }
    if ($KeepLive) { $cliArgs += "--keep-live" }
    if ($Yes) { $cliArgs += "--yes" }

    & $exePath @cliArgs
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
} finally {
    Remove-Item -Path $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
