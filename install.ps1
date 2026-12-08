param(
    [string]$Repo = "egxl/auth-switch",
    [string]$InstallDir = "$env:LOCALAPPDATA\auth-switch\bin",
    [switch]$FromSource
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Add-ToUserPath([string]$Dir) {
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $parts = @()
    if ($userPath) {
        $parts = $userPath -split ";" | Where-Object { $_ -ne "" }
    }
    if ($parts -notcontains $Dir) {
        $newUserPath = ($parts + $Dir) -join ";"
        [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
    }
    if (($env:Path -split ";") -notcontains $Dir) {
        $env:Path = "$Dir;$env:Path"
    }
}

function Install-FromRelease {
    $assetName = "auth-switch-x86_64-pc-windows-msvc.zip"
    $apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
    $headers = @{ "User-Agent" = "auth-switch-installer" }

    try {
        $release = Invoke-RestMethod -Uri $apiUrl -Headers $headers -Method Get
    } catch {
        return $false
    }

    $asset = $release.assets | Where-Object { $_.name -eq $assetName } | Select-Object -First 1
    if (-not $asset) {
        return $false
    }

    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("asw-install-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    try {
        $zipPath = Join-Path $tmp $assetName
        Write-Host "Downloading $($release.tag_name) ($assetName)..."
        Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zipPath -Headers $headers

        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        Expand-Archive -Path $zipPath -DestinationPath $InstallDir -Force
        Add-ToUserPath $InstallDir
        return $true
    } finally {
        Remove-Item -Path $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Ensure-WingetPackage([string]$Id, [string]$WingetArgs) {
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
        throw "winget is required to install $Id automatically. Install it manually and re-run."
    }
    Write-Host "Installing $Id via winget..."
    $cmd = "winget install --id $Id -e --accept-package-agreements --accept-source-agreements $WingetArgs"
    Invoke-Expression $cmd
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to install $Id (exit code $LASTEXITCODE)."
    }
}

function Install-FromSource {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        Ensure-WingetPackage "Rustlang.Rustup" "--silent"
        $cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
        if (Test-Path $cargoBin) {
            $env:Path = "$cargoBin;$env:Path"
        }
    }

    $hasLinker = $false
    if (Get-Command link.exe -ErrorAction SilentlyContinue) {
        $hasLinker = $true
    } elseif (Test-Path "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC") {
        $hasLinker = $true
    }
    if (-not $hasLinker) {
        Ensure-WingetPackage "Microsoft.VisualStudio.2022.BuildTools" '--override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"'
    }

    Write-Host "Building and installing auth-switch from source..."
    & cargo install --git "https://github.com/$Repo" auth-switch-cli
    if ($LASTEXITCODE -ne 0) {
        throw "cargo install failed (exit code $LASTEXITCODE)."
    }
    $cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
    if (Test-Path $cargoBin) {
        Add-ToUserPath $cargoBin
    }
}

$installed = $false
if (-not $FromSource) {
    $installed = Install-FromRelease
    if (-not $installed) {
        Write-Host "No prebuilt Windows release found yet; falling back to source build..."
    }
}
if (-not $installed) {
    Install-FromSource
}

$ver = & asw --version
Write-Host "Installed: $ver"
Write-Host "Next: run 'asw backup init --url <endpoint>' or 'asw restore --url <endpoint>'"
