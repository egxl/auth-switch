param(
    [ValidateSet("md", "json")]
    [string]$Format = "md",
    [string]$MarkSyncedRepo = "",
    [string]$MarkSyncedSha = ""
)

$ErrorActionPreference = "Stop"
$SourcesPath = Join-Path $PSScriptRoot "..\upstream\sources.toml"
$raw = Get-Content -Raw -Path $SourcesPath

if ($MarkSyncedRepo -and $MarkSyncedSha) {
    $escaped = [regex]::Escape($MarkSyncedRepo)
    $pattern = "(?ms)(\[$escaped\].*?synced_sha\s*=\s*`"?)([0-9a-f]{40})(`"?)"
    $updated = [regex]::Replace($raw, $pattern, "`${1}$MarkSyncedSha`${3}")
    Set-Content -Path $SourcesPath -Value $updated -NoNewline
    Write-Output "Updated $MarkSyncedRepo synced_sha -> $MarkSyncedSha"
    exit 0
}

$entries = @()
$sectionMatches = [regex]::Matches($raw, '(?ms)^\[([a-zA-Z0-9_-]+)\]\s*\r?\n(.*?)(?=^\[|\z)')
foreach ($m in $sectionMatches) {
    $name = $m.Groups[1].Value
    $body = $m.Groups[2].Value
    if ($body -match 'repo\s*=\s*"([^"]+)"') {
        $repo = $Matches[1]
        $branch = if ($body -match 'branch\s*=\s*"([^"]+)"') { $Matches[1] } else { "main" }
        $tag = if ($body -match 'release_tag\s*=\s*"([^"]+)"') { $Matches[1] } else { "" }
        $sha = if ($body -match 'synced_sha\s*=\s*"([^"]+)"') { $Matches[1] } else { "" }

        $compareJson = gh api "repos/$repo/compare/$sha...$branch" 2>$null | ConvertFrom-Json
        $latestRelease = gh api "repos/$repo/releases/latest" --jq '.tag_name' 2>$null
        $aheadBy = if ($compareJson) { [int]$compareJson.ahead_by } else { 0 }
        $headSha = if ($compareJson -and $compareJson.commits.Count -gt 0) { $compareJson.commits[-1].sha } else { $sha }
        $files = if ($compareJson -and $compareJson.files) { @($compareJson.files | ForEach-Object { $_.filename }) } else { @() }

        $entries += [pscustomobject]@{
            name           = $name
            repo           = $repo
            synced_sha     = $sha
            head_sha       = $headSha
            synced_tag     = $tag
            latest_tag     = $latestRelease
            ahead_by       = $aheadBy
            changed_files  = $files
        }
    }
}

if ($Format -eq "json") {
    $entries | ConvertTo-Json -Depth 5
    exit 0
}

Write-Output "# Upstream Sync Report"
Write-Output ""
foreach ($e in $entries) {
    Write-Output "## $($e.name) ($($e.repo))"
    Write-Output "- Synced: ``$($e.synced_sha)`` ($($e.synced_tag))"
    Write-Output "- Upstream HEAD: ``$($e.head_sha)`` ($($e.latest_tag))"
    Write-Output "- Commits ahead: **$($e.ahead_by)**"
    if ($e.changed_files.Count -gt 0) {
        Write-Output "- Changed files:"
        foreach ($f in $e.changed_files) {
            Write-Output "  - ``$f``"
        }
    }
    Write-Output ""
}
