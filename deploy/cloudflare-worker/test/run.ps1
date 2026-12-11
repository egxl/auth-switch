$ErrorActionPreference = "Stop"
$testDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$workerDir = Split-Path -Parent $testDir
$repoRoot = Resolve-Path (Join-Path $workerDir "..\..")
$output = Join-Path $testDir "worker.test.cjs"
try {
  Push-Location $repoRoot
  npx --yes esbuild deploy/cloudflare-worker/src/index.ts --bundle --platform=node --format=cjs --outfile=$output
  if ($LASTEXITCODE -ne 0) { throw "esbuild failed with exit code $LASTEXITCODE" }
  $env:ASW_WORKER_MODULE = $output
  node --test deploy/cloudflare-worker/test/routes.test.mjs
  if ($LASTEXITCODE -ne 0) { throw "route tests failed with exit code $LASTEXITCODE" }
} finally {
  Remove-Item Env:ASW_WORKER_MODULE -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $output -Force -ErrorAction SilentlyContinue
  Pop-Location
}
