# Run from a trusted directory with Python 3.11, Node 22+ and PowerShell 7.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Bundle,
    [Parameter(Mandatory)][string]$Commit,
    [Parameter(Mandatory)][string]$Checksum,
    [string]$Python = 'python.exe',
    [string]$Wheelhouse,
    [string]$PnpmStore
)

$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Expected a Windows runner' }
$bundleRoot = (Resolve-Path -LiteralPath $Bundle).Path
$verifier = Join-Path $PSScriptRoot '../scripts/check_preview.py'
$receipt = & $Python -I -S $verifier $bundleRoot --sha256 $Checksum --commit $Commit
if ($LASTEXITCODE -ne 0) { throw 'Invalid package preview' }
$kit = $receipt | ConvertFrom-Json
if ($kit.sha -cne $Commit -or $kit.checksums_sha256 -cne $Checksum) { throw 'Receipt mismatch' }

$work = New-Item -ItemType Directory -Path 'preview test'
$envDir = Join-Path $work.FullName 'clean install'
$interpreter = Join-Path $envDir 'Scripts/python.exe'
$consumer = New-Item -ItemType Directory -Path (Join-Path $work.FullName 'consumer')
$wheel = Join-Path $bundleRoot $kit.wheel
$tgz = Join-Path $bundleRoot $kit.npm
& $Python -I -m venv $envDir
if ($LASTEXITCODE -ne 0) { throw 'Could not create the clean environment' }
$index = @()
if ($Wheelhouse) {
    $index = @('--no-index', '--find-links', (Resolve-Path -LiteralPath $Wheelhouse).Path)
}
& $interpreter -I -m pip --isolated --disable-pip-version-check install --only-binary=:all: @index $wheel
if ($LASTEXITCODE -ne 0) { throw 'Could not install the verified wheel' }
& $interpreter -I -m pip --isolated --disable-pip-version-check check
if ($LASTEXITCODE -ne 0) { throw 'Dependency check failed' }
if ($PnpmStore) { $PnpmStore = (Resolve-Path -LiteralPath $PnpmStore).Path }

$priorPython = $env:DEPREACH_PYTHON
Push-Location -LiteralPath $consumer.FullName
try {
    Set-Content -LiteralPath 'package.json' -Value '{"name":"example-consumer","version":"0.0.0","private":true}' -Encoding ascii
    if ($PnpmStore) {
        & pnpm.cmd add --offline --ignore-scripts --store-dir $PnpmStore $tgz
    } else {
        & npm.cmd install --offline --ignore-scripts --no-audit --no-fund $tgz
    }
    if ($LASTEXITCODE -ne 0) { throw 'Could not install the npm archive' }
    $env:DEPREACH_PYTHON = $interpreter
    $launcher = Join-Path $consumer.FullName 'node_modules/.bin/depreach.cmd'
    $sample = New-Item -ItemType Directory -Path 'sample'
    Set-Content -LiteralPath (Join-Path $sample.FullName 'requirements.txt') -Value 'demo==1.0' -Encoding ascii
    Set-Content -LiteralPath 'feed.json' -Encoding ascii -Value '[{"id":"TEST-1","affected":[{"package":{"ecosystem":"PyPI","name":"demo"},"versions":["1.0"]}]}]'
    $scan = @('ci', 'sample', '--offline', '--advisories', 'feed.json', '--fail-on', 'any')
    & $interpreter -I -m depreach @scan -o 'python report'
    if ($LASTEXITCODE -ne 1) { throw 'Missing policy failure from Python' }
    & $launcher @scan -o 'node report'
    if ($LASTEXITCODE -ne 1) { throw 'Missing policy failure from npm' }
    foreach ($directory in @('python report', 'node report')) {
        $summary = Get-Content -LiteralPath (Join-Path $directory 'summary.json') -Raw | ConvertFrom-Json
        if ($summary.status -cne 'policy_failed' -or $summary.findings -ne 1) { throw 'Unexpected scan result' }
    }
    if ((Get-FileHash -LiteralPath 'python report/findings.json').Hash -cne
        (Get-FileHash -LiteralPath 'node report/findings.json').Hash) { throw 'Python and npm disagree' }
    $autopilot = Join-Path $PSScriptRoot 'test_preview_autopilot.py'
    & $interpreter -I $autopilot $Commit
    if ($LASTEXITCODE -ne 0) { throw 'Autopilot previews must match and pin the verified commit' }
    Write-Output 'Verified matching Python and npm reports and pinned Autopilot previews on Windows.'
} finally {
    $env:DEPREACH_PYTHON = $priorPython
    Pop-Location
}
