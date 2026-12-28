<#
.SYNOPSIS
  The second machine's half of the M2 cross-machine drills (docs/m2/cross-machine.md), on a
  Windows PC with a TPM 2.0. Run it in the folder the kit (arg-m2-kit.zip) was extracted to.

.DESCRIPTION
  1. builds the drill (the first run downloads Rust 1.100.0 and the crates);
  2. checks that the Mac's server answers;
  3. enrolls this PC, is removed and wipes itself, recovers with the Recovery Kit, and unlocks
     with the network off. It asks for the six-digit code and tells you when to switch the
     network off and on.
  It uses a throwaway account and a temporary profile, and deletes both and its TPM keys at the
  end. It writes m2-results-<time>.zip to bring back.

.PARAMETER Run
  The attempt, the same number as on the Mac (deploy/lan.sh --drill --run N). Default 1.
.PARAMETER Server
  The server's address if the Mac's changed since the kit was made: https://<IP>:8443
.PARAMETER BuildOnly
  Builds and stops, so that the wait happens before the Mac starts.
.PARAMETER App
  Afterwards also builds the desktop app and runs its security self-test (no server needed).
.PARAMETER OpenApp
  Instead of the drill, builds the app and opens it against the Mac's server (deploy/lan.sh).
.PARAMETER AnyKeystore
  Accepts a PC without a usable TPM. The result then does not meet the exit criterion.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\hw\windows-m2.ps1
#>
param(
    [ValidateRange(1, 99)][int]$Run = 1,
    [string]$Server = '',
    [switch]$BuildOnly,
    [switch]$App,
    [switch]$OpenApp,
    [switch]$AnyKeystore
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Set-Location $root
$conf = Join-Path $root 'm2\drill.conf'
$env:CARGO_TERM_COLOR = 'never'
# aws-lc-sys (TLS) then uses its prebuilt assembly objects, so NASM need not be installed.
$env:AWS_LC_SYS_PREBUILT_NASM = '1'

if (-not (Test-Path $conf)) { throw "m2\drill.conf is missing: extract the whole kit" }
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw "cargo not found: install Rust first (docs\m2\cross-machine.md, step 1)"
}
$values = @{}
Get-Content $conf | Where-Object { $_ -match '^\s*([a-z_]+)=(.*)$' } | ForEach-Object {
    $null = $_ -match '^\s*([a-z_]+)=(.*)$'
    $values[$Matches[1]] = $Matches[2].Trim()
}
if (-not $Server) { $Server = $values['server'] }

function Build-App {
    Write-Host '== building the desktop app ...'
    Push-Location (Join-Path $root 'apps\desktop')
    try { & cargo build --locked } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) { throw 'the app did not build; copy the errors above' }
}

if ($OpenApp) {
    Build-App
    $env:ARG_SERVER = $Server
    $env:ARG_SERVER_CA = Join-Path $root 'm2\ca.pem'
    $env:ARG_SERVER_PK = $values['server_pk']
    $env:ARG_DATA_DIR = Join-Path $root 'm2\profile'
    & (Join-Path $root 'target\debug\arg-desktop.exe')
    exit $LASTEXITCODE
}

Write-Host '== building the drill ...'
& cargo build --locked -p arg-server --example lan_drill
if ($LASTEXITCODE -ne 0) { throw 'the drill did not build; copy the errors above' }
if ($BuildOnly) {
    Write-Host 'Built. Now start the drill on the Mac, then run this script again without -BuildOnly.'
    exit 0
}

# The app's keys in this user's TPM key store, by name.
$csp = 'Microsoft Platform Crypto Provider'
function Get-ArgKeys {
    @(& certutil.exe -user -csp $csp -key | ForEach-Object {
        if ($_ -match '^\s*(arg-[0-9a-f]{32}-[a-z0-9-]+)') { $Matches[1] }
    })
}
$before = Get-ArgKeys

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$out = Join-Path $root "m2-results-$stamp"
New-Item -ItemType Directory -Path $out | Out-Null
$os = Get-CimInstance Win32_OperatingSystem
Set-Content -Path (Join-Path $out 'system.txt') -Encoding UTF8 -Value (
    "{0} {1} build {2}" -f $os.Caption, $os.Version, $os.BuildNumber)

$drillArgs = @('second', '--conf', $conf, '--server', $Server, '--run', "$Run",
    '--out', (Join-Path $out 'second.txt'))
if ($AnyKeystore) { $drillArgs += '--any-keystore' }
& (Join-Path $root 'target\debug\examples\lan_drill.exe') @drillArgs
$drill = $LASTEXITCODE

# A drill that ends well has deleted its keys. One that failed may leave some: delete the names
# that were not there before it, and no others.
foreach ($name in (Get-ArgKeys | Where-Object { $before -notcontains $_ })) {
    & certutil.exe -user -csp $csp -delkey $name | Out-Null
    Add-Content -Path (Join-Path $out 'system.txt') -Value "left by the drill, deleted: $name"
}

if ($App) {
    Build-App
    $exe = Join-Path $root 'target\debug\arg-desktop.exe'
    foreach ($t in @(@('selftest', '--self-test --timeout-ms 60000'),
            @('negative-control', '--self-test --negative-control --timeout-ms 60000'))) {
        $p = Start-Process -FilePath $exe -ArgumentList $t[1] -NoNewWindow -Wait -PassThru `
            -RedirectStandardOutput (Join-Path $out "$($t[0]).out.txt") `
            -RedirectStandardError (Join-Path $out "$($t[0]).err.txt")
        Add-Content -Path (Join-Path $out 'system.txt') -Value "$($t[0]): exit $($p.ExitCode)"
        Write-Host "$($t[0]): exit $($p.ExitCode)"
    }
}

$zip = "$out.zip"
Compress-Archive -Path $out -DestinationPath $zip -Force
Write-Host ''
Write-Host $(if ($drill -eq 0) { 'The drill PASSED.' } else { 'The drill FAILED; see the lines above.' })
Write-Host "Bring back this file: $zip"
exit $drill
