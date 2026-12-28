<#
.SYNOPSIS
  M1 WP8 on a Windows PC with a TPM 2.0 (docs/m1/hardware-runs.md): builds the tests, runs them,
  and writes a results folder plus a zip of it to bring back.

.DESCRIPTION
  Steps, each logged to <name>.out.txt and <name>.err.txt in the results folder:
    tpmtool         tpmtool getdeviceinformation (TPM vendor, firmware, readiness)
    build           cargo test --no-run for arg-platform (first run downloads Rust 1.100.0)
    platform        arg-platform tests/windows.rs with ARG_TEST_TPM=1: PCP keys, DPAPI
    tbs             tests/windows_tbs.rs: sealed object through TBS (part 1; part 2 with -Wrong)
    platform-after  tests/windows.rs again, only with -Wrong: device keys after wrong values
    clipboard       tests/clipboard.rs with ARG_TEST_CLIPBOARD=1 (overwrites your clipboard)
    bench-default   Argon2id unlock time, argon2 without `parallel`
    bench-parallel  the same with argon2's `parallel` feature
    m0-probe        the M0 Windows probe, test W1 of docs/m0/manual-tests.md (key file reports)
  summary.txt collects the key lines. Run it from a normal (not elevated) PowerShell.

.PARAMETER Wrong
  0 (default): no wrong passwords are sent. 1 to 8: the TBS test's part 2 sends that many
  wrong authorization values to the TPM. Each raises the TPM's dictionary-attack counter by one
  (shared with BitLocker PINs and Windows Hello; it drops by one every 10 minutes by default),
  and Windows may throttle this account's TPM use for up to 8 hours. Use it only in a separate
  standard (non-administrator) account, and only after a run without it.

.PARAMETER SkipClipboard
  Leaves the clipboard alone.

.PARAMETER SkipProbe
  Skips the M0 probe.

.PARAMETER AllowAdmin
  Runs even from an elevated PowerShell. The results then describe an administrator, which the
  TBS test is not about.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\hw\windows-wp8.ps1
#>
param(
    [ValidateRange(0, 8)][int]$Wrong = 0,
    [switch]$SkipClipboard,
    [switch]$SkipProbe,
    [switch]$AllowAdmin
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Set-Location $root
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$out = Join-Path $root "wp8-results-$stamp"
New-Item -ItemType Directory -Path $out | Out-Null
$summary = Join-Path $out 'summary.txt'
$env:CARGO_TERM_COLOR = 'never'

function Note([string]$text) {
    Write-Host $text
    Add-Content -Path $summary -Value $text -Encoding UTF8
}

# Runs one step with extra environment variables; returns its exit code.
function Step([string]$name, [string]$exe, [string[]]$arguments, [hashtable]$vars = @{}) {
    foreach ($k in $vars.Keys) { Set-Item -Path "env:$k" -Value $vars[$k] }
    $o = Join-Path $out "$name.out.txt"
    $e = Join-Path $out "$name.err.txt"
    Write-Host "== $name ..."
    $start = Get-Date
    try {
        $p = Start-Process -FilePath $exe -ArgumentList $arguments -NoNewWindow -Wait -PassThru `
            -RedirectStandardOutput $o -RedirectStandardError $e
        $code = $p.ExitCode
    } catch {
        Add-Content -Path $e -Value $_.ToString()
        $code = -1
    } finally {
        foreach ($k in $vars.Keys) { Remove-Item -Path "env:$k" -ErrorAction SilentlyContinue }
    }
    $secs = [int]((Get-Date) - $start).TotalSeconds
    Note ("step {0}: exit={1} seconds={2}" -f $name, $code, $secs)
    foreach ($f in @($o, $e)) {
        if (Test-Path $f) {
            Select-String -Path $f -Pattern '^(tbs:|argon2id |test result:|test .* \.\.\. )' |
                ForEach-Object { Note ("  " + $_.Line) }
        }
    }
    return $code
}

# Who and what.
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$elevated = ([Security.Principal.WindowsPrincipal]$identity).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
Note "arg wp8 windows run $stamp"
Note ("os: {0} {1} build {2}" -f $os.Caption, $os.Version, $os.BuildNumber)
Note ("cpu: {0} cores={1} logical={2}" -f $cpu.Name.Trim(), $cpu.NumberOfCores,
    $cpu.NumberOfLogicalProcessors)
Note ("ram_gb: {0:N1}" -f ($os.TotalVisibleMemorySize / 1MB))
Note "elevated: $elevated"
Note "wrong_values_requested: $Wrong"
if ($elevated -and -not $AllowAdmin) {
    Note "stopped: run from a normal (not elevated) PowerShell, or pass -AllowAdmin"
    exit 1
}
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Note "stopped: cargo not found; install Rust first (docs/m1/hardware-runs.md, step 1)"
    exit 1
}

Step 'tpmtool' 'tpmtool.exe' @('getdeviceinformation') | Out-Null
$build = Step 'build' 'cargo.exe' @('test', '--locked', '-p', 'arg-platform', '--no-run')
if ($build -ne 0) {
    Note "stopped: the build failed; see build.err.txt"
} else {
    Step 'platform' 'cargo.exe' @('test', '--locked', '-p', 'arg-platform', '--test', 'windows',
        '--', '--nocapture', '--test-threads=1') @{ ARG_TEST_TPM = '1' } | Out-Null
    $tbsVars = @{ ARG_TEST_TBS = '1' }
    if ($Wrong -gt 0) { $tbsVars['ARG_TEST_TBS_WRONG'] = "$Wrong" }
    Step 'tbs' 'cargo.exe' @('test', '--locked', '-p', 'arg-platform', '--test', 'windows_tbs',
        '--', '--nocapture') $tbsVars | Out-Null
    if ($Wrong -gt 0) {
        Step 'platform-after' 'cargo.exe' @('test', '--locked', '-p', 'arg-platform', '--test',
            'windows', '--', '--nocapture', '--test-threads=1') @{ ARG_TEST_TPM = '1' } | Out-Null
    }
    if (-not $SkipClipboard) {
        Step 'clipboard' 'cargo.exe' @('test', '--locked', '-p', 'arg-platform', '--test',
            'clipboard', '--', '--nocapture') @{ ARG_TEST_CLIPBOARD = '1' } | Out-Null
    }
}
Step 'bench-default' 'cargo.exe' @('run', '--locked', '--release', '-p', 'arg-crypto', '--example',
    'unlock_bench', '--', '--label', 'default') | Out-Null
Step 'bench-parallel' 'cargo.exe' @('run', '--locked', '--release', '-p', 'arg-crypto', '--example',
    'unlock_bench', '--features', 'argon2/parallel', '--', '--label', 'parallel') | Out-Null
if (-not $SkipProbe) {
    $w1 = Join-Path $out 'W1.json'
    Step 'm0-probe' 'cargo.exe' @('run', '--locked', '--release', '-p', 'arg-spike-windows-pcp',
        '--bin', 'arg-windows-pcp-probe', '--', '--out', "`"$w1`"") | Out-Null
}

$zip = "$out.zip"
Compress-Archive -Path $out -DestinationPath $zip -Force
Note "results: $zip"
Write-Host ""
Write-Host "Done. Bring back this file: $zip"
