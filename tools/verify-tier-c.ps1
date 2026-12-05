[CmdletBinding()]
param([Parameter(Mandatory)][string]$Executable,
      [Parameter(Mandatory)][string]$LinkMap,
      [string]$Python='python.exe', [int64]$Inputs=100000000)
$ErrorActionPreference='Stop'
if($Inputs -lt 1){throw 'Inputs must be positive'}
$repo=(Resolve-Path -LiteralPath (Split-Path $PSScriptRoot)).Path
$exe=(Resolve-Path -LiteralPath $Executable).Path
$map=(Resolve-Path -LiteralPath $LinkMap).Path
$session=Join-Path $repo ('target/tier-c-runs/'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($session)
Push-Location $repo
try {
    . ./tools/env.ps1
    $env:CARGO_TARGET_DIR=Join-Path $repo 'target/tier-c-qualified'
    $env:RSPA_TIER_C_INPUTS=$Inputs
    $env:RSPA_TIER_C_FIRST='0'
    & $env:RSPA_CARGO test --manifest-path tests/reference-campaign/Cargo.toml --locked --offline --release -- --nocapture |
        Tee-Object -FilePath (Join-Path $session 'oracle.txt')
    if($LASTEXITCODE){throw 'Independent comparison failed'}
    & $env:RSPA_CARGO test --locked --offline --release --test tier_c -- --include-ignored --nocapture --test-threads=1 |
        Tee-Object -FilePath (Join-Path $session 'workers-and-timing.txt')
    if($LASTEXITCODE){throw 'Worker or timing diagnostic failed'}
    foreach($test in 'synthetic_heap_markers_visible','dpapi_recovery_rejects_every','disk_full_after_a_verified_prefix','crash_between_flushes','workspace') {
        $lines=@(& $env:RSPA_CARGO test --locked --offline --release --lib $test -- --nocapture)
        $rc=$LASTEXITCODE
        $lines | Tee-Object -FilePath (Join-Path $session "$test.txt")
        if($rc -or !($lines -match 'test result: ok\. [1-9][0-9]* passed')){throw "Missing or failed test $test"}
    }
    & $env:RSPA_CARGO test --locked --offline --release --test durable_usage -- --nocapture |
        Tee-Object -FilePath (Join-Path $session 'counter.txt')
    if($LASTEXITCODE){throw 'Counter fault tests failed'}
    & $Python tools/check-tag-flow.py $exe $map | Tee-Object -FilePath (Join-Path $session 'tag-flow.txt')
    if($LASTEXITCODE){throw 'PE tag comparison analysis failed'}
    # A child shell confines the instrumented build environment to that test.
    & (Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell/v1.0/powershell.exe') -NoProfile -File tools/verify-sanitizers.ps1 |
        Tee-Object -FilePath (Join-Path $session 'sanitizers.txt')
    if($LASTEXITCODE){throw 'Sanitizer gate failed'}
    Write-Output "Tier C passed. Inputs: $Inputs. Evidence: $session"
} finally { Pop-Location }
