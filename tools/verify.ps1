[CmdletBinding()]
param([string]$ToolRoot = (Join-Path $env:LOCALAPPDATA 'RSPA\toolchains'),
      [switch]$ProofMutations, [string]$Python='python.exe', [string]$CryptoVerif)
$ErrorActionPreference = 'Stop'
& "$PSScriptRoot/setup.ps1" -ToolRoot $ToolRoot -VerifyOnly
. "$PSScriptRoot/env.ps1" -ToolRoot $ToolRoot
Push-Location (Split-Path $PSScriptRoot)
$previousObj = $env:RSPA_ADA_OBJ
$previousLib = $env:RSPA_ADA_LIB
$previousSodium = $env:RSPA_VERIFIED_SODIUM
$previousProvider = $env:RSPA_PROVIDER_DIR
try {
    . "$PSScriptRoot/provenance.ps1"
    $inputs = Get-VerificationInputs (Get-Location).Path
    $session = Join-Path (Get-Location) ("target\proof\" + [guid]::NewGuid().ToString('N'))
    $env:RSPA_PROVIDER_DIR = Join-Path $session 'provider'
    $null = [IO.Directory]::CreateDirectory($env:RSPA_PROVIDER_DIR)
    $env:RSPA_VERIFIED_SODIUM = Join-Path $env:RSPA_PROVIDER_DIR 'librspa_sodium.a'
    [IO.File]::Copy($env:RSPA_SODIUM, $env:RSPA_VERIFIED_SODIUM)
    $pinned = [IO.File]::Open($env:RSPA_VERIFIED_SODIUM, 'Open', 'Read', 'Read')
    if ((Get-FileHash -Algorithm SHA256 -InputStream $pinned).Hash -ne '703c380fa91b05f49c914ea2bb37614859ce97d3a535765f0e6a7dba645fde98') {
        throw 'Provider test archive SHA-256 mismatch'
    }
    $gpr = Join-Path $env:RSPA_TOOLS 'gprbuild-25\bin\gprbuild.exe'
    $prove = Join-Path $env:RSPA_TOOLS 'gnatprove-15.1\bin\gnatprove.exe'
    $targetDir = if ($env:CARGO_TARGET_DIR) { [IO.Path]::GetFullPath($env:CARGO_TARGET_DIR) } else { Join-Path (Get-Location) 'target' }
    $executable = Join-Path $targetDir 'release\rspa-file.exe'
    & $env:RSPA_CARGO test --offline --locked
    if ($LASTEXITCODE -ne 0) { throw 'Debug tests failed' }
    & $env:RSPA_CARGO test --offline --locked --release
    if ($LASTEXITCODE -ne 0) { throw 'Release tests failed' }
    & $env:RSPA_CARGO build --release --offline --locked --bin rspa-file
    if ($LASTEXITCODE -ne 0) { throw 'Release build failed' }
    & "$PSScriptRoot/check-pe.ps1" -Executable $executable |
        Tee-Object -FilePath (Join-Path $session 'pe.txt')
    & "$PSScriptRoot/verify-volume.ps1" -Directory $session -Executable $executable
    if ($LASTEXITCODE -ne 0) { throw 'NTFS volume test failed' }
    if ($env:RSPA_REQUIRE_TPM -eq '1') {
        & (Join-Path (Get-Location) 'tests\tpm-cli.ps1') -Executable $executable
    }
    & $gpr -p -P tests/ada/provider_tests.gpr
    if ($LASTEXITCODE -ne 0) { throw 'Provider vector build failed' }
    & (Join-Path $env:RSPA_PROVIDER_DIR 'provider_vectors.exe')
    if ($LASTEXITCODE -ne 0) { throw 'Provider vectors failed' }
    # Use a fresh proof session so old results cannot enter this report.
    $env:RSPA_ADA_OBJ = Join-Path $session 'obj'
    $env:RSPA_ADA_LIB = Join-Path $session 'lib'
    & $prove -P ada/rspa.gpr -U --mode=all --level=2 --timeout=30 --checks-as-errors=on --warnings=error --proof-warnings=on --assumptions --report=fail -j4
    if ($LASTEXITCODE -ne 0) { throw 'SPARK analysis failed' }
    $report = Join-Path $env:RSPA_ADA_OBJ 'gnatprove\gnatprove.out'
    & "$PSScriptRoot/check-proof-report.ps1" -Report $report
    Get-Content -LiteralPath $report -TotalCount 20
    Write-Host "Proof report: $report"
    & "$PSScriptRoot/verify-cryptoverif.ps1" -CryptoVerif $CryptoVerif -OutputDirectory (Join-Path $session 'cryptoverif')
    if ($ProofMutations) {
        & $Python "$PSScriptRoot/proof-mutations.py" --output-dir (Join-Path $session 'mutations')
        if ($LASTEXITCODE -ne 0) { throw 'Proof mutation gate failed' }
    }
    Write-VerificationProvenance $session $report $inputs $gpr $prove $executable
} finally {
    if ($pinned) { $pinned.Dispose() }
    $env:RSPA_PROVIDER_DIR = $previousProvider
    $env:RSPA_VERIFIED_SODIUM = $previousSodium
    $env:RSPA_ADA_OBJ = $previousObj
    $env:RSPA_ADA_LIB = $previousLib
    Pop-Location
}
