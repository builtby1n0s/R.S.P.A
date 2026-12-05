# Run in a fresh PowerShell process. Destination must be new.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Destination,
      [string]$ToolRoot = (Join-Path $env:LOCALAPPDATA 'RSPA\toolchains'))
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Split-Path $PSScriptRoot)).Path
. "$PSScriptRoot/provenance.ps1"
$inputs = Get-VerificationInputs $repo
$Destination = [IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $Destination) { throw 'Use a new builder output directory.' }
$parent = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Destination)).FullName
$stage = Join-Path $parent ('.rspa-build-' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($stage)
try {
    $source = Join-Path $stage 'src'
    foreach ($entry in $inputs.GetEnumerator()) {
        $copy = Join-Path $source $entry.Key
        $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($copy))
        [IO.File]::Copy((Join-Path $repo $entry.Key), $copy)
        if ((Get-FileHash -LiteralPath $copy).Hash -cne $entry.Value) { throw "Input changed: $($entry.Key)" }
        [IO.File]::SetLastWriteTimeUtc($copy, [datetime]::new(2000,1,1,0,0,0,[DateTimeKind]::Utc))
    }
    $result = [IO.Directory]::CreateDirectory((Join-Path $stage 'result')).FullName
    Push-Location -LiteralPath $source
    try {
        for ($dir = [IO.DirectoryInfo]::new($source); $dir; $dir = $dir.Parent) {
            foreach ($config in '.cargo/config.toml','.cargo/config') {
                if ([IO.File]::Exists((Join-Path $dir.FullName $config))) {
                    throw "Ancestor Cargo configuration would alter this build. Choose an output path outside $($dir.FullName)."
                }
            }
        }
        # Ignore per-user Cargo config, wrappers, profile overrides and extra rustc flags.
        foreach ($key in [Environment]::GetEnvironmentVariables().Keys) {
            if ($key -like 'CARGO_*' -or $key -in 'RUSTFLAGS','RUSTC_BOOTSTRAP') {
                [Environment]::SetEnvironmentVariable($key, $null)
            }
        }
        $env:CARGO_HOME = Join-Path $stage 'cargo-home'
        $env:CARGO_TARGET_DIR = Join-Path $stage 'out'
        $env:CARGO_INCREMENTAL = '0'
        . "$source/tools/env.ps1" -ToolRoot $ToolRoot
        & $env:RSPA_CARGO build --locked --offline --release --bin rspa-file
        if ($LASTEXITCODE) { throw 'Isolated release build failed' }
        $exe = Join-Path $env:CARGO_TARGET_DIR 'release/rspa-file.exe'
        & "$source/tools/check-pe.ps1" -Executable $exe | Set-Content -Encoding UTF8 (Join-Path $result 'pe.txt')
        $maps = @(Get-ChildItem -Recurse -File -LiteralPath $env:CARGO_TARGET_DIR -Filter 'rspa-file.map')
        if ($maps.Count -ne 1) { throw 'Expected exactly one CLI link map.' }
        # Preserve section addresses, sizes, member names and symbols. Replace host
        # search roots in the published map, and keep the raw map hash in the receipt.
        $mapText = [IO.File]::ReadAllText($maps[0].FullName).Replace('\','/')
        foreach ($prefix in @(@($stage,'/build'),@($env:RSPA_TOOLS,'/tools'),@($rustRoot,'/rust'))) {
            $mapText = [regex]::Replace($mapText, [regex]::Escape($prefix[0].Replace('\','/')), $prefix[1], 'IgnoreCase')
        }
        $publicMap = Join-Path $result 'rspa-file.map'
        [IO.File]::WriteAllText($publicMap, $mapText)
        [IO.File]::Copy($exe, (Join-Path $result 'rspa-file.exe'))
        $receipt = [ordered]@{
            sourceSha256 = $inputs
            executableSha256 = (Get-FileHash -LiteralPath $exe).Hash
            linkMapSha256 = (Get-FileHash -LiteralPath $publicMap).Hash
            rawLinkMapSha256 = (Get-FileHash -LiteralPath $maps[0].FullName).Hash
            peReportSha256 = (Get-FileHash -LiteralPath (Join-Path $result 'pe.txt')).Hash
            providerArchiveSha256 = (Get-FileHash -LiteralPath $env:RSPA_SODIUM).Hash
            rustc = @(& $env:RUSTC -vV)
            rustcSha256 = (Get-FileHash -LiteralPath $env:RUSTC).Hash
            cargoSha256 = (Get-FileHash -LiteralPath $env:RSPA_CARGO).Hash
            sourceDateEpoch = $env:SOURCE_DATE_EPOCH
            builder = [Environment]::MachineName
            buildId = [IO.Path]::GetFileName($stage)
            workflowRun = $env:GITHUB_RUN_ID
        }
        [IO.File]::WriteAllText((Join-Path $result 'build.json'), ($receipt | ConvertTo-Json -Depth 4))
    } finally { Pop-Location }
    [IO.Directory]::Move($result, $Destination)
    Write-Output "Built $($receipt.executableSha256) in $Destination"
} finally {
    $resolved = (Resolve-Path -LiteralPath $stage).Path
    if ([IO.Path]::GetDirectoryName($resolved) -ieq $parent -and
        [IO.Path]::GetFileName($resolved) -cmatch '^\.rspa-build-[0-9a-f]{32}$') {
        [IO.Directory]::Delete($resolved, $true)
    }
}
