[CmdletBinding(DefaultParameterSetName='Publisher')]
param([Parameter(Mandatory)][string]$First, [Parameter(Mandatory)][string]$Second,
      [Parameter(Mandatory)][string]$ProofSession, [Parameter(Mandatory)][string]$Destination,
      [Parameter(Mandatory,ParameterSetName='Publisher')][string]$SecretKey,
      [Parameter(Mandatory,ParameterSetName='Publisher')][string]$PublicKey,
      [Parameter(Mandatory,ParameterSetName='Test')][switch]$TestSigning,
      [string]$ToolRoot = (Join-Path $env:LOCALAPPDATA 'RSPA\toolchains'))
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Split-Path $PSScriptRoot)).Path
& "$PSScriptRoot/setup.ps1" -ToolRoot $ToolRoot -BuildOnly -VerifyOnly
& "$PSScriptRoot/compare-builds.ps1" -First $First -Second $Second
$builder = Get-Content -Raw -LiteralPath (Join-Path $First 'build.json') | ConvertFrom-Json
$other = Get-Content -Raw -LiteralPath (Join-Path $Second 'build.json') | ConvertFrom-Json
$receipt = Get-Content -Raw -LiteralPath (Join-Path $ProofSession 'verification.json') | ConvertFrom-Json
. "$PSScriptRoot/provenance.ps1"
$inputs = Get-VerificationInputs $repo
foreach ($map in $builder.sourceSha256,$receipt.sourceSha256) {
    if (($map | ConvertTo-Json -Compress) -cne ($inputs | ConvertTo-Json -Compress)) { throw 'Verification, builds and current release sources must agree.' }
}
if ($receipt.executableSha256 -cne $builder.executableSha256 -or $receipt.providerArchiveSha256 -cne $builder.providerArchiveSha256) {
    throw 'Proof receipt does not match the release build'
}
$report = Join-Path $ProofSession 'obj/gnatprove/gnatprove.out'
if ((Get-FileHash -LiteralPath $report).Hash -cne $receipt.reportSha256) { throw 'Proof report hash mismatch' }
& "$PSScriptRoot/check-proof-report.ps1" -Report $report
$Destination = [IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $Destination) { throw 'Use a new bundle directory.' }
$parent = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Destination)).FullName
$stage = Join-Path $parent ('.rspa-sign-' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($stage)
$minisign = Join-Path $ToolRoot 'minisign-0.12/x86_64/minisign.exe'
$testSecret = $null
try {
    if ($TestSigning) {
        $temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
        if (($temp.TrimEnd('\') + '\').StartsWith($repo + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Test key needs a temp directory outside this checkout.' }
        $testSecret = Join-Path $temp ('rspa-test-' + [guid]::NewGuid().ToString('N') + '.key')
        $SecretKey = $testSecret
        $PublicKey = Join-Path $stage 'test-signer.pub'
        & $minisign -G -W -s $SecretKey -p $PublicKey
        if ($LASTEXITCODE) { throw 'Test key generation failed' }
    } else {
        $SecretKey = (Resolve-Path -LiteralPath $SecretKey).Path
        if ($SecretKey.StartsWith($repo + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Supply a publisher secret key outside the checkout.' }
    }
    [IO.File]::Copy((Join-Path $First 'rspa-file.exe'), (Join-Path $stage 'rspa-file.exe'))
    [IO.File]::Copy((Join-Path $First 'rspa-file.map'), (Join-Path $stage 'rspa-file.map'))
    [IO.File]::Copy((Join-Path $First 'build.json'), (Join-Path $stage 'build-a.json'))
    [IO.File]::Copy((Join-Path $Second 'build.json'), (Join-Path $stage 'build-b.json'))
    [IO.File]::Copy((Join-Path $ProofSession 'verification.json'), (Join-Path $stage 'verification.json'))
    [IO.File]::Copy($report, (Join-Path $stage 'gnatprove.out'))
    foreach ($item in @(
        @('rspa-file.exe',$builder.executableSha256), @('rspa-file.map',$builder.linkMapSha256),
        @('gnatprove.out',$receipt.reportSha256))) {
        if ((Get-FileHash -LiteralPath (Join-Path $stage $item[0])).Hash -cne $item[1]) { throw "Changed while staging: $($item[0])" }
    }
    foreach ($pair in @(@('build-a.json',$builder),@('build-b.json',$other),@('verification.json',$receipt))) {
        $copy = Get-Content -Raw -LiteralPath (Join-Path $stage $pair[0]) | ConvertFrom-Json
        if (($copy | ConvertTo-Json -Depth 6 -Compress) -cne ($pair[1] | ConvertTo-Json -Depth 6 -Compress)) { throw "Changed while staging: $($pair[0])" }
    }
    $review = Join-Path $stage 'provider-delta.tsv'
    [IO.File]::Copy((Join-Path $repo 'docs/provider-delta.tsv'), $review)
    if ((Get-FileHash -LiteralPath $review).Hash -cne $inputs['docs/provider-delta.tsv']) { throw 'Changed provider review' }
    $reviewed = @{}
    foreach ($row in (Import-Csv -LiteralPath $review -Delimiter "`t")) {
        foreach ($obj in $row.linked_objects.Split(',')) { $reviewed[$obj] = $true }
    }
    $members = @{}
    foreach ($line in [IO.File]::ReadLines((Join-Path $stage 'rspa-file.map'))) {
        if ($line -cmatch '^\s*[0-9a-fA-F]+\s+([0-9a-fA-F]+)\s+\d+\s+(\d{3}-[\w-]+\.o):\(' -and [Convert]::ToUInt64($Matches[1],16)) {
            $members[$Matches[2]] = $true
        }
    }
    if (!$members.Count -or @(Compare-Object @($reviewed.Keys) @($members.Keys)).Count) { throw 'Linked provider members changed. Update the source review.' }
    foreach ($rel in 'pe.txt','cryptoverif/indcca.log','cryptoverif/intctxt.log','cryptoverif/cmt4.log') {
        if (!$receipt.gateOutputSha256.$rel) { throw "Receipt missing $rel" }
    }
    foreach ($gate in $receipt.gateOutputSha256.PSObject.Properties) {
        if ($gate.Name -notin 'pe.txt','cryptoverif/indcca.log','cryptoverif/intctxt.log','cryptoverif/cmt4.log','mutations/results.txt') { throw 'Unrecognized verification gate' }
        $path = Join-Path $ProofSession $gate.Name
        $copy = Join-Path $stage ($gate.Name.Replace('/','-'))
        [IO.File]::Copy($path, $copy)
        if ((Get-FileHash -LiteralPath $copy).Hash -cne $gate.Value) { throw "Invalid proof gate: $($gate.Name)" }
    }
    foreach ($name in 'LICENSE','NOTICE','THIRD_PARTY_NOTICES.md') { [IO.File]::Copy((Join-Path $repo $name), (Join-Path $stage $name)) }
    foreach ($license in [IO.Directory]::EnumerateFiles((Join-Path $repo 'licenses'))) { [IO.File]::Copy($license, (Join-Path $stage ([IO.Path]::GetFileName($license)))) }
    $purpose = if ($TestSigning) { 'local signing test' } else { 'publisher release' }
    [IO.File]::WriteAllText((Join-Path $stage 'release.json'), (@{purpose=$purpose; executableSha256=$builder.executableSha256} | ConvertTo-Json))
    $files = [IO.Directory]::GetFiles($stage)
    [Array]::Sort($files,[StringComparer]::Ordinal)
    $lines = foreach ($file in $files) { (Get-FileHash -LiteralPath $file).Hash + '  ' + [IO.Path]::GetFileName($file) }
    $manifest = Join-Path $stage 'SHA256SUMS'
    [IO.File]::WriteAllText($manifest, (($lines -join "`n") + "`n"), [Text.Encoding]::ASCII)
    & $minisign -Sm $manifest -s $SecretKey -t $purpose
    if ($LASTEXITCODE) { throw 'Signing failed' }
    & "$PSScriptRoot/verify-release.ps1" -Bundle $stage -PublicKey $PublicKey -ToolRoot $ToolRoot
    [IO.Directory]::Move($stage, $Destination)
    Write-Output "Signed $purpose bundle in $Destination"
} finally {
    if ($testSecret) { [IO.File]::Delete($testSecret) }
    if ([IO.Directory]::Exists($stage)) {
        $resolved = (Resolve-Path -LiteralPath $stage).Path
        if ([IO.Path]::GetDirectoryName($resolved) -ieq $parent -and [IO.Path]::GetFileName($resolved) -cmatch '^\.rspa-sign-[0-9a-f]{32}$') {
            [IO.Directory]::Delete($resolved, $true)
        }
    }
}
