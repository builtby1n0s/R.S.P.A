[CmdletBinding()]
param([Parameter(Mandatory)][string]$Bundle, [Parameter(Mandatory)][string]$PublicKey,
      [string]$ToolRoot = (Join-Path $env:LOCALAPPDATA 'RSPA\toolchains'))
$ErrorActionPreference = 'Stop'
$base = (Resolve-Path -LiteralPath $Bundle).Path
$manifest = Join-Path $base 'SHA256SUMS'
$minisign = Join-Path $ToolRoot 'minisign-0.12/x86_64/minisign.exe'
if ((Get-FileHash -LiteralPath $minisign).Hash -cne '5535BE9E4E123831EBE6EF324AAFE9DDE507015C176191F9E20C3AD60567F9E1') { throw 'Unexpected Minisign verifier' }
$guard = [IO.File]::Open($manifest, 'Open', 'Read', 'Read')
try {
    & $minisign -Vm $manifest -p $PublicKey
    if ($LASTEXITCODE) { throw 'Invalid release signature' }
    $signedLines = [IO.File]::ReadAllLines($manifest)
} finally { $guard.Dispose() }
$seen = @{}
foreach ($line in $signedLines) {
    if ($line -cnotmatch '^([A-F0-9]{64})  ([A-Za-z0-9][A-Za-z0-9_.-]*)$') { throw 'Invalid signed manifest' }
    $hash, $name = $Matches[1], $Matches[2]
    if ($name -in 'SHA256SUMS','SHA256SUMS.minisig' -or $seen.ContainsKey($name)) { throw 'Duplicate or reserved manifest entry' }
    $path = Join-Path $base $name
    if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint -or
        (Get-FileHash -LiteralPath $path).Hash -cne $hash) { throw "Invalid signed artifact: $name" }
    $seen[$name] = $true
}
foreach ($name in 'rspa-file.exe','verification.json','gnatprove.out','build-a.json','build-b.json','release.json') {
    if (!$seen.ContainsKey($name)) { throw "Missing required signed artifact: $name" }
}
if (@([IO.Directory]::EnumerateFileSystemEntries($base)).Count -ne $seen.Count + 2) { throw 'Unexpected bundle contents' }
Write-Output "Verified $($seen.Count) artifacts"
