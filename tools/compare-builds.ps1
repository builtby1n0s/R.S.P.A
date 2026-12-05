[CmdletBinding()]
param([Parameter(Mandatory)][string]$First, [Parameter(Mandatory)][string]$Second)
$ErrorActionPreference = 'Stop'
function Get-CheckedBuild([string]$dir) {
    $build = Get-Content -Raw -LiteralPath (Join-Path $dir 'build.json') | ConvertFrom-Json
    foreach ($name in 'rspa-file.exe','rspa-file.map','pe.txt') {
        $expected = switch ($name) {
            'rspa-file.exe' { $build.executableSha256 }
            'rspa-file.map' { $build.linkMapSha256 }
            'pe.txt' { $build.peReportSha256 }
        }
        if ((Get-FileHash -LiteralPath (Join-Path $dir $name)).Hash -cne $expected) { throw "Invalid $name in $dir" }
    }
    return $build
}
$a = Get-CheckedBuild $First
$b = Get-CheckedBuild $Second
if (!$a.buildId -or !$b.buildId -or $a.buildId -ceq $b.buildId) { throw 'Two separate build invocations are required.' }
foreach ($field in 'sourceSha256','executableSha256','providerArchiveSha256','rustc','rustcSha256','cargoSha256','sourceDateEpoch') {
    if ($null -eq $a.$field -or $null -eq $b.$field) { throw "Build receipt missing $field" }
    if (($a.$field | ConvertTo-Json -Compress) -cne ($b.$field | ConvertTo-Json -Compress)) {
        throw "Builders disagree on $field"
    }
}
Write-Output "Builds match $($a.executableSha256)"
