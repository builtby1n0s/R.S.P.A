[CmdletBinding()]
param([Parameter(Mandatory)][string]$Report)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Report -PathType Leaf)) { throw "Missing proof report: $Report" }
$lines = @(Get-Content -LiteralPath $Report)
if (@($lines -match '^SPARK Analysis results\s+Total\s+Flow\s+Provers\s+Justified\s+Unproved\s*$').Count -ne 1) {
    throw 'Unrecognized GNATprove summary header'
}
$totals = @($lines -match '^Total\s+')
if ($totals.Count -ne 1 -or $totals[0] -notmatch '^Total\s+[1-9][0-9]*\s+.+\s+[.]\s+[.]\s*$') {
    throw 'Expected a positive check count with zero Justified and Unproved entries'
}
$analyses = @($lines -match 'flow analyzed \(')
if ($analyses.Count -eq 0) { throw 'Missing GNATprove flow analysis' }
foreach ($line in $analyses) {
    if ($line -notmatch '\b0 pragma Assume statements?\)') {
        throw "Unexpected assumptions or report format in $line"
    }
}
