[CmdletBinding()]
param([string]$CryptoVerif, [string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$zipHash = 'D2421A42FF95359829B49F9EE1A7ADC4AFD0542F9A6FBCF1868E69476FFB23DF'
$exeHash = '087ED237697B549C648FC27D1F5F6A115477153B0720138999DDF67552D58D98'
$libHash = 'CE1F8B9325DBAE748FED6886B81C197C73F9951699040A4E510786269179E638'
function Assert-Hash([string]$Path, [string]$Hash) {
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash -ne $Hash) {
        throw "CryptoVerif content mismatch in $Path"
    }
}
if (-not $CryptoVerif) {
    $cache = Join-Path $root 'target\verification-tools'
    $CryptoVerif = Join-Path $cache 'cryptoverif2.13\cryptoverif.exe'
    if (-not (Test-Path -LiteralPath $CryptoVerif -PathType Leaf)) {
        $null = [IO.Directory]::CreateDirectory($cache)
        $archive = Join-Path $cache 'cryptoverifbin2.13.zip'
        if (-not (Test-Path -LiteralPath $archive -PathType Leaf)) {
            Invoke-WebRequest -UseBasicParsing -Uri 'https://bblanche.gitlabpages.inria.fr/cryptoverif/cryptoverifbin2.13.zip' -OutFile $archive
        }
        Assert-Hash $archive $zipHash
        Expand-Archive -LiteralPath $archive -DestinationPath $cache -Force
    }
}
$exe = (Resolve-Path -LiteralPath $CryptoVerif).Path
Assert-Hash $exe $exeHash
$lib = Join-Path (Split-Path $exe) 'default.ocvl'
Assert-Hash $lib $libHash
if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path $root ('target\cryptoverif\' + [guid]::NewGuid().ToString('N'))
}
$null = [IO.Directory]::CreateDirectory($OutputDirectory)
$queries = [ordered]@{
    indcca = 'bit secrecy of b'
    intctxt = 'event(forgery) ==> false'
    cmt4 = 'event(double_open) ==> false'
}
foreach ($name in $queries.Keys) {
    $source = Join-Path $root "proofs\cryptoverif\$name.ocv"
    $log = Join-Path $OutputDirectory "$name.log"
    $lines = @(& $exe -lib $lib.Substring(0, $lib.Length - 5) $source)
    $exitCode = $LASTEXITCODE
    [IO.File]::WriteAllLines($log, [string[]]$lines)
    $expected = '^RESULT Proved ' + [regex]::Escape($queries[$name]) + ' up to probability '
    $proof = @($lines -match $expected)
    if ($exitCode -ne 0 -or $proof.Count -ne 1 -or $lines -notcontains 'All queries proved.') {
        throw "$name proof failed. See $log"
    }
    Write-Output $proof
}
Write-Output "Full proof games and reduction bounds in $OutputDirectory"
