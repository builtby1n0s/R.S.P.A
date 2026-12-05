[CmdletBinding()]
param([Parameter(Mandatory)][string]$Executable)
$ErrorActionPreference = 'Stop'
$objdump = Join-Path $env:RSPA_TOOLS 'gnat-15.2\bin\objdump.exe'
$headers = & $objdump -p $Executable
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect release image' }
$field = $headers | Select-String '^DllCharacteristics\s+([0-9a-fA-F]+)$'
if (-not $field) { throw 'Missing PE optional-header characteristics' }
$flags = [Convert]::ToUInt32($field.Matches[0].Groups[1].Value, 16)
# HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT
if (($flags -band 0x160) -ne 0x160) { throw 'Release image lacks required ASLR or DEP flags' }
$imports = $headers | Select-String 'DLL Name:\s+(.+)' | ForEach-Object { $_.Matches[0].Groups[1].Value.Trim() }
if (!(($flags -band 0x4000)) -or ($imports -contains 'msvcrt.dll') -or
    !($imports -like 'api-ms-win-crt-*' -or $imports -contains 'ucrtbase.dll')) {
    throw 'Release must have GUARD_CF and use the Universal CRT'
}
foreach ($dll in $imports) {
    if ($dll -notmatch '^(api|ext)-ms-win-[a-z0-9-]+\.dll$' -and
        ($dll -notmatch '^[a-z0-9_-]+\.dll$' -or !(Test-Path -LiteralPath (Join-Path ([Environment]::SystemDirectory) $dll)))) {
        throw "Dependency unavailable through the System32 loader policy: $dll"
    }
}
$image = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Executable))
function U16([long]$at) { [BitConverter]::ToUInt16($image, $at) }
function U32([long]$at) { [BitConverter]::ToUInt32($image, $at) }
function U64([long]$at) { [BitConverter]::ToUInt64($image, $at) }
$pe = U32 0x3c
$optional = $pe + 24
if ((U32 $pe) -ne 0x4550 -or (U16 ($pe + 4)) -ne 0x8664 -or (U16 $optional) -ne 0x20b) { throw 'Expected PE32+ x64' }
if ((U32 ($pe + 8)) -ne 0) { throw 'Non-deterministic PE timestamp' }
$firstSection = $optional + (U16 ($pe + 20))
$sections = U16 ($pe + 6)
for ($i=0; $i -lt $sections; $i++) {
    $name = [Text.Encoding]::ASCII.GetString($image, ($firstSection + 40 * $i), 8).TrimEnd([char]0)
    if ($name -eq '.GPR') { throw 'PE contains GPR linker search paths' }
}
function FileOffset([long]$rva, [long]$len) {
    for ($i=0; $i -lt $sections; $i++) {
        $s = $firstSection + 40 * $i
        $relative = $rva - (U32 ($s+12))
        if ($relative -ge 0 -and $relative + $len -le (U32 ($s+16))) {
            $where = (U32 ($s+20)) + $relative
            if ($where + $len -le $image.Length) { return $where }
        }
    }
    throw 'PE directory outside initialized section data'
}
$loadConfig = $optional + 112 + 10 * 8
if ((U32 ($loadConfig+4)) -lt 148) { throw 'Missing extended PE load configuration' }
$config = FileOffset (U32 $loadConfig) 148
$dependent = U16 ($config + 78)
$guard = U32 ($config + 144)
$targets = U64 ($config + 136)
if ((U32 $config) -lt 148 -or $dependent -ne 0x0800 -or ($guard -band 0x500) -ne 0x500 -or
    !(U64 ($config+112)) -or !(U64 ($config+120)) -or !$targets) {
    throw 'Missing System32-only dependent loads or instrumented CFG dispatch and target table'
}
$base = U64 ($optional+24)
$stride = 4 + ($guard -shr 28)
$table = FileOffset ((U64 ($config+128)) - $base) ($targets * $stride)
$previous = 0
for ($index=0; $index -lt $targets; $index++) {
    $entry = U32 ($table + $index * $stride)
    if ($entry -le $previous) { throw 'Unsorted or invalid CFG target table' }
    $null = FileOffset $entry 1
    $previous = $entry
}
$nm = Join-Path $env:RSPA_TOOLS 'llvm-ucrt-20261202/bin/llvm-nm.exe'
$symbols = & $nm -A --undefined-only $env:RSPA_SODIUM
if ($LASTEXITCODE) { throw 'Unable to inspect pinned provider objects' }
$ssp = @($symbols -match ' U __stack_chk_fail$').Count
$dispatch = @($symbols -match ' U __guard_dispatch_icall_fptr$').Count
if (!$ssp -or !$dispatch) { throw 'Provider archive lacks SSP or CFG references' }
Write-Output ("PE DllCharacteristics=0x{0:X4}, GUARD_CF=True, CFG targets={1}, DependentLoadFlags=0x{2:X4}, UCRT=True" -f $flags, $targets, $dependent)
Write-Output ("Provider objects referencing SSP failure: {0}; CFG dispatch: {1}" -f $ssp,$dispatch)
Write-Output ("Imports: " + ($imports -join ', '))
