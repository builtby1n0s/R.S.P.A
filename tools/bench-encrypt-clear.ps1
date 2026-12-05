[CmdletBinding()]
param([ValidateRange(1,25)][int]$Pairs = 7)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/env.ps1"
$repo = Split-Path $PSScriptRoot
$out = Join-Path $repo ("target/tier-e/clear-" + [Guid]::NewGuid().ToString('N'))
$variants = 'preclear','on-failure'
$gpr = Join-Path $env:RSPA_TOOLS 'gprbuild-25/bin/gprbuild.exe'
$previousSize = $env:RSPA_PROBE_SIZE
$previousIterations = $env:RSPA_PROBE_ITERATIONS
$sodium = [IO.File]::Open($env:RSPA_SODIUM, 'Open', 'Read', 'Read')
try {
    if ((Get-FileHash -Algorithm SHA256 -InputStream $sodium).Hash -ne '703c380fa91b05f49c914ea2bb37614859ce97d3a535765f0e6a7dba645fde98') {
        throw 'Unexpected libsodium archive'
    }
    foreach ($variant in $variants) {
        $dir = Join-Path $out $variant
        $null = [IO.Directory]::CreateDirectory($dir)
        Copy-Item "$repo/ada/*.ad?" -Destination $dir
        Copy-Item "$repo/benches/encrypt_clear/*" -Destination $dir
        if ($variant -eq 'on-failure') {
            $path = Join-Path $dir 'sodium_provider.adb'
            $body = [IO.File]::ReadAllText($path).Replace("`r`n", "`n")
            $before = "      Combined := (others => 0);`n      RC := C_Encrypt"
            $after = "      Clear_Provider_Stack (Stack_Clear_Size);`n      N := Written;`n   end Encrypt;"
            if (!$body.Contains($before) -or !$body.Contains($after)) { throw 'Recheck provider shape' }
            $body = $body.Replace($before, "      RC := C_Encrypt").Replace($after,
                "      if RC /= 0 or else Written /= Length (Combined'Length) then`n         Combined := (others => 0);`n      end if;`n$after")
            [IO.File]::WriteAllText($path, $body)
        }
        & $gpr -q -p -P (Join-Path $dir 'probe.gpr')
        if ($LASTEXITCODE) { throw "Probe build failed for $variant" }
    }
    $rows = foreach ($size in 64,4096,65536) {
        $iterations = [int][Math]::Min(300000, [Math]::Floor(128MB / $size))
        $env:RSPA_PROBE_SIZE = $size
        $env:RSPA_PROBE_ITERATIONS = $iterations
        foreach ($pair in 1..$Pairs) {
            $order = if ($pair % 2) { $variants } else { $variants[1..0] }
            foreach ($variant in $order) {
                $elapsed = & (Join-Path $out "$variant/probe.exe")
                if ($LASTEXITCODE) { throw "Provider check failed for $variant" }
                [pscustomobject]@{bytes=$size; pair=$pair; variant=$variant; seconds=[double]::Parse($elapsed.Trim(), [Globalization.CultureInfo]::InvariantCulture); iterations=$iterations}
            }
        }
    }
    $file = Join-Path $out 'samples.csv'
    $rows | Export-Csv -NoTypeInformation -LiteralPath $file
    $rows | Format-Table
    Write-Host "Measurements $file"
} finally {
    $sodium.Dispose()
    $env:RSPA_PROBE_SIZE = $previousSize
    $env:RSPA_PROBE_ITERATIONS = $previousIterations
}
