$ErrorActionPreference = 'Stop'
& "$PSScriptRoot/setup.ps1" -VerifyOnly -BuildOnly
. "$PSScriptRoot/env.ps1"
$root = Split-Path $PSScriptRoot
$dir = Join-Path $root 'target/cipher-bench'
$null = [IO.Directory]::CreateDirectory($dir)
$exe = Join-Path $dir 'cipher-profiles.exe'
& $env:RSPA_CC -O2 -Wall -Wextra -Werror -mguard=cf -fstack-protector-strong '-Wl,--guard-cf,--dependent-load-flag=0x0800' -DSODIUM_STATIC "-I$env:RSPA_SODIUM_INCLUDE" "$root/benches/cipher_profiles.c" $env:RSPA_SODIUM -ladvapi32 -o $exe
if ($LASTEXITCODE -ne 0) { throw 'Benchmark build failed' }
& $exe
if ($LASTEXITCODE -ne 0) { throw 'Benchmark failed' }
