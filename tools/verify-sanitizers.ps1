[CmdletBinding()]
param([string]$ToolRoot=(Join-Path $env:LOCALAPPDATA 'RSPA/toolchains'))
$ErrorActionPreference='Stop'
$repo=(Resolve-Path -LiteralPath (Split-Path $PSScriptRoot)).Path
Push-Location $repo
try {
    . ./tools/env.ps1 -ToolRoot $ToolRoot
    $session=Join-Path $repo ('target/sanitizers/'+[Guid]::NewGuid().ToString('N'))
    $env:RSPA_ADA_OBJ=Join-Path $session 'obj'
    $env:RSPA_ADA_LIB=Join-Path $session 'lib'
    $env:RSPA_C_PROFILE='guarded'
    $null=[IO.Directory]::CreateDirectory($session)
    $gpr=Join-Path $env:RSPA_TOOLS 'gprbuild-25/bin/gprbuild.exe'
    & $gpr -p -P ada/rspa.gpr '-cargs:C' '-fsanitize=address,undefined' '-fno-sanitize-recover=all' '-fno-omit-frame-pointer' '-Wno-unused-command-line-argument' '-cargs:Ada' '-fsanitize=undefined' '-fno-sanitize-recover=all'
    if($LASTEXITCODE){throw 'Instrumented native build failed'}
    $llvm=Split-Path $env:RSPA_CC
    $nm=Join-Path $llvm 'llvm-nm.exe'
    $c= & $nm -u (Join-Path $env:RSPA_ADA_OBJ 'record_entry.o') (Join-Path $env:RSPA_ADA_OBJ 'nonce.o')
    if($LASTEXITCODE -or !($c -match '__asan_') -or !($c -match '__ubsan_')){throw 'Expected C sanitizer callbacks missing'}
    $ada= & $nm -u (Join-Path $env:RSPA_ADA_OBJ 'record_abi.o')
    if($LASTEXITCODE -or !($ada -match '__ubsan_')){throw 'Expected Ada UBSan callbacks missing'}
    $gnat=Join-Path $env:RSPA_TOOLS 'gnat-15.2/lib/gcc/x86_64-w64-mingw32/15.2.0/adalib'
    $sodium=Split-Path $env:RSPA_SODIUM
    $exe=Join-Path $session 'positive-io.exe'
    & $env:RUSTC --edition=2024 tests/tier_c/sanitized_io.rs -o $exe -O -C "linker=$env:RSPA_CC" -C link-self-contained=no -C target-feature=+crt-static -C link-arg=-Wno-unused-command-line-argument -C link-arg=-fsanitize=address,undefined -L "native=$env:RSPA_ADA_LIB" -l static=rspa_native -L "native=$sodium" -l static=sodium -L "native=$gnat" -l static=gnat -l bcrypt -l advapi32 -l ntdll
    if($LASTEXITCODE){throw 'Rust caller/native sanitizer link failed'}
    $env:Path="$llvm;$env:Path"
    $env:ASAN_OPTIONS='halt_on_error=1'
    $env:UBSAN_OPTIONS='halt_on_error=1'
    & $exe | Tee-Object -FilePath (Join-Path $session 'result.txt')
    if($LASTEXITCODE){throw 'Native sanitizer execution failed'}
    Write-Output "ASan and UBSan on project C, UBSan on GNAT Ada. Rust caller and pinned provider are uninstrumented. Receipt: $session"
} finally { Pop-Location }
