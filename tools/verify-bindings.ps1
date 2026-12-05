# Build the record-only DLL and compile callers outside the Rust build.
param([string]$TargetDir = (Join-Path (Split-Path $PSScriptRoot) 'target\bindings'),
      [string]$Python = 'python.exe')
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot
$TargetDir = [IO.Path]::GetFullPath($TargetDir)
$goEnvironment = @{}
foreach ($name in 'CGO_ENABLED', 'CC', 'CGO_LDFLAGS', 'GOTOOLCHAIN', 'GOPROXY') {
    $goEnvironment[$name] = [Environment]::GetEnvironmentVariable($name)
}
Push-Location -LiteralPath $repo
try {
    . .\tools\env.ps1
    & $env:RSPA_CARGO rustc --locked --offline --release --no-default-features --features c-abi --lib --crate-type cdylib --target-dir $TargetDir
    if ($LASTEXITCODE) { throw 'ABI DLL build failed' }
    $lib = Join-Path $TargetDir 'release'
    $readobj = Join-Path $env:RSPA_TOOLS 'llvm-ucrt-20261202\bin\llvm-readobj.exe'
    $exports = & $readobj --coff-exports "$lib\rspa_record.dll"
    if ($LASTEXITCODE) { throw 'Cannot inspect public DLL exports' }
    $actual = @($exports | ForEach-Object { if ($_ -match '^\s*Name: (.+)$') { $Matches[1] } })
    $expected = @('abi_version','initialize','memzero','open','opener_free','opener_import',
        'seal','sealer_free','sealer_generate') | ForEach-Object { "rspa_v1_$_" }
    if ($actual.Count -ne $expected.Count -or (Compare-Object $expected $actual)) {
        throw "Unexpected public DLL exports: $actual"
    }
    $run = Join-Path $TargetDir 'callers'
    New-Item -ItemType Directory -Force -Path $run | Out-Null
    Copy-Item -LiteralPath (Join-Path $lib 'rspa_record.dll') -Destination $run
    $cpp = Join-Path $env:RSPA_TOOLS 'llvm-ucrt-20261202\bin\x86_64-w64-mingw32-clang++.exe'
    & $env:RSPA_CC -std=c17 -Werror -Iinclude tests/bindings/caller.c "-L$lib" -lrspa_record -o "$run\c.exe"
    if ($LASTEXITCODE) { throw 'C compile failed' }
    & "$run\c.exe"
    if ($LASTEXITCODE) { throw 'C contract failed' }
    & $cpp -std=c++20 -Werror -static -Iinclude -Ibindings/cpp tests/bindings/caller.cpp "$lib\librspa_record.dll.a" -o "$run\cpp.exe"
    if ($LASTEXITCODE) { throw 'C++ compile failed' }
    & "$run\cpp.exe"
    if ($LASTEXITCODE) { throw 'C++ contract failed' }
    & $Python -B tests/bindings/caller.py "$run\rspa_record.dll"
    if ($LASTEXITCODE) { throw 'Python contract failed' }

    # No package dependencies. The local source keeps NuGet restore offline.
    & dotnet build tests/bindings/csharp/Caller.csproj --configuration Release --output "$run\dotnet" "-p:RestoreSources=$run" "-p:BaseIntermediateOutputPath=$run\obj\"
    if ($LASTEXITCODE) { throw 'C# compile failed' }
    Copy-Item -LiteralPath "$run\rspa_record.dll" -Destination "$run\dotnet"
    & dotnet "$run\dotnet\Caller.dll"
    if ($LASTEXITCODE) { throw 'C# contract failed' }

    $env:CGO_ENABLED = '1'
    $env:CC = '"' + $env:RSPA_CC + '"'
    $env:CGO_LDFLAGS = '"-L' + $lib + '"'
    $env:GOTOOLCHAIN = 'local'
    $env:GOPROXY = 'off'
    & go -C bindings/go test -c -o "$run\go.exe"
    if ($LASTEXITCODE) { throw 'Go compile failed' }
    & "$run\go.exe" '-test.v'
    if ($LASTEXITCODE) { throw 'Go contract failed' }
    Write-Output "Verified ABI v1 with C, C++, Python, C# and Go. DLL and import library in $lib"
} finally {
    foreach ($name in $goEnvironment.Keys) {
        [Environment]::SetEnvironmentVariable($name, $goEnvironment[$name])
    }
    Pop-Location
}
