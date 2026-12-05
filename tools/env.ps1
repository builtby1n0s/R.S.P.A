# Dot-source in the shell that will run cargo or gnatprove.
param([string]$ToolRoot = (Join-Path $env:LOCALAPPDATA 'RSPA\toolchains'))
$env:RSPA_TOOLS = (Resolve-Path -LiteralPath $ToolRoot).Path
$env:RSPA_SODIUM_INCLUDE = Join-Path $env:RSPA_TOOLS 'sodium-1.0.22\libsodium-win64\include'
$env:Path = "$env:RSPA_TOOLS\gnat-15.2\bin;$env:RSPA_TOOLS\gprbuild-25\bin;$env:RSPA_TOOLS\gnatprove-15.1\bin;$env:Path"
$env:RSPA_SODIUM = Join-Path $env:RSPA_TOOLS 'provider-ssp-cfg\libsodium.a'
$env:RUSTUP_TOOLCHAIN = '1.97.1-x86_64-pc-windows-gnullvm'
$rustBin = Split-Path (& rustup.exe which --toolchain $env:RUSTUP_TOOLCHAIN rustc)
if ($LASTEXITCODE -or !$rustBin) { throw 'Install the Rust toolchain from rust-toolchain.toml.' }
$env:RUSTC = Join-Path $rustBin 'rustc.exe'
$env:RUSTDOC = Join-Path $rustBin 'rustdoc.exe'
$env:RSPA_CARGO = Join-Path $rustBin 'cargo.exe'
foreach ($override in 'RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','RUSTC_WRAPPER','RUSTC_WORKSPACE_WRAPPER',
    'CARGO_BUILD_RUSTC_WRAPPER','CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER','CARGO_BUILD_TARGET',
    'CC','CFLAGS','CPPFLAGS','LDFLAGS','GPR_PROJECT_PATH','ADA_PROJECT_PATH','GPR_CONFIG',
    'ADA_INCLUDE_PATH','ADA_OBJECTS_PATH','COMPILER_PATH','GCC_EXEC_PREFIX','LIBRARY_PATH','CPATH',
    'C_INCLUDE_PATH','CPLUS_INCLUDE_PATH','INCLUDE','LIB','LIBPATH','CL','_CL_','LINK','_LINK_',
    'CCC_OVERRIDE_OPTIONS','RCFLAGS','SDKROOT','GNAT_ROOT','RSPA_C_PROFILE') {
    [Environment]::SetEnvironmentVariable($override, $null)
}
$env:SOURCE_DATE_EPOCH = '0'
$env:RSPA_CC = Join-Path $env:RSPA_TOOLS 'llvm-ucrt-20261202\bin\x86_64-w64-mingw32-clang.exe'
$env:CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER = $env:RSPA_CC
# crt-static selects the static unwinder. Windows still supplies the UCRT API sets.
# rustc passes the ELF-only -no-pie driver switch, which Clang ignores for PE.
$env:CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_RUSTFLAGS = '-C target-feature=+crt-static -C link-self-contained=no -C control-flow-guard=yes -C link-arg=-Wno-unused-command-line-argument -C link-arg=-Wl,--no-insert-timestamp,--guard-cf,--dependent-load-flag=0x0800'
# Cargo's encoded form keeps checkout and tool paths containing spaces as single flags.
$project = (Resolve-Path -LiteralPath (Split-Path $PSScriptRoot)).Path
$rustRoot = Split-Path $rustBin
$flags = @($env:CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_RUSTFLAGS.Split(' ')) +
    @("--remap-path-prefix=$project=/rspa", "--remap-path-prefix=$rustRoot=/rust")
$env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]31
