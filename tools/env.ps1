# Dot-source in the shell that will run cargo or gnatprove.
param([string]$ToolRoot = (Join-Path $env:LOCALAPPDATA 'RSPA\toolchains'))
$env:RSPA_TOOLS = (Resolve-Path -LiteralPath $ToolRoot).Path
$env:RSPA_SODIUM_INCLUDE = Join-Path $env:RSPA_TOOLS 'sodium-1.0.22\libsodium-win64\include'
$env:Path = "$env:RSPA_TOOLS\gnat-15.2\bin;$env:RSPA_TOOLS\gprbuild-25\bin;$env:RSPA_TOOLS\gnatprove-15.1\bin;$env:Path"
$env:RSPA_SODIUM = Join-Path $env:RSPA_TOOLS 'sodium-1.0.22\libsodium-win64\lib\libsodium.a'
$env:RUSTUP_TOOLCHAIN = '1.97.1-x86_64-pc-windows-gnu'
# Use Rust's matching MinGW start files and pthread library, including when
# this crate is built as a path dependency from another Cargo project.
$env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS = '-C link-self-contained=yes'
