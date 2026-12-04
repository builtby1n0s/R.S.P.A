# Build and run rspa-file on Windows x64

This source package builds the single-file encryption and decryption CLI. It accepts files up to 65,536 bytes. Use local NTFS files and choose new names for outputs.

## Build

Extract the ZIP, open PowerShell in the directory containing Cargo.toml and run the following commands. You need rustup, PowerShell, Windows tar.exe and an internet connection for the first toolchain setup.

~~~powershell
rustup toolchain install 1.97.1-x86_64-pc-windows-gnu --profile minimal --no-self-update
.\tools\setup.ps1 -BuildOnly
. .\tools\env.ps1
cargo build --release --locked --offline --bin rspa-file
.\target\release\rspa-file.exe --help
~~~

Setup downloads or reuses the pinned GNAT compiler, GPRbuild and libsodium. The release build verifies its native dependencies and produces target\release\rspa-file.exe.

## Encrypt and restore a file

Replace the example input path with a file you own. Run these commands in the same directory as above.

~~~powershell
$inputFile = 'C:\path\to\notes.txt'
$encrypted = "$inputFile.rspa"
$key = Join-Path $env:LOCALAPPDATA 'notes.rspa.key'
$restored = "$inputFile.restored"

.\target\release\rspa-file.exe encrypt $inputFile $encrypted --key $key
.\target\release\rspa-file.exe decrypt $encrypted $restored --key $key
~~~

Keep the recovery key file. Windows protects new key files with the current user's DPAPI credentials. Recovery on another PC normally also requires the original Windows profile's DPAPI keys and credentials.

This package is for building and running the CLI. The full development repository contains the test suites, security review documents and instructions for reproducing the SPARK proof. The proof applies to the SPARK record routines under the documented caller and provider assumptions.
