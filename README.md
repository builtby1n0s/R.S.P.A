# R.S.P.A — Rust / SPARK Authenticated Records (`Format 0x03`)

A standalone, zero-dependency Windows x64 authenticated record library (`rspa-record`) and single-file encryption CLI (`rspa-file`) implementing **format `0x03`** (`XChaCha20-Poly1305` + separately keyed outer `HMAC-SHA-512-256`).

R.S.P.A separates responsibilities across three layers: **Safe Rust** owns the public API, guarded secret memory, key derivation, nonce hedging, and Windows file I/O; **SPARK Ada** owns record framing, validation, and authenticated plaintext release; and **pinned stock libsodium 1.0.22** supplies every cryptographic primitive.

> **Target:** Windows 10 (1903+) / Windows 11 x64 (`x86_64-pc-windows-gnu`) · **Cargo Dependencies:** `0` · **Format:** `0x03` (`73` B overhead, up to `64 KiB` plaintext) · **License:** [Apache-2.0](LICENSE) & [Third-Party Notices](THIRD_PARTY_NOTICES.md)

 **WARNING — No Official Professional Security Audit (Use at Your Own Risk)**
     No official independent or professional security audit has been performed on this project. Format `0x03`, its implementation, and the pinned `libsodium 1.0.22` binary have not undergone an independent
    third-party cryptographic or security audit (OLDER VERSIONS HAVE). Use this software at your own risk, and do not rely on it for critical or irreversible data without independent verification and separate backups.
---
## Contents

- [Architecture](#architecture)
- [Cryptographic Specification (Format 0x03)](#cryptographic-specification-format-0x03)
- [Requirements & Building from Source](#requirements--building-from-source)
- [Using the `rspa-file` CLI](#using-the-rspa-file-cli)
- [Using the `rspa-record` Rust Library](#using-the-rspa-record-rust-library)
- [Memory, Process & Filesystem Hardening](#memory-process--filesystem-hardening)
- [SPARK Contracts & Trust Boundary](#spark-contracts--trust-boundary)
- [Security Boundaries & Known Limitations](#security-boundaries--known-limitations)
- [Package Structure](#package-structure)
- [License & Third-Party Notices](#license--third-party-notices)

---

## Architecture

```mermaid
flowchart LR
    CLI["rspa-file CLI (src/bin/rspa-file.rs)"]
    RustAPI["Safe Rust API (src/lib.rs, src/file.rs)"]
    RustFFI["Private Rust FFI & Guarded Memory (src/ffi.rs, src/ffi/dpapi.rs)"]
    CEntry["Native C Gate & Adapters (native/record_entry.c, frame_mac.c, windows_output.c)"]
    AdaABI["Ada C ABI Adapter (ada/record_abi.adb)"]
    SPARK["SPARK Verified Core (ada/records.adb, rspa_format.adb, open_model.ads, byte_strings.adb)"]
    Sodium["Pinned libsodium 1.0.22 (ada/sodium_provider.adb)"]

    CLI --> RustAPI --> RustFFI --> CEntry --> AdaABI --> SPARK --> Sodium
```

| Layer | Files | Responsibility |
| --- | --- | --- |
| **Safe Rust API & CLI** | [`src/lib.rs`](src/lib.rs), [`src/file.rs`](src/file.rs), [`src/bin/rspa-file.rs`](src/bin/rspa-file.rs) | `#![deny(unsafe_code)]` public API (`Sealer`, `Opener`, `Record`, `Plaintext`, `UsageStore`, `key_id`), persistent budget tracking with permanent rollback lockout, and hardened single-file CLI. |
| **Guarded Memory & FFI** | [`src/ffi.rs`](src/ffi.rs), [`src/ffi/dpapi.rs`](src/ffi/dpapi.rs) | `sodium_malloc` guarded pages locked with `sodium_mlock`, excluded from Windows Error Reporting (`WerRegisterExcludedMemoryBlock`), frozen read-only (`sodium_mprotect_readonly`), and wiped before release; DPAPI key envelopes (`RSPKEY01`); hedged nonce derivation. |
| **Native C Runtime & OS Layer** | [`native/record_entry.c`](native/record_entry.c), [`native/frame_mac.c`](native/frame_mac.c), [`native/windows_output.c`](native/windows_output.c) | Startup `BCryptGenRandom` stack-canary seeding (`constructor(101)`), retryable Windows `InitOnceExecuteOnce` init gate (`sodium_init`, version `1.0.22` check, `rspa_nativeinit`), streaming `HMAC-SHA-512-256` with state erasure, and single-call `NtCreateFile` (`OBJ_DONT_REPARSE`, protected NTFS DACLs, `FILE_DELETE_ON_CLOSE`). |
| **Ada C ABI Adapter** | [`ada/record_abi.ads`](ada/record_abi.ads), [`ada/record_abi.adb`](ada/record_abi.adb) | Compile-time layout assertions, `size_t` bounds checking, pairwise buffer-overlap validation, early scratch/destination erasure, and `Abort_Process` exception barrier. |
| **SPARK Verified Core** | [`ada/rspa_format.ads`](ada/rspa_format.ads), [`ada/rspa_format.adb`](ada/rspa_format.adb), [`ada/byte_strings.ads`](ada/byte_strings.ads), [`ada/byte_strings.adb`](ada/byte_strings.adb), [`ada/open_model.ads`](ada/open_model.ads), [`ada/records.ads`](ada/records.ads), [`ada/records.adb`](ada/records.adb) | Length-prefixed `BE32` header construction, proved framing injectivity (`Unique_Frame`), outer-then-inner authentication, controlled plaintext release, suffix preservation, and unconditional scratch erasure. Compiled with `No_Secondary_Stack` ([`ada/runtime.adc`](ada/runtime.adc)) and `-gnato -fstack-protector-strong` ([`ada/rspa.gpr`](ada/rspa.gpr)). |
| **Cryptographic Provider** | [`ada/sodium_provider.ads`](ada/sodium_provider.ads), [`ada/sodium_provider.adb`](ada/sodium_provider.adb) | Thin bindings to stock [libsodium 1.0.22](https://github.com/jedisct1/libsodium/releases/tag/1.0.22-RELEASE) with zero-length pointer guards, `crypto_verify_32`, `sodium_memzero`, and post-AEAD `sodium_stackzero(4096)`. |

---

## Cryptographic Specification (Format `0x03`)

### Primitives & Key Derivation

| Component | Specification |
| --- | --- |
| **Master key** | 32 uniformly random bytes (`crypto_kdf_keygen`), dedicated to format `0x03` and one sending direction |
| **Subkey KDF** | BLAKE2b (`crypto_kdf_derive_from_key`), 8-byte ASCII context `RSPKAE03`: ID `1` = 32-byte encryption key (`enc`), ID `2` = 32-byte outer MAC key (`mac`), ID `3` = 32-byte nonce-hedging key (`nonce_key`) |
| **Public key ID** | BLAKE2b (`crypto_kdf_derive_from_key`), context `RSPKID03`, ID `0`, 16 bytes (counter-store index exposed via `rspa_record::key_id`) |
| **Hedged 24-byte nonce** | `BLAKE2b_192(nonce_key, "RSPNON03" \|\| BE64(slot) \|\| random_24 \|\| BLAKE2b_256(nonce_key, aad) \|\| BLAKE2b_256(nonce_key, plaintext))` where `random_24` comes from `randombytes_buf()` |
| **Framing `F(...)`** | Concatenation of fields each prefixed by its 4-byte unsigned big-endian byte length (`BE32`): `header = F(0x03, nonce, aad)` |
| **Inner AEAD** | `crypto_aead_xchacha20poly1305_ietf_{encrypt,decrypt}` keyed by `enc`, using `header` as AEAD associated data (16-byte Poly1305 tag) |
| **Outer MAC** | Streaming `crypto_auth_hmacsha512256_{init,update,final}` (HMAC-SHA-512 truncated to 32 bytes) keyed by `mac` over `F(header, ciphertext, inner_tag)`, compared with `crypto_verify_32` |
| **Limits** | Plaintext: `0..=65,536` bytes (`64 KiB`) · External AAD: `0..=4,096` bytes (`4 KiB`) · Overhead: `73` bytes · Per-key budget: `2^20` (`1,048,576`) seals |

### Wire Layout

| Byte Offset | Field | Size |
| --- | --- | --- |
| `0` | `version` (`0x03`) | 1 byte |
| `1..25` | `nonce` | 24 bytes |
| `25..25+N` | `ciphertext` | `0..=65,536` bytes |
| `25+N..41+N` | `inner_tag` (Poly1305) | 16 bytes |
| `41+N..73+N` | `outer_tag` (HMAC-SHA-512-256) | 32 bytes |

Total record length is **`73..=65,609` bytes**. External associated data is not carried on the wire; both sender and receiver must provide the exact same bytes.

### Opening Sequence

1. **Preflight (zero plaintext allocation):** Validate `wire.len() in 73..=65,609`, `wire[0] == 0x03`, `aad.len() <= 4,096`, destination capacity, and outer `HMAC-SHA-512-256` (`rspa_check_outer`) before allocating guarded memory.
2. **Guarded workspace allocation:** Allocate a page-locked, WER-excluded buffer (`Locked::zeroed`). Quota failure returns `OpenError::ResourcesUnavailable` rather than `OpenError::InvalidRecord`.
3. **Authenticated decryption & release:** The SPARK routine verifies the outer MAC and runs XChaCha20-Poly1305 decryption into private storage. Only on exact-length inner-tag success is plaintext frozen read-only (`open`) or copied out when `Written > 0` (`open_record`), preserving any trailing destination bytes and erasing scratch on every exit.

---

## Requirements & Building from Source

### Prerequisites

- **OS:** Windows 10 version 1903 or later / Windows 11 on x64 (`x86_64-pc-windows-gnu`), on a local NTFS volume for `rspa-file`
- **Tools:** PowerShell, `rustup`, built-in Windows `tar.exe`, and internet access for the initial pinned toolchain bootstrap

### Build Instructions

Open PowerShell in the directory containing [`Cargo.toml`](Cargo.toml) and run:

```powershell
rustup toolchain install 1.97.1-x86_64-pc-windows-gnu --profile minimal --no-self-update
.\tools\setup.ps1 -BuildOnly
. .\tools\env.ps1
cargo build --release --locked --offline --bin rspa-file
.\target\release\rspa-file.exe --help
```

### Pinned Toolchain & Supply-Chain Verification

[`tools/setup.ps1`](tools/setup.ps1) downloads pinned upstream archives over HTTPS (restricted to `github.com`, `release-assets.githubusercontent.com`, and `objects.githubusercontent.com`), holds each archive read-locked across SHA-256 verification and staged extraction, verifies a whole-tree SHA-256 digest of every extracted file (rejecting reparse points), and caches the result under `%LOCALAPPDATA%\RSPA\toolchains` (override with `-ToolRoot`).

On every build, [`build.rs`](build.rs):
- Verifies exact `rustc` identity (`1.97.1`, `x86_64-pc-windows-gnu`, commit `8bab26f4f68e0e26f0bb7960be334d5b520ea452`) and `-C link-self-contained=yes`.
- Re-verifies the installed `gnat-15.2`, `gprbuild-25`, and `sodium-1.0.22` directory trees (including `gcc.exe`, `gprbuild.exe`, and `sodium.h`).
- Hashes `libsodium.a`, `libgnat.a`, and `libssp.a` in memory via Windows CNG SHA-256 and writes verified private link copies into Cargo's `OUT_DIR`.
- Compiles the static Ada/C library (`rspa_native`) and embeds [`native/rspa-file.manifest`](native/rspa-file.manifest) into `rspa-file.exe`.

| Pinned Native Package | Archive SHA-256 |
| --- | --- |
| `gnat-x86_64-windows64-15.2.0-1.tar.gz` | `346e2e00273fecc03bfa333f8e01131d05c8a87e57d4def2c61ae3018744785b` |
| `gprbuild-x86_64-windows64-25.0.0-1.tar.gz` | `1bcdf5e81854baaa293a0661a56b0d842c94c0d3975d7ab4a025e6939a98316a` |
| `libsodium-1.0.22-mingw.tar.gz` | `1d99e0afaf27bce664249232e9dc628ae6bb7b49f0ab53ad6db372b028a35d9d` |

You can independently verify the upstream `libsodium-1.0.22-mingw.tar.gz` archive against the official [libsodium Minisign key](https://doc.libsodium.org/installation):

```powershell
minisign -Vm libsodium-1.0.22-mingw.tar.gz -P RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
```

---

## Using the `rspa-file` CLI

`rspa-file` encrypts or decrypts a single regular local NTFS file of up to **65,536 bytes** as one format `0x03` record using fixed associated data `rspa/file/v1`. Both output paths must be new.

### Standard Invocation

```powershell
$inputFile = 'C:\path\to\notes.txt'
$encrypted = "$inputFile.rspa"
$key       = Join-Path $env:LOCALAPPDATA 'notes.rspa.key'
$restored  = "$inputFile.restored"

.\target\release\rspa-file.exe encrypt $inputFile $encrypted --key $key
.\target\release\rspa-file.exe decrypt $encrypted $restored --key $key
```

### Keeping the Key Path Out of Process Command Lines (`--key-stdin`)

Use `--key-stdin` in place of `--key PATH` to supply a UTF-8 key file path on standard input:

```powershell
$key | .\target\release\rspa-file.exe encrypt $inputFile $encrypted --key-stdin
$key | .\target\release\rspa-file.exe decrypt $encrypted $restored --key-stdin
```

### Key Files & Recovery Behavior

- **Current-user DPAPI wrapping:** `encrypt` generates a fresh random 32-byte master key and wraps it as `RSPKEY01` followed by a current-user Windows DPAPI blob ([`src/ffi/dpapi.rs`](src/ffi/dpapi.rs)). `decrypt` also accepts legacy raw 32-byte key files.
- **Portability warning:** DPAPI-wrapped recovery keys normally require the **same Windows user credentials and profile/machine** to decrypt. Copying only the `.rspa` and `.rspa.key` files to a different PC or freshly reinstalled OS will not recover the plaintext unless your Windows DPAPI master keys are also backed up/migrated.
- **Publication & authentication order:** `encrypt` writes and flushes both files while deletion is armed, publishes and flushes the key first, then publishes the ciphertext (re-arming key deletion if ciphertext publication fails). `decrypt` authenticates the entire record in memory before creating the restored file.

---

## Using the `rspa-record` Rust Library

```rust
use rspa_record::Sealer;

fn example() -> Result<(), Box<dyn std::error::Error>> {
    let mut sealer = Sealer::generate()?;
    let opener = sealer.opener();

    let record = sealer.seal(b"document/v1", b"hello")?;

    // Owned plaintext API (read-only guarded allocation, erased on Drop)
    let clear = opener.open(b"document/v1", record.as_bytes())?;
    assert_eq!(clear.as_bytes(), b"hello");

    // Caller-buffer API (preserves trailing suffix on success, entire buffer on failure)
    let mut output = [0xa5; 8];
    let written = opener.open_record(b"document/v1", record.as_bytes(), &mut output)?;
    assert_eq!(&output[..written], b"hello");
    assert_eq!(&output[written..], &[0xa5; 3]);
    Ok(())
}
```

### Persistent Keys & `UsageStore`

- **Deriving and registering a key ID:** Call `rspa_record::key_id(&master)` when provisioning a persistent 32-byte master key and register the returned 16-byte `KeyId` in durable storage before first use.
- **Persistent sealing:** Construct a sender with `Sealer::from_persistent_key(&master, store)` where `store` implements [`UsageStore`](src/lib.rs). The store must atomically and durably reserve strictly increasing zero-based slots across all handles and restarts, failing on missing state or suspected rollback (returning `StoreError` or `StoreError::caused_by(err)`).
- **Permanent live lockout:** If a `UsageStore` ever returns a duplicate, decreasing, or exhausted (`>= SEALS_PER_KEY`) slot, `Sealer` permanently disables its budget for that handle.
- **Error types:** `Opener::open` and `Opener::open_record` return `OpenError::InvalidRecord` for malformed, unauthentic, or undersized-destination calls, and `OpenError::ResourcesUnavailable` if OS guarded-memory quotas are exhausted. `Opener` is `Send + Sync`.

---

## Memory, Process & Filesystem Hardening

- **Guarded secret allocations ([`src/ffi.rs`](src/ffi.rs)):** Master keys, derived subkeys, owned plaintexts, and decryption scratch buffers use dedicated `sodium_malloc` pages locked with `sodium_mlock` and registered with `WerRegisterExcludedMemoryBlock`. Immutable keys and opened plaintexts are frozen via `sodium_mprotect_readonly`; `Drop` restores write access, zeroes bytes with `sodium_memzero`, unregisters WER exclusion, and frees the pages.
- **Stack & binary hardening ([`Cargo.toml`](Cargo.toml), [`ada/rspa.gpr`](ada/rspa.gpr), [`native/record_entry.c`](native/record_entry.c)):** Release builds strip symbols, abort on panic, and keep Rust `overflow-checks = true`. Ada and C units compile with `-gnato` and `-fstack-protector-strong`, seeded at startup via `BCryptGenRandom` (failing closed on zero or fallback sentinel canaries). AEAD calls run best-effort `sodium_stackzero(4096)` afterward.
- **CLI & NTFS protections ([`src/file.rs`](src/file.rs), [`native/windows_output.c`](native/windows_output.c), [`src/bin/rspa-file.rs`](src/bin/rspa-file.rs)):** `rspa-file` calls `SetDefaultDllDirectories(0x0800)` (System32) and `SetErrorMode`, embeds an `asInvoker` / `longPathAware` manifest, validates path components before and after resolution (rejecting UNC, mapped drives, `SUBST`, ADS, `..`, and DOS reserved names), opens local `\Device\HarddiskVolume<N>` files via a single `NtCreateFile(..., OBJ_DONT_REPARSE | FILE_OPEN_REPARSE_POINT)`, verifies `GetFileType == FILE_TYPE_DISK` and NTFS `FILE_PERSISTENT_ACLS`, creates private outputs with a verified `SE_DACL_PROTECTED` current-user-only DACL and verified `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`, and arms kernel `FILE_DELETE_ON_CLOSE` until synced publication.

---

## SPARK Contracts & Trust Boundary

This source package ships the complete SPARK Ada specification and implementation in [`ada/`](ada/). The full development repository contains the test suites, verification scripts, and GNATprove reproduction workflow.

Under the documented assumptions, the SPARK contracts in [`ada/records.ads`](ada/records.ads), [`ada/open_model.ads`](ada/open_model.ads), [`ada/rspa_format.ads`](ada/rspa_format.ads), and [`ada/byte_strings.ads`](ada/byte_strings.ads) specify:

- **`Open_Record`:** Rejection sets `Written = 0` and preserves every byte of `Output`; acceptance requires admissibility and both `Frame_Valid` and `AEAD_Valid`, writes the exact modeled plaintext prefix, preserves the trailing `Output` suffix, and erases `Scratch` on every exit.
- **`Open_Private`:** Releases the exact modeled plaintext prefix (preserving any trailing suffix) on success and erases `Work` on failure.
- **`Seal_Record`:** Under `Sealing_Operational` and admissible inputs, produces an authentic format `0x03` record satisfying `Open_Model.Tags_Valid` and `Open_Model.Plain_Byte` while preserving any trailing `Wire` suffix; failure sets `Written = 0` and erases `Wire`.
- **`Byte_Strings` & `RSPA_Format`:** Proves bounds, initialization, overflow-free `BE32` framing, and framing injectivity (`Unique_Frame` / `Unique_Encoded_Frame`).

### Trusted Computing Base (TCB)

SPARK proofs apply to the SPARK-mode Ada units under explicit boundary assumptions:
- **Outside SPARK (`SPARK_Mode => Off`):** [`ada/record_abi.adb`](ada/record_abi.adb), [`ada/sodium_provider.adb`](ada/sodium_provider.adb), [`native/`](native/), and [`src/`](src/).
- **External TCB:** Stock libsodium `1.0.22`, GNAT 15.2.0 / Rust 1.97.1 compilers and runtimes, Windows kernel/NTFS/DPAPI/CSPRNG, and the build host/user account.
- **Execution order:** Source control flow enforces bounds/version checks before provider calls and outer HMAC before inner decryption; GNATprove establishes the I/O functional contracts rather than a temporal call trace.

---

## Security Boundaries & Known Limitations

- **Bespoke format & independent audit status:** Format `0x03` is a custom Encrypt-then-MAC-over-AEAD layout (not interoperable with `age` or raw libsodium AEAD). The 2017 Cryptography Engineering LLC audit covered libsodium `1.0.12` and `1.0.13`; an independent third-party audit of the exact `1.0.22` binary and this two-layer composition remains outstanding.
- **Exact length & 64 KiB cap:** Wire length reveals the exact plaintext byte count (`wire.len() - 73`). Single records authenticate up to 65,536 bytes with no chunk ordering, replay protection, or end-of-stream marker—do not naively concatenate multiple records for larger files without an authenticated stream framing layer. Avoid compressing attacker-controlled input together with secrets.
- **Replay, reflection & rollback:** Use distinct master keys per sending direction (or bind direction/sender in AAD) and track accepted identifiers at the application layer if replay protection is needed. Hedged nonces convert repeated-RNG/rollback on *different* messages away from two-time-pad disclosure, but identical inputs under complete snapshot rollback still yield identical records, and enforcing `SEALS_PER_KEY` requires durable state outside the rollback boundary.
- **Keys & passwords:** Supply uniformly random 32-byte master keys. Derive password-based keys with a memory-hard KDF (e.g., Argon2id) first—especially because `key_id(&master)` is a fast deterministic hash. Both `enc` and `mac` live in the same process until the last related handle drops.
- **Windows runtime limits:** `Locked` allocations consume Windows `VirtualLock` working-set quota and process-global WER exclusion slots (512-entry Windows cap); exhausting either returns `OpenError::ResourcesUnavailable` (or `KeyError`/`SealError::Provider`). Hibernation images (`hiberfil.sys`), full privileged dumps, and software already running under the same Windows user account remain outside process-memory/DPAPI isolation.
- **MinGW x64 binary traits:** The release executable enables ASLR, high-entropy VA, and DEP (`0x0160`), strips symbols, and hardens locally compiled Ada/C units with `-fstack-protector-strong`. Because the pinned `x86_64-pc-windows-gnu` toolchain uses GNU `ld` and the upstream MinGW libsodium archive, Control Flow Guard (`GUARD_CF`), SSP inside `libsodium.a`, and UCRT migration remain open toolchain limitations.
- **Local NTFS disk constraints (`rspa-file`):** Requires local `\Device\HarddiskVolume<N>` NTFS paths on Windows 10 1903+; UNC shares, removable FAT32/exFAT drives, `SUBST` drives, directory junctions/symlinks, and OneDrive cloud placeholders carrying reparse attributes are rejected.

---

## Package Structure

```text
.
├── Cargo.toml                       # Zero-dependency crate manifest (rspa-record + rspa-file)
├── Cargo.lock                       # Lockfile (zero third-party crates)
├── build.rs                         # Rust/toolchain tree checks, CNG archive pinning, GPRbuild & manifest
├── README.md                        # Build, usage, specification, and security documentation
├── LICENSE                          # Apache License 2.0
├── THIRD_PARTY_NOTICES.md           # Attribution for statically linked native libraries
├── .gitattributes                   # Line-ending normalization rules
├── ada/
│   ├── rspa.gpr                     # Static Ada/C library project (rspa_native)
│   ├── runtime.adc                  # pragma Restrictions (No_Secondary_Stack)
│   ├── rspa_format.ad{s,b}          # SPARK format 0x03 constants, layout, and BE32 header framing
│   ├── byte_strings.ad{s,b}         # Ghost byte-string model and proved Unique_Frame injectivity
│   ├── open_model.ads               # Ghost functional model for authenticated record opening
│   ├── records.ad{s,b}              # SPARK Check_Outer, Open_Private, Open_Record, and Seal_Record
│   ├── sodium_provider.ad{s,b}      # libsodium 1.0.22 C bindings, contracts, and stack scrubbing
│   └── record_abi.ad{s,b}           # Ada C ABI adapters, overlap checks, and abort barrier
├── native/
│   ├── record_entry.c               # CNG stack-guard bootstrap and InitOnceExecuteOnce C gate
│   ├── frame_mac.c                  # Streaming HMAC-SHA-512-256 adapter with state erasure
│   ├── windows_output.c             # NtCreateFile (OBJ_DONT_REPARSE), protected DACLs & disposition
│   ├── rspa-file.manifest           # Windows asInvoker + longPathAware application manifest
│   └── rspa-file.rc                 # Win32 resource script embedding the manifest
├── src/
│   ├── lib.rs                       # Safe Rust public API (Sealer, Opener, UsageStore, key_id)
│   ├── ffi.rs                       # Private FFI bridge, guarded Locked/ReadOnly memory, hedged nonces
│   ├── ffi/dpapi.rs                 # Current-user Windows DPAPI recovery key envelopes (RSPKEY01)
│   ├── file.rs                      # Single-file encryption/decryption wrapper (rspa/file/v1)
│   └── bin/rspa-file.rs             # Hardened CLI entry point (--key / --key-stdin)
├── tools/
│   ├── setup.ps1                    # HTTPS-gated, SHA-256 & tree-verified toolchain installer
│   └── env.ps1                      # Shell environment setup for Cargo and native tools
└── licenses/
    ├── libsodium-ISC.txt            # libsodium ISC copyright & permission notice
    ├── GPL-3.0.txt                  # GNU GPL v3 (for statically linked libgnat / libssp)
    └── GCC-exception-3.1.txt        # GCC Runtime Library Exception 3.1
```

---

## License & Third-Party Notices

R.S.P.A is licensed under the **[Apache License, Version 2.0](LICENSE)**.

Compiled binaries statically link **libsodium 1.0.22** (ISC License) and the **GCC 15.2.0 GNAT / SSP runtimes** (GPL-3.0 with GCC Runtime Library Exception 3.1). Full notices and license texts are included in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and [`licenses/`](licenses/).
