
# WILL UPDATE CONSIDER CURRENT README AS DEPRECATED




 R.S.P.A — Rust / SPARK Authenticated Records

A standalone Windows x64 authenticated record library and file encryption CLI implementing **[format `0x03`](rust-spark-aead-design.md)**.

`rspa-record` combines Safe Rust for key ownership and bounded buffers, SPARK Ada for record framing, validation and plaintext release, and pinned libsodium 1.0.22 for its cryptographic primitives. The shipping crate has **zero third-party Cargo dependencies**. A separate test package uses RustCrypto as an independent reference implementation.

**Status:** Research prototype (Windows `x86_64-pc-windows-gnullvm`) · **Format:** `0x03` (`XChaCha20-Poly1305` + outer `HMAC-SHA-512-256`) · **SPARK proofs:** see the release verification receipt · **License:** [Apache-2.0](LICENSE)

The security triage documents the 25 reported items, the changes made, and the limits of the verification evidence. [Read the remediation report](docs/triage-remediation.md)

> **Warning — No Official Professional Security Audit (Use at Your Own Risk)**
>
> No official independent or professional security audit has been performed on **R.S.P.A** (its format `0x03` composition, Rust/SPARK/C implementation, or CLI). While all cryptographic primitives come from stock `libsodium` (whose core constructions were audited in 1.0.12/1.0.13, with 1.0.22 pinned here), this project itself is unaudited. Use at your own risk, and do not rely on it for critical or irreversible data without independent verification and separate backups.

---

## Contents

- [Overview & Evidence Standard](#overview--evidence-standard)
- [Architecture](#architecture)
- [Cryptographic Design (Format 0x03)](#cryptographic-design-format-0x03)
- [Quick Start & Toolchain Setup](#quick-start--toolchain-setup)
- [Using the Rust API](#using-the-rust-api)
- [Using the File CLI (`rspa-file`)](#using-the-file-cli-rspa-file)
- [Formal Verification & Proof Scope](#formal-verification--proof-scope)
- [Testing & Timing Diagnostics](#testing--timing-diagnostics)
- [Security Considerations & Known Limitations](#security-considerations--known-limitations)
- [Development roadmap](#development-roadmap)
  - [Remaining roadmap by tier](#remaining-roadmap-by-tier)
- [Repository Structure](#repository-structure)
- [License](#license)

---

## Overview & Evidence Standard

The supplied AI review describes an earlier build. The current dispositions identify the changes, verification commands and remaining limits for each severity. [High findings](docs/high-findings.md) · [Medium findings](docs/medium-findings.md) · [Low findings](docs/low-findings.md)

The core design goal of R.S.P.A is a **formally verified plaintext-release boundary**: caller-visible output is written **only after** both an outer `HMAC-SHA-512-256` and an inner `XChaCha20-Poly1305` tag succeed, every failure leaves the caller's entire destination buffer intact, and the decryption scratch buffer is erased on all exits.

To keep claims concrete and auditable, this repository uses the following definitions:

| Claim | Evidence required for this prototype |
| --- | --- |
| **Built** | A clean checkout compiles Rust and Ada, statically links the pinned libsodium archive and GNAT runtime, and runs an external Rust test that opens the known record through the public API. |
| **Works** | The implementation matches published XChaCha20-Poly1305 and RFC 4231 HMAC vectors plus complete record fixtures byte for byte. Public calls recover plaintext at the size limits and reject wrong keys, headers, ciphertexts, tags, and truncations while preserving the entire initialized destination. |
| **Proven** | GNATprove discharges every relevant obligation for its SPARK contract, for all inputs satisfying the preconditions, under the explicit [boundary assumptions](#boundary-assumptions) below. |

---

## Architecture

```mermaid
flowchart LR
    App["Caller / rspa-file CLI"]
    RustAPI["Safe Rust API (src/lib.rs, src/file.rs)"]
    RustFFI["Private Rust FFI (src/ffi.rs)"]
    Init["Native initialization (native/record_entry.c)"]
    AdaABI["Ada C ABI Adapter (ada/record_abi.adb)"]
    SPARK["SPARK Verified Core (ada/records.adb, ada/rspa_format.adb)"]
    Provider["libsodium 1.0.22 (ada/sodium_provider.adb)"]

    App --> RustAPI --> RustFFI --> Init --> AdaABI --> SPARK --> Provider
```

| Layer | Files | Responsibility |
| --- | --- | --- |
| **Safe Rust API** | [`src/lib.rs`](src/lib.rs), [`src/file.rs`](src/file.rs), [`src/bin/rspa-file.rs`](src/bin/rspa-file.rs) | `#![deny(unsafe_code)]` public API (`Sealer`, `Opener`, `Record`, `Plaintext`, `UsageStore`), guarded, page-locked keys (`Secret`), seal-budget tracking, and single-file CLI. |
| **FFI & C ABI Boundary** | [`src/ffi.rs`](src/ffi.rs), [`native/record_entry.c`](native/record_entry.c), [`ada/record_abi.ads`](ada/record_abi.ads), [`ada/record_abi.adb`](ada/record_abi.adb) | Process-once initialization (`rspa_nativeinit`, `sodium_init`, version pin), release-mode scratch/output disjointness check, scalar/null validation, and abort-on-exception barrier. |
| **SPARK Verified Core** | [`ada/rspa_format.ads`](ada/rspa_format.ads), [`ada/rspa_format.adb`](ada/rspa_format.adb), [`ada/records.ads`](ada/records.ads), [`ada/records.adb`](ada/records.adb), [`ada/open_model.ads`](ada/open_model.ads) | Injectively length-prefixed framing (`Header`, `MAC_Input`), record layout checks, outer-then-inner verification order, controlled copy into destination, and scratch erasure for the caller-buffer API. Owned opens release their private allocation on success. Compiled with `No_Secondary_Stack` ([`ada/runtime.adc`](ada/runtime.adc)). |
| **Cryptographic provider** | [Ada provider](ada/sodium_provider.adb), [C layout checks](native/frame_mac.c) | Ada calls the streaming HMAC API directly. The C compiler checks the state size and alignment and the key and tag sizes against the pinned libsodium headers. |

The C entry points initialize libsodium and the Ada runtime before the first record operation. Ada feeds each framed field to libsodium in order. The outer verifier can authenticate a record without assembling a second copy of the header or ciphertext. A Windows helper creates private files with the required permissions at creation. [Runtime entry points](native/record_entry.c) · [Provider and proof boundary](docs/formal-assurance.md#record-opening) · [Windows file operations](native/windows_output.c)

---

## Cryptographic Design (Format `0x03`)

Full rationale and design specifications for formats `0x01` (research PSIV), `0x02` (counter IETF ChaCha20-Poly1305), and `0x03` (implemented here) are documented in [`rust-spark-aead-design.md`](rust-spark-aead-design.md).

### Primitives & Parameters

| Parameter | Specification |
| --- | --- |
| **Format version** | `0x03` (1 byte) |
| **Master key** | 32 uniformly random bytes (`crypto_kdf_keygen`), dedicated to format `0x03` and one sending direction |
| **Subkey derivation** | `crypto_kdf_derive_from_key` (BLAKE2b) with 8-byte ASCII context `RSPKAE03`: ID `1` = 32-byte encryption key, ID `2` = 32-byte outer MAC key, ID `3` = sender-only nonce key |
| **Nonce** | 24 public bytes derived from a fresh random draw, a reserved slot, AAD and plaintext using the separate nonce key |
| **Inner AEAD** | `crypto_aead_xchacha20poly1305_ietf_{encrypt,decrypt}` with `header` as AEAD associated data (16-byte Poly1305 tag) |
| **Outer MAC** | `crypto_auth_hmacsha512256_{init,update,final}` (HMAC-SHA-512 truncated to 32 bytes) over `F(header, ciphertext, inner_tag)` |
| **Framing function `F(...)`** | Concatenation of each field prefixed by its 4-byte unsigned big-endian byte length (`BE32`): `header = F(0x03, nonce, aad)` |
| **Limits** | Plaintext: `0..=65,536` bytes (`64 KiB`) · External AAD: `0..=4,096` bytes (`4 KiB`) · Overhead: `73` bytes · Seal budget: `2^20` (`1,048,576`) seals per key |

### Wire Layout

| Offset | Field | Size |
| --- | --- | --- |
| `0` | `version` (`0x03`) | 1 byte |
| `1..25` | `nonce` | 24 bytes |
| `25..25+N` | `ciphertext` | `0..=65,536` bytes |
| `25+N..41+N` | `inner_tag` (Poly1305) | 16 bytes |
| `41+N..73+N` | `outer_tag` (HMAC-SHA-512-256) | 32 bytes |

Total record size is **`73..=65,609` bytes**. External associated data is not transmitted in the record; both sender and receiver must supply the same bytes.

### Record Opening Order

1. Check AAD length (`<= 4,096`) and record length (`73..=65,609`) before reading the version byte.
2. Check version (`0x03`) and buffer capacities (`scratch`, `output`) before running any cryptographic primitive.
3. Stream the three BE32-prefixed fields into HMAC and compare all 32 bytes with `crypto_verify_32`. Wipe the expected tag and the streaming state.
4. Allocate one private plaintext buffer only after this check succeeds. The SPARK routine repeats the outer check and requires AEAD success with the exact byte count. An owned open transfers this allocation to the caller. A caller-buffer open copies the authenticated prefix and erases its workspace.

---

## Quick Start & Toolchain Setup

### Prerequisites

- Windows 10 version 1703 or later on x64 (`x86_64-pc-windows-gnullvm`). The CLI requires local NTFS for its output files.
- PowerShell, `rustup`, and Windows `tar.exe`

### Bootstrap & Verify

Setup pins the GNAT tools, LLVM-MinGW UCRT compiler, upstream libsodium archive and source signature. It verifies extracted trees and builds the static provider from source with stack protection and CFG. The cache defaults to `%LOCALAPPDATA%\RSPA\toolchains` and supports `-ToolRoot`. [Setup script](tools/setup.ps1) · [Release evidence](docs/windows-hardening.md)

- **Rust:** `1.97.1-x86_64-pc-windows-gnullvm`
- **GNAT:** `15.2.0-1` · **GPRbuild:** `25.0.0-1` · **GNATprove:** `15.1.0-1` (FSF 15.0)
- **libsodium** 1.0.22, built from its signed source release with LLVM-MinGW 20261202

```powershell
rustup toolchain install 1.97.1-x86_64-pc-windows-gnullvm --profile minimal --no-self-update
.\tools\setup.ps1
.\tools\verify.ps1
```

### Supply-Chain Pinning

- Cargo hashes the source-built libsodium and GNAT archives before copying them to private link names. The setup verifier checks the compiler and support libraries. The build account, Rust installation and OS are trusted. [Build script](build.rs)
- The [native entry point](native/record_entry.c) verifies `sodium_version_string() == "1.0.22"` during process-once initialization.
- [`Cargo.toml`](Cargo.toml) and [`Cargo.lock`](Cargo.lock) declare **zero third-party Cargo crates**.

---

## Using the Rust API

```rust
use rspa_record::Sealer;

fn example() -> Result<(), Box<dyn std::error::Error>> {
    let mut sealer = Sealer::generate()?;
    let opener = sealer.opener();

    let record = sealer.seal(b"document/v1", b"hello")?;

    // Owned plaintext API (erased on Drop)
    let clear = opener.open(b"document/v1", record.as_bytes())?;
    assert_eq!(clear.as_bytes(), b"hello");

    // Caller-buffer API (preserves suffix on success, preserves entire buffer on failure)
    let mut output = [0xa5; 8];
    let written = opener.open_record(b"document/v1", record.as_bytes(), &mut output)?;
    assert_eq!(&output[..written], b"hello");
    assert_eq!(&output[written..], &[0xa5; 3]);
    Ok(())
}
```

### Key Lifecycle & Persistent Usage

- **Ephemeral session sender:** `Sealer::generate()` draws a fresh 32-byte master key, derives the subkeys into guarded, page-locked storage, erases the master key, and enforces an in-memory budget of up to `2^20` (`SEALS_PER_KEY`) seals.
- **Receiver:** `Opener::from_key(&master)` imports an existing 32-byte master key. `Opener` is `Send + Sync` and supports concurrent `open` / `open_record` calls.
- **Persistent sender.** At provisioning, register the public 16-byte index returned by `key_id(&master)` in the durable store. It uses context `RSPKID03` and ID 0. Only uniformly random master keys are supported. Persist each increasing reservation across all senders before returning it. A repeated, decreasing or exhausted slot permanently disables that handle. An unavailable store with an underlying cause produces `SealError::Store`. Rollback across handles or restarts requires independent durable state. After a known rollback, provision a fresh key from independent entropy.
- **Open errors.** Both open methods return `OpenError::InvalidRecord` for authentication, framing or capacity errors, and `OpenError::ResourcesUnavailable` when guarded storage is unavailable. A caller buffer is preserved for either error. Size it by checking the wire length against `OVERHEAD..=MAX_RECORD`, then subtracting `OVERHEAD`. Caller-owned raw keys require their own erasure.

---

### Authenticated streams and padding

Use `stream::StreamSender::new(&mut sealer, direction, context)` for a sequence of records. Each `chunk` authenticates up to 65,531 user bytes. Choose `Padding::To(4096)` to carry up to 4,091 bytes in a constant-size encrypted payload, or `Padding::None` for exact-size encoding. Send the required last record using `finish`, including for an empty stream.

Initialize `StreamReceiver` with the expected stream ID from the application session, direction and context. Pass each complete record to `open_chunk`, then call `finish` at physical EOF. Stage irreversible actions until that last call succeeds. A receiver authenticates each chunk as it arrives and detects truncation at EOF. The caller transports complete record boundaries. [Stream specification](rust-spark-aead-design.md#ordered-stream-profile)

## Using the File CLI (`rspa-file`)

For `inspect`, custom `--aad`, binary stdin/stdout and directory archives, see the commands and release rules in the [Windows CLI workflow guide](docs/cli-workflows.md).

The [file and key format specification](docs/spec-v2.md) defines the wire bytes, completion checks, recovery modes and publication boundary. The [public test vectors](docs/test-vectors-v2.md) include whole backups and a portable key envelope.

To encrypt for several recipients, pad a file, or sign an archive and extract a byte range, follow the [file profile CLI guide](docs/pillar-cli.md). All three workflows use the same `rspa-file.exe`.

For passphrase rotation, a TPM-backed Windows key, printable recovery keys or a 3-of-5 recovery set, start with the [key custody and recovery guide](docs/key-custody.md).

Whole-file restore writes to an exclusive delete-on-close file. After authenticating the final chunk, it checks physical EOF and flushes the staged bytes. Only then can the CLI publish the file. The pending name can be visible in a directory listing. A Windows process-exit test covers cleanup after a partial write. [Publication states and threat model](docs/spec-v2.md#6-output-state-and-evidence)

`rspa-file encrypt` writes one `RSPAFS01` stream per regular file. With a fresh file key, 2²⁰ frames × 65,531 user bytes gives a maximum of **64 GiB minus 5 MiB**. Padding or smaller chunks reduce usable capacity. Both `verify` and `decrypt` also read legacy single-record backups authenticated with `rspa/file/v1`.

```powershell
. .\tools\env.ps1
cargo build --release --locked --offline --bin rspa-file

$file = 'C:\path\to\notes.txt'
$key  = Join-Path $env:LOCALAPPDATA 'notes.rspa.key'

.\target\release\rspa-file.exe encrypt $file "$file.rspa" --key $key
.\target\release\rspa-file.exe verify "$file.rspa" --key $key
.\target\release\rspa-file.exe decrypt "$file.rspa" "$file.restored" --key $key
```

- **Windows recovery (default).** New keys use a current-user Windows DPAPI envelope and a protected user-only DACL. Restoring on a replacement machine ordinarily requires the original DPAPI credentials and master keys. Software already running as the user can call DPAPI. Add `--legacy-raw-key` to read an earlier 32-byte raw key.
- **Portable recovery.** Append `--passphrase-stdin` to `encrypt`, `verify` or `decrypt` when using a portable key file. Supply the passphrase through redirected standard input, for example from a password manager that writes the secret to a pipe. The portable envelope uses Argon2id and can travel with the backup. Protect the passphrase independently. To add portable recovery to an existing DPAPI backup, use `rspa-file rewrap-key OLD_KEY NEW_KEY --passphrase-stdin`. This writes a new key file for the existing ciphertext. Anyone retaining the old key and its unlock credentials can still open that backup.
- **Output publication.** Both new files start with deletion armed. Each must be on a local NTFS volume. The CLI flushes both files before publication, publishes and flushes the key, then publishes and flushes the ciphertext. If key flushing or ciphertext publication fails, it attempts to re-arm key deletion and reports cleanup failures. A power loss between publications can leave a key alone. A failure of the final ciphertext flush leaves the published pair with uncertain durability.
- **Paths.** Supply ordinary local disk files. Both supplied and absolute paths must pass validation. UNC, redirected drive aliases, alternate streams, and reparse points (including junctions and cloud placeholders) are rejected. The CLI pins the local NTFS volume root and opens the file relative to that handle with reparse traversal disabled. The CLI checks the returned disk-file handle and performs all subsequent operations on that handle.

---

## Formal Verification & Proof Scope

The SPARK contracts in [`ada/records.ads`](ada/records.ads), [`ada/open_model.ads`](ada/open_model.ads), and [`ada/rspa_format.ads`](ada/rspa_format.ads) establish the following properties for `Records.Open_Record` (given one-based wire, scratch, and destination arrays):

- Acceptance requires an admissible version, record length and workspace capacity. Per-call ghost state ties the actual outer verification result to the inner decryption precondition for those captured inputs. [Ordering contract](docs/formal-assurance.md#record-opening)
- **Rejection:** Sets `Written = 0` and guarantees `Output = Output'Old` across the entire destination slice.
- **Acceptance:** Requires an admissible record and both provider predicates (`Frame_Valid` and `AEAD_Valid`) on the framed fields, writes the exact modeled plaintext prefix (`Open_Model.Plain_Byte`), sets `Written = Wire'Length - Overhead`, and preserves every trailing byte in `Output`.
- **Workspace hygiene:** Erases the entire `Scratch` buffer to zero on every exit path, even though `Sodium_Provider.Decrypt` is modeled as permitted to overwrite `Scratch` arbitrarily on failure.
- **Framing & arithmetic:** Proves the SPARK bounds, initialization and arithmetic checks for header construction and layout. The C adapter streams the actual MAC fields. Its order and lengths are checked against independent record fixtures.

Under the documented assumptions, GNATprove verified that failed decryption leaves the caller’s output unchanged. The ghost byte-string model represents each byte sequence independently of its Ada array bounds. Its leading digit preserves leading zero bytes. A proved lemma transfers provider facts between equal slices of the finished record. [Byte-string model](ada/byte_strings.adb)

For an operational provider and admissible buffers, the seal contract requires success. The trusted provider models encryption and signing availability through `Sealing_Operational`. A successful seal authenticates the exact message and preserves the wire suffix. Failure zeroes the count and the whole SPARK wire buffer. A successful private open preserves its workspace suffix, and a rejected private open erases its workspace.

### Boundary Assumptions

GNATprove establishes the SPARK contracts under three explicit trusted-computing-base (TCB) assumptions (see [AdaCore's guidance on proof assumptions](https://docs.adacore.com/spark2014-docs/html/ug/en/source/how_to_use_gnatprove_in_a_team.html)):

1. **Rust FFI ([`src/ffi.rs`](src/ffi.rs)):** Passes live, accurately sized buffers, initialized destinations, and an independent `written` slot. Safe borrows exclude mutable aliases, and a release-enabled `assert!(disjoint(&scratch, output))` checks scratch/output separation. Rust clamps the destination capacity passed to Ada at `65,536` bytes.
2. **Ada C ABI adapter ([`ada/record_abi.adb`](ada/record_abi.adb)):** Checks lengths, nulls and relevant range overlaps before using the buffers. The public native entry gate initializes libsodium and the Ada runtime first. It caps the used output span, clears a safely identifiable scratch buffer on early rejection and aborts on unexpected exceptions. Direct callers must use the guarded entries and provide accurate live extents, alignment and exclusive access to writable regions. An overlapping count slot or unsafe scratch descriptor is left untouched. The exported symbols are private implementation interfaces.
3. **Provider contracts ([`ada/sodium_provider.ads`](ada/sodium_provider.ads), [`ada/sodium_provider.adb`](ada/sodium_provider.adb)):** Imported libsodium calls are trusted to honor buffer extents with no other caller-visible writes, return `0` iff the respective full tag is valid, write authentic plaintext on AEAD success, and zero the requested range in `sodium_memzero`. The streaming HMAC adapter must feed the specified length-prefixed transcript. A successful seal with the expected count must produce an AEAD-valid encoding of the input, and a successful signing call must produce a valid MAC. These foreign-code contracts, the Rust code, pointer overlays, compilers and runtime are assumptions of the proof.

---

## Testing & Timing Diagnostics

Run `.\tools\verify.ps1 -ProofMutations` for the full gate, including 15 isolated GNATprove mutation cases. This option needs Python 3 on the command path or a `-Python` executable path. The first CryptoVerif run downloads its pinned distribution. Subsequent runs can use the local cache.

1. **Rust Debug & Release tests** (`cargo test --offline --locked` and `--release`):
   - **Internal unit tests** ([`src/ffi/tests.rs`](src/ffi/tests.rs)): Byte-for-byte reproduction of the 78-byte design fixture, an independent 257-byte-AAD binary record vector (cross-checked against RustCrypto `chacha20poly1305` 0.10.1 and Python `hashlib.blake2b` / HMAC-SHA-512), BLAKE2b KDF domain separation (`RSPKAE03` vs `RSPKAE02`, IDs 1 & 2), private ABI byte preservation and scratch erasure, null zero-length views and `usize::MAX` descriptor rejection, range disjointness, and session budget exhaustion.
   - **Public API integration tests** ([`tests/public_api.rs`](tests/public_api.rs)): Known fixture opening, bad outer tag, **valid outer HMAC + corrupted inner tag**, wrong key/AAD, every individual wire byte flipped, every truncation + extra byte, empty/1-byte/64 KiB payloads × empty/4 KiB AAD round-trips, oversized inputs and short output buffers, fresh nonce generation and multithreaded `Opener` calls, and persistent-store bounds, monotonicity and key IDs.
   - **CLI integration tests** ([`tests/file_cli.rs`](tests/file_cli.rs)): Empty and 64 KiB binary cross-process round-trips, wrong-key and tampered-record rejection without creating output, size limits, non-overwrite, actual on-disk ACLs, alternate streams, junctions and exact key length.
2. **Ada provider vector tests** ([`tests/ada/provider_vectors.adb`](tests/ada/provider_vectors.adb)):
   - Published [XChaCha20-Poly1305 draft Appendix A.3.1](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#appendix-A.3.1) encrypt/decrypt/reject, [RFC 4231 cases 1, 6 and 7](https://www.rfc-editor.org/rfc/rfc4231#section-4) HMAC-SHA-512 truncated to 32 bytes, and the inconsistent record confirming outer `Verify = 0` paired with inner `Decrypt = -1`.
3. **GNATprove formal analysis** (`gnatprove -P ada/rspa.gpr -U --mode=all --level=2 --timeout=30 --checks-as-errors=on --warnings=error --proof-warnings=on --assumptions --report=fail -j4`):
   - Each run uses a fresh directory under `target/proof/`. The script prints the proof report and its matching verification.json receipt with source, tool, executable and report digests. Consult the receipt for the source version under review.

4. **Computational reductions.** CryptoVerif checks IND-CCA, INT-CTXT and CMT-4 games for the current raw record construction under the documented component assumptions. [Games and bounds](docs/formal-assurance.md#computational-reductions)

### Timing Diagnostic

The timing diagnostic compares outer-tag byte 0 with 15, 16 and 31, and inner-tag byte 0 with 7, 8 and 15. Each comparison uses 20,000 randomized pairs through the native ABI, 16 opens per batch, and the same preallocated buffers. It reports the mean difference per open, median, approximate per-comparison 95% interval and estimated effect detectable at 80% power. The interval uses 100 adjacent block means. OS scheduling, processor dispatch, block dependence and multiple comparisons limit interpretation. [Benchmark source](benches/tag_positions.rs)

To reproduce:

```powershell
. .\tools\env.ps1
cargo bench --locked --offline --bench tag_positions
```

---

## Security Considerations & Known Limitations

- **Recovery and compromise.** Anyone who obtains the file master key can decrypt and forge every chunk for that key, including old backups. Compromise of a portable passphrase plus its envelope or of the DPAPI unlock credentials plus their envelope exposes the enclosed master. Files sealed with independently generated masters remain protected if their keys and recovery credentials stay secret. The per-key seal limit controls key usage. Static recovery credentials provide no forward secrecy.
- **Composition and independent review.** CryptoVerif checked three single-record security games for Format `0x03` under the stated primitive and framing assumptions. The published independent assessment covered libsodium `1.0.12` and `1.0.13`. The linked `1.0.22` build, model-to-code correspondence and complete R.S.P.A release still await independent review. [Games and assumptions](docs/formal-assurance.md#computational-reductions) · [libsodium assessment](https://www.privateinternetaccess.com/blog/wp-content/uploads/2017/08/libsodium.pdf)
- **Snapshot rollback.** The sender derives each nonce from fresh randomness, the reserved slot, the header input and the plaintext. Distinct messages now have distinct nonce-derivation inputs even if both the RNG and counter repeat. A complete snapshot replay with identical inputs can reproduce the entire record and reveal equality. After a known rollback, rotate the master using independent entropy. This prototype has no formal cryptographic misuse-resistance bound.
- **Replay and direction.** Independent records support local storage and can be opened repeatedly. The Rust stream layer authenticates the expected direction, stream ID, ordinal, previous outer tag and final-record flag. Whole-stream replay across receivers requires an expected ID or durable replay registry. Use separate master keys in each direction.
- **Timing.** The diagnostic measures six positional contrasts on the current CPU and provider. Whole-program constant-time behavior remains unverified.
- **Length and compression.** Raw records expose the exact plaintext length. The stream layer offers fixed-size payload padding and authenticated chunk order and termination. An observer still sees the chosen bucket sizes, record count and timing. Keep attacker-controlled input and secrets out of the same compression context when length is visible.
- **Key material.** Pass uniformly random 32-byte keys. Passwords require a separate password KDF such as Argon2id. Encryption and MAC keys share a process and remain live while any associated sealer or opener exists.
- **Memory.** Owned keys, plaintext and scratch occupy individually protected page runs in shared WER-excluded slabs. Active pages require a successful lock and the allocator wipes them before reuse. A working-set quota can cause a recoverable error. [Memory design and measurements](docs/windows-hardening.md#protected-memory)
- **Per-record memory.** The outer check streams header fields into HMAC. Static stack measurements were 192 bytes for `Records.Check_Outer` and 640 bytes for `Sign_Frame`. The inner AEAD still consumes contiguous AAD. Invalid outer tags trigger zero plaintext allocations. [Stack evidence](docs/formal-assurance.md)
- **Windows release binary.** The x64 UCRT build has high-entropy ASLR, DEP, CFG with a populated function table and System32-only dependent loads before startup. GCC-built Ada has stack protection. Its compiler lacks indirect-call CFG instrumentation. [Binary inspection and scope](docs/windows-hardening.md#release-binary)
- **Review status.** The design has no independently established CMT-4 commitment bound or independent third-party security assessment of this release. Test vectors establish interoperability with the specified bytes, and GNATprove covers the stated SPARK contracts. The earlier AI-generated findings are preserved in [the review input](SECURITY_AUDIT.md).

---

## Development roadmap

These 48 items track the development plan. The SPARK contracts cover the record engine and RSPSTR01 state transitions. Rust typestate and Windows integration tests cover whole-file completion and publication. [Proof scope](docs/formal-assurance.md) · [Publication evidence](docs/spec-v2.md#6-output-state-and-evidence)

The [Tier 1–3 verification report](docs/tiers-1-3-verification.md) covers streaming file encryption (1.1), backup verification (6.1), portable recovery (2.1), and the evidence for whole-file restore. Pillar 3 adds provider call-order and stream-state proofs. The [Windows Tiers A–E report](docs/windows-tiers-a-e.md) records the CLI, bindings, test campaigns, release artifacts and performance decisions for the local candidate.

### Remaining roadmap by tier

This was the plan for the 18 items remaining after Pillars 1–4. The original IDs and tier order are retained for reference. The Windows CLI, bindings, validation and release results appear in the pillar tables below. Tier E is optional. The cross-platform port and the external audit have their own schedules.

| Tier | Roadmap IDs in order | Planned work |
| --- | --- | --- |
| A · Windows CLI and workflows | 6.2, 6.3, 6.4, 6.5 | Label `inspect` output as unauthenticated. Add `--aad`, then stdin/stdout pipelines with explicit whole-file and per-chunk release rules. Add deterministic directory archives with a bounded extractor and safe path handling. |
| B · Modularity and public C ABI | 5.3, 5.2 | Separate optional layers behind Cargo features and evaluate `no_std`. Then define `include/rspa.h` and test the versioned ABI through Python, C#, Go and C++ bindings. |
| C · Adversarial and side-channel testing | 7.1, 7.2, 7.3, 7.4 | Target 100 million differential fuzz inputs against an independent oracle. Exercise the FFI with ASan/UBSan, scan test-process dumps for synthetic markers, and pair serialized cycle timing with taint analysis. Test 64 small-stack workers, disk-full failures and counter interruption or rollback. |
| D · Supply chain and reproducible releases | 8.1, 8.2, 8.3 | Use the release link map to review reachable libsodium changes from 1.0.13 to 1.0.22. Compare path-remapped, timestamp-controlled builds before signing the release. Pin Rust in `rust-toolchain.toml`, isolate native object directories and clean build-owned staging. |
| E · Optional performance work | 9.1, 9.2, 9.3 | Re-prove defined output and failure behavior before removing the `Combined` pre-clear. Evaluate reusable locked scratch with disjointness and erasure checks, then parallel encryption of independent `RSPASK01` blocks. Retain changes that preserve the contracts and show a measured benefit. |
| F · Linux and macOS port | 5.1 | Start from the formats, CLI, ABI and tests frozen after A–D. Qualify path resolution, atomic publication, syncing, locked memory, dump handling, key storage, CI and signing on each OS. |
| G · Independent human audit | 8.4 | Agree on scope, budget and a review window with external auditors. Freeze the candidate revision and binaries, then track findings, fixes and retests against that candidate. |

For Tier A, a consumer of chunk-mode stdout can receive an authenticated prefix before a later failure. Whole-file mode must withhold the first plaintext byte until final authentication and physical EOF. For Tier F, Linux qualification includes `openat2` path restrictions and `O_TMPFILE`/`linkat` publication on supported filesystems. macOS needs its own publication and durability tests, including `F_FULLFSYNC`, and a Keychain recovery path.

### 1. Cryptographic format and protocol

The [CLI guide](docs/pillar-cli.md) includes commands for epoch backups, recipient recovery, signed archives and range extraction. Each new file format uses the existing Format `0x03` record. The independent cipher evaluations have their own test and benchmark programs.

| ID | Feature | Implementation and evidence |
| --- | --- | --- |
| 1.1 | Streaming files | `encrypt` writes `RSPAFS01`. A fresh key holds at most 2²⁰ × 65,531 bytes, or **64 GiB minus 5 MiB**. `verify` and `decrypt` require a final chunk and physical EOF. [File specification](docs/spec-v2.md) |
| 1.2 | Epoch rekeying | `encrypt-epoch` derives new subkeys every 1,024 records. Tests cover the transition, the maximum epoch number, and rejection when the final epoch is missing. A retained file master exposes all its epochs. [Epoch specification](docs/epoch-stream.md) |
| 1.3 | X-Wing recipients | `keygen-xwing` creates a public recipient file and a DPAPI-protected private identity. `--recipient` wraps the file master using the pinned provider's hybrid KEM. [Recipient format and key assumptions](docs/slots.md) |
| 1.4 | Multiple recovery slots | `encrypt-slots` wraps one master for up to 16 X-Wing, Argon2id, DPAPI or TPM entries. The selected credential authenticates the slot table. An independent fixture opens through the Rust reader. [Recipient format](docs/slots.md) |
| 1.5 | Nonce-misuse resistance | AES-256-GCM-SIV matched three RFC 8452 vectors and rejected changes to the key, nonce, AAD, ciphertext and tag. Adoption as a new suite awaits provider selection and independent review. [Evaluation](docs/cipher-evaluation.md) |
| 1.6 | Length padding | `encrypt-epoch --bucket` fills each encrypted payload to a chosen power of two between 256 and 65,536 bytes. The authenticated inner length recovers the original bytes. The bucket and chunk count remain visible. [Padding rules](docs/epoch-stream.md) |
| 1.7 | Seekable files | `encrypt-seek` writes independently authenticated blocks and an authenticated digest index. `extract` verifies the index and all touched blocks before publishing the selected range. [Seekable format](docs/seek.md) |
| 1.8 | Sender signatures | `--sign` authenticates the archive index with Ed25519. `verify-signature` checks the signature and every ciphertext block using a separately trusted public key. [Signature transcript](docs/seek.md) |
| 1.9 | AEGIS-256 benchmark | The pinned Windows provider selected software AEGIS on the tested host. The four-size benchmark records seal and open throughput and the observed dispatch. [Measurements](docs/cipher-evaluation.md) |
| 1.10 | Interactive transport | The separate Go experiment contains a mutually pinned Noise KK handshake and directional transport. Network integration is deferred pending independent review. [Standalone project](experiments/noise/README.md) |
| 1.11 | Single-pass nonce derivation | The writer uses keyed BLAKE2b over five length-prefixed fields in the `RSPNON04` domain. Independent fixtures cover the new writer and historical records. [Wire specification](docs/spec-v2.md) · [Known answers](docs/test-vectors-v2.md) |

The December 4, 2026 Windows run passed 67 Cargo tests in debug and 67 in release. The release CLI restored 67,103,781 bytes across two epochs byte for byte. Removing the final epoch caused both verification and restore to reject the file, with no published plaintext. Tests exercised rollover and checked the multi-terabyte size arithmetic. The largest measured round trip in this run was about 64 MiB.

For the Pillar 1 build, GNATprove reported 558 record-core checks, with 0 justified, 0 unproved and 0 `pragma Assume` statements. Its executable had SHA-256 `366034517B608949D28FE3A4F01CD2070913358FA9E4AF23910E1AFB802590B3` and its local receipt is `target/proof/8f43b8a499ce4709be3bad9d74e09264/verification.json`. Run `tools/verify.ps1` to produce a fresh receipt.

### 2. Key management and recovery

| ID | Recovery feature | Implementation and evidence |
| --- | --- | --- |
| 2.1 | Portable passphrase recovery | New `RSPKEY02` envelopes use Argon2id with a 256 MiB memory limit. Both the earlier 64 MiB and current defaults have byte-exact fixtures. [Cost measurements and compatibility](docs/key-custody.md#argon2id-cost) |
| 2.2 | DPAPI context and optional PIN | New DPAPI slots bind their envelope and position. A PIN-protected slot also requires a salted, derived secret. Windows tests exercise incorrect credentials and changes to the context. Older slots and `RSPKEY01` remain readable. [PIN commands](docs/key-custody.md#a-windows-slot-with-an-additional-secret) |
| 2.3 | Hardware-protected keys | `keygen-tpm` provisions a nonexportable Windows TPM 2.0 key. Release CLI tests recovered a backup on an AMD TPM and rejected a changed capsule or missing key. [Hardware test and restore commands](docs/tpm.md) |
| 2.4 | Threshold recovery | `split-key` and `recover-key` implement Shamir sharing over GF(256) for up to 16 shares. CLI tests restore the same key with every one of the ten 3-of-5 combinations. [Share format and tests](docs/recovery-paper.md) |
| 2.5 | Paper recovery | `paper-export` and `paper-import` write and read a checksummed Bech32m line. A complete paper copy grants access to every backup using that master. [Offline backup instructions](docs/recovery-paper.md#back-up-and-restore) |
| 2.6 | Key rewrapping | `rewrap-key` converts raw or DPAPI keys to portable recovery. `rotate-passphrase` opens an existing portable envelope and verifies the replacement before publication. Copies of the old envelope still work with the old passphrase. [Passphrase rotation](docs/key-custody.md#rotate-a-portable-passphrase) |
| 2.7 | Durable usage counters | `DurableUsageStore` reserves slots across processes on local NTFS. Six processes reserved 144 distinct slots. A forced exit between flushes consumed the uncertain slot. Detecting a complete snapshot rollback after restart requires an independently stored minimum counter. [Provisioning and crash semantics](docs/usage-store.md) |

### 3. SPARK formal assurance

| ID | Delivered | Evidence |
| --- | --- | --- |
| 3.1 | Per-call outer-before-inner proof | A fresh ghost witness binds successful HMAC verification to the input of the inner decryption. |
| 3.2 | RSPSTR01 state machine | Production Rust calls the SPARK routines for index, previous tag, final state, payload encoding, length and padding checks. |
| 3.3 | Streamed outer header | The outer HMAC consumes framed pieces without materializing a 4,133-byte header. The one-shot inner AEAD still requires contiguous AAD. |
| 3.4 | Proof mutation tests | The test driver creates isolated source copies and requires the expected failed obligation for each of 15 mutations. |
| 3.5 | Smaller trusted adapter | SPARK checks overlap, representable extents and alignment arithmetic. Direct Ada HMAC bindings use C assertions for provider layout. |
| 3.6 | Three computational reductions | CryptoVerif checks confidentiality, ciphertext integrity and commitment games under specified primitive assumptions. The concrete commitment strength remains unquantified. |

The formal assurance report describes the contracts, measured stack frames, computational assumptions and reproduction commands. [Formal assurance report](docs/formal-assurance.md)

### 4. Windows hardening

| ID | Delivered | Evidence |
| --- | --- | --- |
| 4.1 | Pooled guarded memory | 544 simultaneously locked, read-only key buffers used 17 WER registrations. The allocator wipes released pages and Windows reports their lock state. |
| 4.2 | Hardened release | Source-built libsodium uses SSP and CFG. The PE verifier requires GUARD_CF, a populated function table, UCRT imports and System32-only dependent loads (`0x0800`). |
| 4.3 | Process mitigations | Startup enforces dynamic-code, extension-point, image-load and strict-handle policies. A parent test reads back the live process settings. |
| 4.4 | Local NTFS admission | Fixed local NTFS volumes are identified by a verified root handle and volume GUID, independent of storage-driver naming. Tests cover local restore and rejection of junctions, ADS and SUBST. |
| 4.5 | Explicit raw recovery and typed initialization errors | Raw keys require `--legacy-raw-key`. Public record open and seal operations map native initialization failure to `ResourcesUnavailable`. |

The Windows report includes the release checks, remaining memory limits and a verifier for mounted Storage Spaces, VHDX, dynamic-disk and BitLocker volumes. The combined verification report records the clean build, proofs, test counts and changed files. [Windows hardening report](docs/windows-hardening.md) · [Pillar 3 and 4 verification](docs/pillars-3-4-verification.md)

### 5. Platforms and language bindings

| ID | Proposal and fit | Effort and decision |
| --- | --- | --- |
| 5.1 | **Linux and macOS.** Port safe path traversal, owner-only creation, atomic publication, directory syncing, memory locking, dump controls and portable/keychain recovery. | Medium to high. Qualify each OS separately. Linux-only facilities such as `O_TMPFILE` require a different implementation on macOS. |
| 5.2 | **Public C ABI.** Eight versioned exports support record handles and caller buffers. | The release DLL passed separate C, C++20, Python, C# and Go caller tests. [ABI and binding guide](docs/bindings.md) |
| 5.3 | **Feature flags and core split.** Applications can select stream, file, DPAPI, portable password and KEM layers. | The core remains hosted on Windows. The guide identifies its allocation, synchronization, entropy and native runtime dependencies. [Feature matrix](docs/bindings.md) |

### 6. File CLI

| ID | Proposal and fit | Effort and decision |
| --- | --- | --- |
| 6.1 | **Verify backups (delivered).** `rspa-file verify` authenticates each record, checks stream completion and physical EOF, and discards private plaintext. | CLI tests cover valid, truncated and corrupted backups and check that verification creates no plaintext output. [Verification report](docs/tiers-1-3-verification.md) |
| 6.2 | **Inspect metadata.** `inspect` reports unauthenticated public format and size fields without a key. | Tests show a changed tag can produce identical metadata and fail verification. |
| 6.3 | **Custom associated data.** `--aad` authenticates the exact UTF-8 context. | Tests exercise matching, incorrect, empty and omitted contexts. |
| 6.4 | **Standard input and output.** Use `-` for a redirected binary endpoint. Whole-file stdout waits for completion and EOF. | Explicit `--release chunks` allows an authenticated prefix to reach a consumer before a later failure. |
| 6.5 | **Directory encryption.** `encrypt-dir` packs deterministic names and default streams. `decrypt-dir` validates bounded entries and publishes a fresh tree by handle. | Tests cover exact packed bytes, malformed names and sizes, nesting, collisions, source hard links, truncation and no-overwrite publication. [Commands and limits](docs/cli-workflows.md) |

### 7. Dynamic testing and side channels

| ID | Proposal and fit | Effort and decision |
| --- | --- | --- |
| 7.1 | **Differential testing.** The seeded campaign compares all four native record entry points and the compiled stream parser with an independent RustCrypto encoder and parser model. | 100 million cases, plus independent public-API streams, capacity boundaries and DPAPI truncations. |
| 7.2 | **Sanitizers and synthetic dumps.** A Rust caller crosses into instrumented C and Ada. Isolated live-process snapshots test guarded-buffer erasure with positive controls. | The test report identifies the instrumented objects, supported sanitizers and scope of the dump observation. |
| 7.3 | **Timing and data flow.** Serialized TSC measurements cover fixed and random inputs. Triton tracks symbolic tag bytes through the two compiled comparison routines. | The report distinguishes timing statistics from the instruction-level checks. |
| 7.4 | **Concurrency and fault injection.** 64 workers use independent senders and shared openers. Other tests cover a storage write failure, interruption between flushes and a stale counter snapshot. | Windows supplied 64 KiB stacks for both requested sizes. [Tier C tests and reproduction](docs/tier-c.md) |

### 8. Supply chain and releases

| ID | Proposal and fit | Effort and decision |
| --- | --- | --- |
| 8.1 | **Provider source-delta review.** The final release map selects 70 libsodium archive members with 176 contributing sources and headers. | Regenerating the inventory matched the checked-in review. [Source delta](docs/provider-delta.tsv) |
| 8.2 | **Reproducible, signed releases.** Two clean paths produced byte-identical executables locally. Release assembly checks both builds and the matching proof receipt before Minisign signing. | The repository includes a two-runner CI workflow for separate-host qualification. [Build, comparison and signing](docs/tier-d.md) |
| 8.3 | **Build-script reliability.** Builds pin Rust, isolate native outputs, normalize paths and timestamps, and check the release PE. | Installer recovery exercises interrupted staging and preserves unrelated files. [Build isolation](docs/tier-d.md#build-isolation-and-installation-recovery) |
| 8.4 | **Independent security audit (M-15).** Commission an external review of the exact record composition, file/key formats, interfaces and shipped binaries. | External cost and time. Publish scope, revision, findings and retest results. Give each future format its own review scope. |

### 9. Optional performance work

| ID | Proposal and fit | Effort and decision |
| --- | --- | --- |
| 9.1 | **Ciphertext initialization.** Kept the existing pre-clear after testing the alternative. | The candidate slowed 64-byte seals by 4.40% and showed an inconsistent improvement at 64 KiB. |
| 9.2 | **Reusable locked workspace.** `OpenWorkspace` provides exclusively borrowed scratch for repeated record opens. | Output preservation and erasure checks cover success and rejection. |
| 9.3 | **Parallel chunk encryption.** Independent seekable blocks can use up to four workers with ordered emission and bounded memory. | On the measured 32 MiB workload, two workers increased throughput from 151.17 to 247.43 MiB/s. [Performance measurements](docs/tier-e.md) |

## Repository Structure

```text
.
├── Cargo.toml                       # Zero-dependency crate manifest (rspa-record + rspa-file)
├── Cargo.lock                       # Lockfile (zero external crates)
├── build.rs                         # Pinned libsodium SHA-256 check, GPRbuild & static linking
├── LICENSE                          # Apache License 2.0
├── README.md                        # Project overview, usage, and verification guide
├── SECURITY_AUDIT.md                # Historical AI-generated review input
├── rust-spark-aead-design.md        # Full specification for formats 0x01, 0x02, and 0x03
├── ada/
│   ├── rspa.gpr                     # Static Ada library project (rspa_native)
│   ├── runtime.adc                  # pragma Restrictions (No_Secondary_Stack)
│   ├── rspa_format.ad{s,b}          # SPARK format 0x03 constants, layout, and BE32 framing
│   ├── byte_strings.ad{s,b}         # Ghost model for framed bytes and slice equality
│   ├── open_model.ads               # Ghost functional specification for record opening
│   ├── records.ad{s,b}              # SPARK Open_Record (proved release) & Seal_Record
│   ├── sodium_provider.ad{s,b}      # libsodium 1.0.22 C bindings and SPARK contracts
│   └── record_abi.ad{s,b}           # Exported C ABI (rspa_open_record, rspa_seal_record)
├── native/                          # Runtime initialization, HMAC ABI checks and Windows helpers
├── src/
│   ├── lib.rs                       # Safe Rust public API, Secret zeroization, Budget/UsageStore
│   ├── ffi.rs                       # Rust bindings to the initialized native ABI and Windows APIs
│   ├── ffi/tests.rs                 # Internal FFI, KDF, vector, and ABI tests
│   ├── file.rs                      # Streaming file encryption, verification and decryption
│   └── bin/rspa-file.rs             # CLI executable entry point
├── tests/
│   ├── common/mod.rs                # Shared test vectors and hex utilities
│   ├── public_api.rs                # Public API integration tests
│   ├── file_cli.rs                  # End-to-end rspa-file CLI tests
│   └── ada/
│       ├── provider_tests.gpr       # Standalone Ada provider test project
│       └── provider_vectors.adb     # XChaCha A.3.1, RFC 4231 cases 1/6/7 and invalid inner tag
├── benches/
│   └── tag_positions.rs             # Paired-t timing diagnostic for outer & inner tag checks
└── tools/
    ├── setup.ps1                    # SHA-256 verified Windows x64 toolchain downloader
    ├── env.ps1                      # Shell environment setup for cargo/gprbuild/gnatprove
    └── verify.ps1                   # Full offline verification pipeline (tests + vectors + proof)
```

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
