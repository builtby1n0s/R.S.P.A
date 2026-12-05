# R.S.P.A — Historical AI-generated security review

The following report preserves six AI-generated reviews of an earlier Windows build. Its severity ratings, addresses, proof counts and security claims describe that report. R.S.P.A still awaits independent professional review. Current test and proof evidence is documented separately. [Formal assurance](docs/formal-assurance.md) · [Windows hardening](docs/windows-hardening.md) · [Key custody](docs/key-custody.md)

> **Project:** `rspa-record` v0.1.0 & `rspa-file` CLI (Format `0x03`, Windows `x86_64-pc-windows-gnu`)  
> **Methodology:** Six independent, strictly read-only specialist audits run in parallel on **Gemini 4 Neon (High)**, covering source code, GNATprove proof artifacts (`367/367` checks), compiled x86-64 release objects & PE binaries (`objdump`/`nm`), Win32/NTFS semantics, and build/supply-chain tooling  
> **Project Overview:** See [`README.md`](README.md) and [`rust-spark-aead-design.md`](rust-spark-aead-design.md)

---

## Contents

- [Executive Summary](#executive-summary)
- [Audit Panel & Coverage Map](#audit-panel--coverage-map)
- [Verified Security Controls](#verified-security-controls)
- [Unified Cross-Auditor Findings Matrix](#unified-cross-auditor-findings-matrix)
- [Individual Specialist Audit Reports](#individual-specialist-audit-reports)
  - [1. Cryptographic Protocol & Primitives Audit](#1-cryptographic-protocol--primitives-audit)
  - [2. SPARK Formal Verification & Ada Core Semantics Audit](#2-spark-formal-verification--ada-core-semantics-audit)
  - [3. Rust API, Memory Safety, Concurrency & FFI / C ABI Audit](#3-rust-api-memory-safety-concurrency--ffi--c-abi-audit)
  - [4. Windows OS, Filesystem I/O, Process Hygiene & CLI Audit](#4-windows-os-filesystem-io-process-hygiene--cli-audit)
  - [5. Compiled Binary Hardening, Disassembly & Side-Channel Audit](#5-compiled-binary-hardening-disassembly--side-channel-audit)
  - [6. Build System, Supply Chain, Reproducibility & QA Audit](#6-build-system-supply-chain-reproducibility--qa-audit)
- [Consolidated Missing High-Value Security Tests](#consolidated-missing-high-value-security-tests)
- [Prioritized Remediation Roadmap](#prioritized-remediation-roadmap)
- [Trusted Computing Base (TCB) & Out-of-Scope Boundaries](#trusted-computing-base-tcb--out-of-scope-boundaries)

---

## Executive Summary

**Overall Assessment: Strong cryptographic engineering, disciplined SPARK verification, and substantial recent hardening—zero Critical vulnerabilities found.**

The current hardened codebase eliminates several classic cryptographic and systems pitfalls: it streams outer `HMAC-SHA-512-256` in [`native/frame_mac.c`](native/frame_mac.c) (dropping the Ada stack frame from ~74 KiB to ~4.5 KiB), erases both HMAC state and expected tag, backs secrets with guarded/page-locked/WER-excluded `sodium_malloc` allocations in [`src/ffi.rs`](src/ffi.rs), creates private CLI files atomically with protected user-only NTFS DACLs and creation-time `FILE_FLAG_DELETE_ON_CLOSE` in [`native/windows_output.c`](native/windows_output.c), pins `libsodium.a`/`libgnat.a`/`libssp.a` via Windows CNG SHA-256 in [`build.rs`](build.rs), and discharges `367/367` GNATprove checks across 6 Ada units.

At the same time, cross-validating six independent specialist audits surfaced **4 High**, **15 Medium**, **13 Low**, and **6 Informational** findings across the codebase, build pipeline, and compiled binaries—including several **multi-auditor convergences verified directly in x86-64 disassembly and Win32/NT internals**:

- **Machine-code-verified C UB:** [`ada/records.adb`](ada/records.adb#L54-L56) compiles `Output (1 .. Written) := Scratch (1 .. Written)` into an unconditional `msvcrt.dll!memmove(0x1_or_NULL, scratch, 0)` on valid empty-plaintext records (independently confirmed in `records.o` and `rspa-file.exe` by Auditors 3 and 5).
- **Supply-chain blind spots:** [`build.rs`](build.rs#L48-L94) pins `.a` archives but leaves `sodium.h`, `gprbuild.exe`, and `gcc.exe` unhashed, and [`tools/verify.ps1`](tools/verify.ps1#L4-L22) never re-invokes `setup.ps1`'s whole-tree digest check before executing cached tools or linking `RSPA_SODIUM` in provider tests (Auditor 6).
- **Windows NT filesystem & key-at-rest exposure:** [`src/file.rs`](src/file.rs#L46-L83) stores raw unencrypted 32-byte keys (readable by same-user processes/OneDrive, `SYSTEM`/backups, and NTFS resident MFT records), uses metadata-only `FILE_READ_ATTRIBUTES` directory pins that bypass NT `IoCheckShareAccess`, validates path components before `std::path::absolute`, permits UNC/SMB coercion paths, and omits post-publish `sync_all()` and `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` (Auditor 4).
- **Cryptographic & API resilience:** Unhedged 192-bit random nonces discard `UsageStore`'s monotonic `slot` under VM rollback (Auditor 1); `Budget::Persistent` does not permanently poison a `Sealer` after detecting rollback/duplication, and `KeyId` (`RSPKID03`) has no public API (Auditors 1 & 3); Windows' 512-entry WER exclusion limit and `VirtualLock` working-set quota silently misreport valid records as `Err(InvalidRecord)` (Auditors 3 & 4).
- **SPARK proof & binary hardening precision:** GNATprove does not mechanically prove outer-before-inner execution order (`Global => null`), `Seal_Record` has a one-way postcondition, and stale/failed `gnatprove.out` runs remain under `target/` (Auditor 2); `rspa-file.exe` lacks Control Flow Guard (`GUARD_CF`) and `librspa_sodium_1022.a` has zero SSP stack canaries, while [`benches/tag_positions.rs`](benches/tag_positions.rs) suffers severe syscall-jitter SNR loss (Auditor 5).

---

## Audit Panel & Coverage Map

```mermaid
flowchart TB
    Repo["R.S.P.A Codebase & Release Binaries"]
    A1["1. Cryptographic Protocol Auditor"]
    A2["2. SPARK Formal Verification Auditor"]
    A3["3. Rust API & FFI Auditor"]
    A4["4. Windows OS & CLI Auditor"]
    A5["5. Binary & Side-Channel Auditor"]
    A6["6. Supply Chain & Build Auditor"]
    Comp["Unified Audit Compilation (SECURITY_AUDIT.md)"]

    Repo --> A1 & A2 & A3 & A4 & A5 & A6
    A1 & A2 & A3 & A4 & A5 & A6 --> Comp
```

| # | Specialist Auditor | Primary Scope | Verification Method |
| --- | --- | --- | --- |
| **1** | **Cryptographic Protocol Auditor** | `rust-spark-aead-design.md`, `ada/rspa_format.*`, `ada/records.adb`, `native/frame_mac.c`, `src/{lib,ffi,file}.rs`, test vectors | First-principles crypto bounds + independent .NET `HMACSHA512` vector recomputation |
| **2** | **SPARK Formal Verification Auditor** | `ada/*.ad{s,b}`, `ada/rspa.gpr`, `ada/runtime.adc`, `ada/obj/gnatprove/gnatprove.out`, `target/*/gnatprove.out`, `tools/verify.ps1` | Contract soundness, ghost-model algebra, prover assumption chain & artifact audit |
| **3** | **Rust API & FFI Auditor** | `src/lib.rs`, `src/ffi.rs`, `src/ffi/tests.rs`, `tests/public_api.rs`, `ada/record_abi.*`, `ada/sodium_provider.adb` | Exhaustive `unsafe`/C-ABI audit + `records.o`/`record_abi.o` disassembly |
| **4** | **Windows OS & CLI Security Auditor** | `src/file.rs`, `native/windows_output.c`, `src/bin/rspa-file.rs`, `src/ffi.rs`, `tests/file_cli.rs` | Win32/NTFS share-lock, DACL, reparse-point, ADS, WER & crash-safety audit |
| **5** | **Binary & Side-Channel Auditor** | `target/release/rspa-file.exe`, `out/obj/*.o`, `librspa_sodium_1022.a`, `librspa_ssp.a`, `benches/tag_positions.rs`, `tests/ada/provider_vectors.adb` | Direct `objdump -d`/`-p` & `nm` verification of x86-64 codegen, frames, PE headers |
| **6** | **Supply Chain & Build Auditor** | `build.rs`, `Cargo.{toml,lock}`, `tools/*.ps1`, `ada/rspa.gpr`, `tests/ada/provider_tests.gpr`, `.git*`, `LICENSE`, all test suites | Toolchain trust chain, build reproducibility, license & QA coverage audit |

---

## Verified Security Controls

All six auditors independently verified the following controls directly from source, proofs, vectors, and compiled release machine code:

| Control | Verified Evidence |
| --- | --- |
| **Injective Format `0x03` Framing & KDF Domain Separation** | Disjoint BLAKE2b KDF parameters (`RSPKAE03` IDs 1 & 2, `RSPKID03` ID 0, `RSPKAE02` reserved); canonical wire layout `version(1) \|\| nonce(24) \|\| ciphertext(N) \|\| inner_tag(16) \|\| outer_tag(32)`; all 5 HMAC-SHA-512-256 test vectors independently recomputed and matched byte-for-byte. |
| **Cryptographic Bounds & Key Commitment** | `SEALS_PER_KEY = 2^20` caps 192-bit nonce collision probability at $\le 2^{-153}$ and total plaintext at 64 GiB; outer 256-bit `HMAC-SHA-512-256` over framed `(H, C, T_in)` with 32-byte `K_mac` provides heuristic **~128-bit CMT-1/CMT-4** key & context commitment and $2^{-256}$ INT-CTXT forgery resistance. |
| **Sound `Open_Record` / `Open_Private` SPARK Proof** | Biconditional `OK = (Can_Open and Tags_Valid)` prevents vacuity; `Byte_Strings.Value` leading-`1` encoding eliminates slice-bound sensitivity; `367/367` checks (`31` flow, `336` prover, `0` justified, `0` `pragma Assume`) in [`ada/obj/gnatprove/gnatprove.out`](ada/obj/gnatprove/gnatprove.out). |
| **Streaming Outer-MAC & Compact Stack Frames** | `rspa_format__mac_input` (69,697 B) is eliminated in the active build; `records__open_private` reserves 4,472 B (`0x1178`) and `records__seal_record` reserves 4,440 B (`0x1158`), probed by `___chkstk_ms` with `-fstack-protector-strong` canaries; `rspa_frame_mac` zeros its 416 B HMAC state and `sodium_provider__verify_frame` zeros its 32 B expected tag on all exits. |
| **Constant-Time Compare, DSE-Safe Erase & Fail-Closed RNG** | Disassembly confirms branchless SSE2 `crypto_verify_16` and `crypto_verify_32`, volatile-loop `sodium_memzero`, empty-slice `NULL`/`Dummy` guards in `Sodium_Provider.Decrypt`/`Encrypt`/`Sign_Frame`, no key copies on Ada stack frames, and fail-closed `RtlGenRandom` (`SystemFunction036` → `sodium_misuse`). |
| **Guarded Memory & Zero Pre-Auth Plaintext Allocation** | `ffi::Locked` uses `sodium_malloc` + `sodium_mlock` + `WerRegisterExcludedMemoryBlock` (erasing before unregister/free on `Drop`), and `ffi::preflight` (`rspa_check_outer`) rejects bad outer tags before allocating guarded plaintext/scratch buffers. |
| **Atomic Protected-DACL Output Creation** | [`native/windows_output.c`](native/windows_output.c) creates private outputs with `CREATE_NEW`, exclusive `share_mode(0)`, `FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT`, and a creation-time `SE_DACL_PROTECTED` user-only DACL verified via `GetSecurityInfo` before writing secrets. |
| **Zero Cargo Crates & TOCTOU-Free Archive Hashing** | [`Cargo.lock`](Cargo.lock) has zero third-party crates; [`build.rs`](build.rs) hashes `libsodium.a`, `libgnat.a`, and `libssp.a` in memory via Windows CNG SHA-256 and writes verified copies to `OUT_DIR`; `rspa-file.exe` is stripped (`Characteristics = 0x22e`) with ASLR, High-Entropy VA, and DEP (`DllCharacteristics = 0x0160`). |

---

## Unified Cross-Auditor Findings Matrix

Findings are deduplicated across all six reports and ranked by calibrated severity. Where multiple auditors independently flagged the same issue from different angles, all corroborating reports are cited.

### High Severity (4)

| ID | Auditors | Area | Summary | Primary Location |
| --- | --- | --- | --- | --- |
| **H-01** | **A3, A5** *(Converged)* | C ABI / UB | Unconditional `msvcrt.dll!memmove(0x1_or_NULL, scratch, 0)` on valid empty-plaintext `Records.Open_Record` (ISO C UB; verified in `records.o:0xb3e..0xb91` and `rspa-file.exe:0x140008c7e..0x140008cd1`). | [`ada/records.adb`](ada/records.adb#L54-L56), [`ada/record_abi.adb`](ada/record_abi.adb#L125-L141) |
| **H-02** | **A6** | Supply Chain | `build.rs` leaves `sodium.h`, `gprbuild.exe`, and `gcc.exe` unhashed; `verify.ps1` never re-verifies cached tool trees (`setup.ps1`) and links raw unhashed `RSPA_SODIUM` in `provider_tests.gpr`. | [`build.rs`](build.rs#L48-L94), [`tools/verify.ps1`](tools/verify.ps1#L4-L22), [`tests/ada/provider_tests.gpr`](tests/ada/provider_tests.gpr#L12) |
| **H-03** | **A4** | Windows / CLI | Raw unencrypted 32-byte master key written to disk without DPAPI or Argon2id wrapping (exposed to same-user processes/OneDrive, `SYSTEM`/VSS backups, and NTFS resident MFT residue). | [`src/file.rs`](src/file.rs#L148-L171) |
| **H-04** | **A1** | Crypto Design | Unhedged 192-bit random nonces cause catastrophic confidentiality loss under VM snapshot rollback / CSPRNG cloning; `Sealer::seal` discards `UsageStore`'s monotonic `slot` instead of hedging it. | [`src/lib.rs`](src/lib.rs#L196-L202), [`src/ffi.rs`](src/ffi.rs#L196-L201) |

### Medium Severity (15)

| ID | Auditors | Area | Summary | Primary Location |
| --- | --- | --- | --- | --- |
| **M-01** | **A4** | Windows FS | `with_disk_path` ancestor directory pins use metadata-only `FILE_READ_ATTRIBUTES` (`0x80`), bypassing NT `IoCheckShareAccess` and permitting in-place `FSCTL_SET_REPARSE_POINT` injection before full-path re-traversal. | [`src/file.rs`](src/file.rs#L46-L83) |
| **M-02** | **A4** | Windows FS | `with_disk_path` validates components *before* `std::path::absolute`, bypassing checks on inherited CWD prefixes; explicitly permits UNC paths (SMB/NTLMv2 coercion); never verifies `GetFileType == FILE_TYPE_DISK`. | [`src/file.rs`](src/file.rs#L48-L67), [`native/windows_output.c`](native/windows_output.c#L45-L75) |
| **M-03** | **A4** | Windows FS | Missing `sync_all()` *after* `ffi::publish` leaves NTFS disposition changes unflushed on power loss; cross-filesystem failure (NTFS key + non-NTFS ciphertext) silently leaves an orphaned key. | [`src/file.rs`](src/file.rs#L144-L154), [`native/windows_output.c`](native/windows_output.c#L48-L93) |
| **M-04** | **A3, A4** *(Converged)* | Rust / Win32 | `Locked::zeroed` failures from Windows' 512-entry WER ceiling (`WerRegisterExcludedMemoryBlock`) or `VirtualLock` working-set quota are silently collapsed into `Err(InvalidRecord)`. | [`src/ffi.rs`](src/ffi.rs#L106-L125), [`src/ffi.rs`](src/ffi.rs#L333-L378) |
| **M-05** | **A3** | Rust API | `Budget::Persistent` does not permanently poison `Sealer` after detecting a duplicate or rolled-back slot (`slot <= last`), allowing subsequent seals if the store advances later. | [`src/lib.rs`](src/lib.rs#L132-L151), [`tests/public_api.rs`](tests/public_api.rs#L195-L207) |
| **M-06** | **A1, A3** *(Converged)* | Crypto / API | `KeyId` (`RSPKID03`, subkey 0) has no public API (blocking pre-registration for missing-state detection), is absent from `rust-spark-aead-design.md`, and creates an unsalted fast-hash oracle if low-entropy keys are misused. | [`src/lib.rs`](src/lib.rs#L94-L113), [`src/ffi.rs`](src/ffi.rs#L176-L189), [`rust-spark-aead-design.md`](rust-spark-aead-design.md#L44) |
| **M-07** | **A1** | Crypto API | `Sealer::opener(&self)` clones identical `Arc<Keys>` with no directional separation, creating a bidirectional key-reuse / reflection-attack and replay footgun. | [`src/lib.rs`](src/lib.rs#L190-L194) |
| **M-08** | **A1** | Crypto Design | 64 KiB single-record cap with no STREAM-style multi-record wrapper exposes callers who manually segment larger payloads to chunk reordering, duplication, dropping, and truncation. | [`src/lib.rs`](src/lib.rs#L18-L202), [`ada/rspa_format.ads`](ada/rspa_format.ads#L13) |
| **M-09** | **A1** | Crypto Design | Exact plaintext length leakage (`wire.len() == plaintext.len() + 73`) with no opt-in padding mechanism (traffic analysis / CRIME-BREACH surface). | [`ada/rspa_format.ads`](ada/rspa_format.ads#L17-L28), [`src/file.rs`](src/file.rs#L132-L154) |
| **M-10** | **A2** | SPARK Proof | Outer-before-inner execution order and version/capacity gating before crypto calls are overstated as SPARK-proved (`Verify_Frame`/`Decrypt` have `Global => null` with no ordering constraint). | [`ada/records.ads`](ada/records.ads#L21-L46), [`README.md`](README.md#L59-L189) |
| **M-11** | **A2** | SPARK Proof | `Records.Seal_Record` has a one-way `if OK then ...` postcondition (vacuously satisfied by always failing), unspecified trailing buffer suffix (`Wire (Written+1..)`), and inconsistent early-vs-late `Dest` wiping across `Record_ABI`. | [`ada/records.ads`](ada/records.ads#L48-L58), [`ada/record_abi.adb`](ada/record_abi.adb#L160-L175) |
| **M-12** | **A2** | SPARK QA | Stale/failed `gnatprove.out` artifacts remain under `target/` (`verification-808b77b`, `proof-focus`, `proof-refined`); `ada/obj/gnatprove/gnatprove.out` provenance is unrecorded vs `tools/verify.ps1`'s `target/proof/<guid>`. | [`tools/verify.ps1`](tools/verify.ps1#L18-L25) |
| **M-13** | **A5** | Binary Hardening | `rspa-file.exe` lacks Control Flow Guard (`GUARD_CF`), links legacy `msvcrt.dll` + 26 unused `WS2_32.dll` imports, and `librspa_sodium_1022.a` has zero `__stack_chk_*` stack canaries. | [`Cargo.toml`](Cargo.toml), [`build.rs`](build.rs) |
| **M-14** | **A5** | Side Channels | `benches/tag_positions.rs` measures 8 full opens including `VirtualLock`/WER syscalls and untrimmed variance, destroying SNR and masking multi-nanosecond timing regressions. | [`benches/tag_positions.rs`](benches/tag_positions.rs#L9-L67) |
| **M-15** | **A6, A2, A1** *(Converged)* | Supply Chain / Build | `setup.ps1` archive-to-`tar` TOCTOU, non-atomic cache dirs, volatile `%TEMP%` default, HTTPS redirect unpinned; `provider_tests.gpr` omits `runtime.adc` & `-fstack-protector-strong`; `env.ps1` `link-self-contained=yes` & Rust pin unenforced outside script; libsodium `1.0.12/13` vs `1.0.22` audit & prebuilt binary provenance gap. | [`tools/setup.ps1`](tools/setup.ps1#L3-L76), [`tests/ada/provider_tests.gpr`](tests/ada/provider_tests.gpr#L1-L14), [`tools/env.ps1`](tools/env.ps1#L7-L10) |

### Low Severity (13)

| ID | Auditors | Area | Summary | Primary Location |
| --- | --- | --- | --- | --- |
| **L-01** | **A3** | Concurrency / ABI | Per-call `sodium_init()` in all four `Record_ABI` exports contends twice per valid open on libsodium's global Windows `CRITICAL_SECTION`; raw C callers have no `rspa_nativeinit()` guard. | [`ada/record_abi.adb`](ada/record_abi.adb#L10-L172), [`ada/rspa.gpr`](ada/rspa.gpr#L8-L9) |
| **L-02** | **A3** | Ada / ABI | Declarative-part evaluations in `Record_ABI` (`Wipeable`, `Count_OK`, `Cap`) sit outside `begin ... exception when others => Abort_Process;`. | [`ada/record_abi.adb`](ada/record_abi.adb#L64-L160) |
| **L-03** | **A3** | Rust FFI | `OnceLock<bool>` in `ffi::initialize()` permanently latches transient `sodium_init()` failure; `sodium_version_string()` pointer not null-checked before `CStr::from_ptr`. | [`src/ffi.rs`](src/ffi.rs#L82-L91) |
| **L-04** | **A3** | Memory Hardening | Immutable `Keys.enc`/`Keys.mac` and `Plaintext` remain `PAGE_READWRITE` instead of `sodium_mprotect_readonly`; raw `&[u8; 32]` master-key imports live in unprotected caller memory. | [`src/ffi.rs`](src/ffi.rs#L95-L152), [`src/lib.rs`](src/lib.rs#L65-L92) |
| **L-05** | **A4** | Windows Search | Private outputs omit `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`, allowing `SearchIndexer.exe` (`SYSTEM`) to index restored plaintext into Windows Search DB. | [`native/windows_output.c`](native/windows_output.c#L48) |
| **L-06** | **A4** | Process / CLI | Extended secret lifetimes across blocking disk I/O in `src/file.rs`; `println!` panics on broken stdout pipe under `panic = "abort"` (skipping `Drop`); missing `SetDefaultDllDirectories`/`SetErrorMode`/manifest; `--key` path in cmdline/PS history. | [`src/file.rs`](src/file.rs#L137-L180), [`src/bin/rspa-file.rs`](src/bin/rspa-file.rs#L32-L35) |
| **L-07** | **A5** | Binary Forensics | Libsodium `crypto_core_hchacha20` leaves key-word spills `[rsp+0x10..0x1f]` unzeroed on stack; non-production `crypto_auth_hmacsha512256_verify` leaves 32 B expected tag & 416 B HMAC state unzeroed. | `librspa_sodium_1022.a` (`core_hchacha20.o`, `auth_hmacsha512256.o`) |
| **L-08** | **A5** | Binary Hardening | `librspa_ssp.a` `__guard_setup` uses deprecated CryptoAPI with a predictable static fallback canary `0xff0a000000000000` on RNG failure. | `librspa_ssp.a` (`rspa-file.exe:0x14010d7c0`) |
| **L-09** | **A2, A3** *(Converged)* | SPARK / Ada | `Byte_Strings.MAC_Input` injectivity is unproved in SPARK; `Sodium_Provider.Encrypt`/`Decrypt` omit `H'Length` preconditions and empty-`H` guards; unasserted Ada-to-C representation assumptions (`Storage_Unit`, `Alignment`); `verify.ps1` does not assert zero `pragma Assume`/`Justified`. | [`ada/byte_strings.ads`](ada/byte_strings.ads#L13-L15), [`ada/sodium_provider.adb`](ada/sodium_provider.adb#L55-L67), [`tools/verify.ps1`](tools/verify.ps1#L21-L25) |
| **L-10** | **A3** | Rust API | `SealError` lacks `#[non_exhaustive]`; public unit error structs (`StoreError`, `InvalidRecord`, `KeyError`) can be externally constructed and drop underlying store causes; `last_slot` is per-handle only. | [`src/lib.rs`](src/lib.rs#L24-L33), [`src/lib.rs`](src/lib.rs#L97-L153) |
| **L-11** | **A1** | Crypto QA | KAT gaps: no independent KAT for `plaintext.len() >= 256` or `65,536`, no multi-block RFC 4231 cases 6/7, bad-inner vectors only tamper `inner_tag` (not ciphertext/nonce/AAD), no `rspa-file` KAT. | [`tests/ada/provider_vectors.adb`](tests/ada/provider_vectors.adb), [`src/ffi/tests.rs`](src/ffi/tests.rs), [`tests/common/mod.rs`](tests/common/mod.rs) |
| **L-12** | **A1, A3** *(Converged)* | Performance / Threat Model | Redundant double outer-HMAC verification on every valid open (`preflight` + `Open_Private`); co-located `enc`/`mac` subkeys narrow single-subkey-compromise protection to cryptanalytic rather than memory-disclosure threats. | [`src/lib.rs`](src/lib.rs#L81-L92), [`src/ffi.rs`](src/ffi.rs#L291-L398) |
| **L-13** | **A6** | Legal / Hygiene | Missing `THIRD_PARTY_NOTICES` for statically linked libsodium (ISC) and `libgnat.a`/`libssp.a` (GPL-3.0 + GCC Runtime Exception 3.1); mixed CRLF/LF in `.gitattributes`; `/ada/gnatprove/` missing from `.gitignore`. | [`LICENSE`](LICENSE), [`.gitattributes`](.gitattributes), [`.gitignore`](.gitignore) |

### Informational (6)

| ID | Auditors | Area | Summary | Primary Location |
| --- | --- | --- | --- | --- |
| **I-01** | **A2, A3, A5** *(Converged)* | Stack / Perf | Unconditional 4,133 B `Header_Buffer` zeroing (>8 KiB/open due to double preflight+open, unwiped AAD stack residue); redundant `Combined := (others => 0)` before `C_Encrypt`; stale build dir `target/release/build/rspa-record-f82a966fde7b27be`. | [`ada/rspa_format.adb`](ada/rspa_format.adb#L8), [`ada/sodium_provider.adb`](ada/sodium_provider.adb#L53) |
| **I-02** | **A1** | Docs | Design-doc drift: `rust-spark-aead-design.md` omits `RSPKID03`, cites one-shot HMAC and libsodium `1.0.18`, and specifies a 64-byte `outer_key` for Format `0x01` (incompatible with one-shot 32-byte `crypto_auth_hmacsha512256`). | [`rust-spark-aead-design.md`](rust-spark-aead-design.md#L25-L98) |
| **I-03** | **A3** | Rust FFI | `file::decrypt` can invoke `ffi::erase` (`sodium_memzero`) before `ffi::initialize()` (safe because `sodium_memzero` is stateless, but undocumented). | [`src/file.rs`](src/file.rs#L161) |
| **I-04** | **A4** | CLI Tests | Missing Windows CLI tests for DOS device names, output/key junctions, UNC rejection, trailing spaces/dots, long paths (`>= 260` WCHARs), and CLI exit codes `0`/`2`. | [`tests/file_cli.rs`](tests/file_cli.rs) |
| **I-05** | **A6** | QA Tooling | `verify.ps1` does not assert `$report` existence or run `cargo clippy` / `cargo fmt --check`. | [`tools/verify.ps1`](tools/verify.ps1#L9-L25) |
| **I-06** | **A4** | Windows Ops | OneDrive Files On-Demand cloud placeholders carry `IO_REPARSE_TAG_CLOUD*` and are rejected by `FILE_ATTRIBUTE_REPARSE_POINT` checks; `rspa-file` requires Windows 10 1703+ NTFS for all outputs. | [`src/file.rs`](src/file.rs#L77-L93) |

---

## Individual Specialist Audit Reports

Each section below compiles the full independent findings, verification evidence, and concrete remediations from one specialist auditor.

---

### 1. Cryptographic Protocol & Primitives Audit

**Files Audited:** [`rust-spark-aead-design.md`](rust-spark-aead-design.md), [`ada/rspa_format.ad{s,b}`](ada/rspa_format.ads), [`ada/records.ad{s,b}`](ada/records.ads), [`ada/sodium_provider.ad{s,b}`](ada/sodium_provider.ads), [`ada/open_model.ads`](ada/open_model.ads), [`ada/byte_strings.ad{s,b}`](ada/byte_strings.ads), [`ada/record_abi.ad{s,b}`](ada/record_abi.ads), [`native/frame_mac.c`](native/frame_mac.c), [`src/lib.rs`](src/lib.rs), [`src/ffi.rs`](src/ffi.rs), [`src/file.rs`](src/file.rs), [`src/ffi/tests.rs`](src/ffi/tests.rs), [`tests/common/mod.rs`](tests/common/mod.rs), [`tests/public_api.rs`](tests/public_api.rs), [`tests/file_cli.rs`](tests/file_cli.rs), [`tests/ada/provider_vectors.adb`](tests/ada/provider_vectors.adb), [`benches/tag_positions.rs`](benches/tag_positions.rs), [`README.md`](README.md).

#### Format Comparison (`rust-spark-aead-design.md`)

| Dimension | `0x01` (PSIV — Unimplemented) | `0x02` (IETF Counter — Unimplemented) | `0x03` (XChaCha20-Poly1305 — Implemented) |
| --- | --- | --- | --- |
| **KDF / Outer Key** | HKDF-SHA-512 (`salt=0^64`), 32 B enc / **64 B** MAC | BLAKE2b `RSPKAE02`, 32 B enc / 32 B MAC | BLAKE2b `RSPKAE03`, 32 B enc / 32 B MAC (+ `RSPKID03` 16 B) |
| **Nonce & Overhead** | 12 B BE counter, 61 B overhead | 12 B BE counter, 61 B overhead | 24 B random, 73 B overhead |
| **Nonce-Misuse / Rollback** | **MRAE** (leaks only exact `(N, AAD, M)` equality) | **Catastrophic** ($M_1 \oplus M_2$ + Poly1305 key recovery) | **Catastrophic** ($M_1 \oplus M_2$ + Poly1305 key recovery) |

#### Findings & Fixes

1. **[High] Unhedged Random Nonces Under VM Rollback / CSPRNG Cloning** ([`src/lib.rs`](src/lib.rs#L196-L202), [`src/ffi.rs`](src/ffi.rs#L196-L201), [`src/file.rs`](src/file.rs#L137-L141))
   - **Evidence:** `Sealer::seal` drops the monotonic `slot: u64` returned by `UsageStore` (`self.budget.reserve()?`) and seals with a pure `randombytes_buf()` 24-byte nonce. Under VM snapshot rollback or cloned OS CSPRNG state, repeated `(K_enc, nonce)` breaks XChaCha20 confidentiality ($M_1 \oplus M_2$) and exposes the one-time Poly1305 key (though outer HMAC still blocks full-record forgery while `K_mac` is secret).
   - **Fix:** For rollback-resilient environments, define a successor format (`0x04`) with a hedged synthetic nonce `N = BLAKE2b_192(K_nonce, random_192 || slot_or_0 || AAD || plaintext)` or adopt a standardized MRAE (AES-256-GCM-SIV / audited PSIV).
2. **[Medium] `Sealer::opener(&self)` Reflection & Replay Footgun** ([`src/lib.rs`](src/lib.rs#L190-L194))
   - **Evidence:** Clones `Arc<Keys>` with identical `K_enc`/`K_mac` and no direction bit or sequence number in `Header`. Sharing one master key bidirectionally lets an active attacker reflect Alice's sealed records back to Alice and replay records indefinitely.
   - **Fix:** Gate `Sealer::opener` for self-verification/testing or provide a directional channel constructor (`Initiator`/`Responder` deriving disjoint subkeys) plus sequence-number AAD guidance.
3. **[Medium] Unauthenticated 64 KiB Cap Chunking Hazard** ([`src/lib.rs`](src/lib.rs#L18-L202), [`ada/rspa_format.ads`](ada/rspa_format.ads#L13))
   - **Evidence:** Single records cap at 65,536 bytes with no stream ID, chunk index, or final flag; naive multi-record segmentation allows reordering, duplication, dropping, truncation, and cross-stream splicing.
   - **Fix:** Provide an official STREAM-style (Rogaway–Zhang) chunked wrapper binding `(stream_id, chunk_index_be64, final_flag)` into each chunk's `AAD`.
4. **[Medium] Public Fast-Hash `KeyId` Offline Brute-Force Oracle & Spec Drift** ([`src/ffi.rs`](src/ffi.rs#L176-L189), [`rust-spark-aead-design.md`](rust-spark-aead-design.md#L44))
   - **Evidence:** `KeyId = BLAKE2b(master, ctx="RSPKID03", id=0, len=16)` is omitted from `rust-spark-aead-design.md`. Under low-entropy key misuse, persisted/logged `KeyId`s permit fast offline brute force without ciphertexts and correlate identical keys across stores.
   - **Fix:** Document `RSPKID03` normatively in `rust-spark-aead-design.md`, warn against low-entropy keys, and consider an Argon2id helper or caller-supplied opaque store ID.
5. **[Medium] Exact Plaintext Length Leakage** ([`ada/rspa_format.ads`](ada/rspa_format.ads#L17-L28), [`src/file.rs`](src/file.rs#L132-L154))
   - **Evidence:** `wire.len() == plaintext.len() + 73` leaks exact byte lengths; no padding mode exists.
   - **Fix:** Offer opt-in inner padding (`sodium_pad` / PADMÉ bucketed padding) inside the AEAD plaintext.
6. **[Low] KAT Vector Coverage Gaps** ([`tests/ada/provider_vectors.adb`](tests/ada/provider_vectors.adb#L36-L108), [`src/ffi/tests.rs`](src/ffi/tests.rs#L7-L67), [`tests/common/mod.rs`](tests/common/mod.rs#L14-L33))
   - **Evidence:** Hardcoded KATs only cover tiny plaintexts (0, 5, 9 bytes—never exercising byte 2 of `BE32(C_Len)` at `65,536 = 0x00010000`), only RFC 4231 Case 1 (8 bytes, single SHA-512 block), and valid-outer/bad-inner vectors only flip `inner_tag` (never ciphertext, nonce, or AAD).
   - **Fix:** Add independent KATs for `plaintext.len() = 257` & `65,536` + `aad.len() = 4,096`, RFC 4231 Cases 6 & 7 + BLAKE2b KDF KATs in Ada, valid-outer + tampered-ciphertext/nonce/AAD vectors, and a deterministic `rspa-file` KAT.
7. **[Low] Double Outer-HMAC Computation & Co-Located Subkeys** ([`src/lib.rs`](src/lib.rs#L81-L92), [`src/ffi.rs`](src/ffi.rs#L291-L398))
   - **Evidence:** `preflight` + `Open_Private`/`Open_Record` hash the outer HMAC twice per valid open (not an IND-CCA oracle, purely a throughput cost); `enc` and `mac` share one process heap so single-subkey compromise applies to cryptanalytic, not memory-disclosure, threats.
   - **Fix:** Clarify single-subkey threat scope in the design doc and document the double-HMAC tradeoff explicitly.
8. **[Info] Design-Doc Divergences** ([`rust-spark-aead-design.md`](rust-spark-aead-design.md#L25-L98))
   - **Evidence:** Design doc cites libsodium `1.0.18` / one-shot HMAC, omits `RSPKID03`, and specifies a 64-byte `outer_key` for Format `0x01` (requiring streaming `crypto_auth_hmacsha512256_init`, not the 32-byte one-shot API).
   - **Fix:** Sync `rust-spark-aead-design.md` with the implemented Format `0x03` details and Format `0x01`'s streaming API requirement.

---

### 2. SPARK Formal Verification & Ada Core Semantics Audit

**Files Audited:** [`ada/rspa.gpr`](ada/rspa.gpr), [`ada/runtime.adc`](ada/runtime.adc), [`ada/rspa_format.ad{s,b}`](ada/rspa_format.ads), [`ada/byte_strings.ad{s,b}`](ada/byte_strings.ads), [`ada/open_model.ads`](ada/open_model.ads), [`ada/records.ad{s,b}`](ada/records.ads), [`ada/sodium_provider.ad{s,b}`](ada/sodium_provider.ads), [`ada/record_abi.ad{s,b}`](ada/record_abi.ads), [`native/frame_mac.c`](native/frame_mac.c), [`tools/verify.ps1`](tools/verify.ps1), [`tests/ada/provider_tests.gpr`](tests/ada/provider_tests.gpr), [`ada/obj/gnatprove/gnatprove.out`](ada/obj/gnatprove/gnatprove.out), `target/*/gnatprove.out`.

#### Findings & Fixes

1. **[Medium] Order-of-Operations & Version/Capacity Gating Overstated as SPARK-Proved** ([`ada/records.ads`](ada/records.ads#L21-L46), [`ada/open_model.ads`](ada/open_model.ads#L4-L5), [`README.md`](README.md#L59-L189))
   - **Evidence:** Both `Verify_Frame` and `Decrypt` have `Global => null` with no ghost protocol trace or `Frame_Valid` precondition on `Decrypt`. A refactored body calling `Decrypt` unconditionally *before* `Verify_Frame` (then wiping `Work` on failure) would still pass all 367 SPARK checks.
   - **Fix:** Add a ghost `Frame_Valid` precondition (or ghost trace state) on `Decrypt`/an internal wrapper to prove outer-before-inner execution mechanically, or tighten `README.md` to attribute execution order to code review & tests while SPARK proves the I/O functional contract and scratch erasure.
2. **[Medium] `Records.Seal_Record` One-Way Postcondition, Unspecified Suffix, & ABI Wipe Inconsistency** ([`ada/records.ads`](ada/records.ads#L48-L58), [`ada/record_abi.adb`](ada/record_abi.adb#L160-L175))
   - **Evidence:** `Seal_Record`'s postcondition is `(if OK then ... else Written = 0 and Wire = 0)`—vacuously satisfied by an always-failing stub—and specifies nothing about `Wire (Written + 1 .. Wire'Last)` on success (nor `Work (Written + 1 .. Work'Last)` in `Open_Private`). In `Record_ABI.Seal_Record`, early rejections (`AD_Len > Max_AAD`) leave `Dest` untouched, late rejections (`Dest_Cap < Overhead + Message_Len`) erase `Dest (1 .. Cap)`, and bytes past `65_609` remain untouched.
   - **Fix:** Add trailing-suffix preservation `(for all I in Wire'Range => (if I > Written then Wire (I) = Wire'Old (I)))` to `Seal_Record` (and `Open_Private`), and unify early/late `Dest` failure-wiping policy in `Record_ABI.Seal_Record`.
3. **[Medium] Stale/Failed Proof Reports in `target/` & Unrecorded Provenance of `ada/obj/gnatprove/gnatprove.out`** ([`tools/verify.ps1`](tools/verify.ps1#L18-L25))
   - **Evidence:** `target/verification-808b77b/gnatprove.out` (obsolete 250-check pre-refactor report), `target/proof-focus` (1 unproved), and `target/proof-refined` (3 unproved) remain on disk; `ada/obj/gnatprove/gnatprove.out` (`367/367`) came from a manual run rather than `tools/verify.ps1` (which writes to `target\proof\<guid>`).
   - **Fix:** Clean stale proof directories and run `.\tools\verify.ps1` cleanly before release, recording exact CLI switches alongside archived proof output.
4. **[Low] `Byte_Strings.MAC_Input` Injectivity Unproved in SPARK** ([`ada/byte_strings.ads`](ada/byte_strings.ads#L13-L15))
   - **Evidence:** `gnatprove.out` shows `Byte_Strings.MAC_Input` and `With_Field` prove `0` functional checks (`Append` proves 3 AoRTE checks); GNATprove relies only on congruence of `MAC_Input`, while injectivity is established by manual inspection.
   - **Fix:** Add ghost lemmas proving `Value(A & B) = Append(Value(A), Value(B), B'Length)` and `Value(A) = Value(B) => A = B`, or clarify in `README.md`.
5. **[Low] Missing `H'Length` Preconditions & Empty-`H` Guards in `Sodium_Provider.Encrypt`/`Decrypt`** ([`ada/sodium_provider.ads`](ada/sodium_provider.ads#L28-L69), [`ada/sodium_provider.adb`](ada/sodium_provider.adb#L55-L67))
   - **Evidence:** `Sign_Frame` guards `H'Length = 0` with `Dummy'Address`, while `Encrypt` and `Decrypt` pass `H'Address` directly without length preconditions (safe via `Records`, unsafe for arbitrary Ada callers).
   - **Fix:** Add `H'Length <= Header_Buffer'Length` (or `H'Length > 0`) preconditions and consistent empty-`H` address guards.
6. **[Low] Unasserted Ada-to-C Representation Assumptions & Missing `runtime.adc` in Provider Tests** ([`ada/rspa_format.ads`](ada/rspa_format.ads#L6), [`tests/ada/provider_tests.gpr`](tests/ada/provider_tests.gpr#L7-L10))
   - **Evidence:** `Bytes` declares `Component_Size => 8` without compile-time checks on `System.Storage_Unit = 8`, `Bytes'Alignment = 1`, or `Size'Size mod 8 = 0`; `provider_tests.gpr` omits `runtime.adc` and `-fstack-protector-strong`.
   - **Fix:** Add `pragma Compile_Time_Error` assertions in `Record_ABI`/`Sodium_Provider` and mirror `runtime.adc` + `-fstack-protector-strong` in `provider_tests.gpr`.
7. **[Low] `tools/verify.ps1` Does Not Assert Zero `pragma Assume` or `Justified` Checks** ([`tools/verify.ps1`](tools/verify.ps1#L21-L25))
   - **Evidence:** GNATprove exits `0` even if a future edit adds `pragma Assume` or `pragma Annotate (GNATprove, Intentional, ...)`.
   - **Fix:** Parse `$report` in `verify.ps1` to assert `Analyzed 6 units`, `0` Justified, `0` Unproved, and `0` `pragma Assume`.
8. **[Info] Unwiped 4,133-Byte Stack `Header_Buffer` Containing AAD** ([`ada/records.adb`](ada/records.adb#L9-L125))
   - **Evidence:** `H : constant Header_Buffer` is never erased before return; benign for public AAD, notable if callers place sensitive metadata in AAD.
   - **Fix:** Convert `Header` to a procedure with `out Header_Buffer` and call `Erase (H)` on exit if AAD confidentiality on the stack is ever required.

---

### 3. Rust API, Memory Safety, Concurrency & FFI / C ABI Audit

**Files Audited:** [`src/lib.rs`](src/lib.rs), [`src/ffi.rs`](src/ffi.rs), [`src/ffi/tests.rs`](src/ffi/tests.rs), [`tests/public_api.rs`](tests/public_api.rs), [`ada/record_abi.ad{s,b}`](ada/record_abi.ads), [`ada/sodium_provider.adb`](ada/sodium_provider.adb), plus release `records.o`/`record_abi.o`/`rspa_format.o`/`sodium_provider.o` disassembly.

#### Findings & Fixes

1. **[High] ISO C UB — Unconditional Zero-Length `memmove(0x1_or_NULL, scratch, 0)` in `rspa_open_record`** ([`ada/records.adb`](ada/records.adb#L54-L56), [`ada/record_abi.adb`](ada/record_abi.adb#L125-L141), [`src/ffi.rs`](src/ffi.rs#L341-L355))
   - **Evidence:** Disassembly of `records.o` (`0xb3e..0xb91`) confirms GNAT 15.2 `-O2` compiles `Output (1 .. Written) := Scratch (1 .. Written)` into an unconditional `call memmove` even when `Written = 0`, passing Rust's dangling `0x1` (`&mut []`) or C's `NULL` (`Dest = NULL, Dest_Cap = 0`, tested in [`src/ffi/tests.rs`](src/ffi/tests.rs#L125-L140)). Passing `NULL` or an invalid pointer to `memmove` violates ISO C §7.24.1p2 even for `n == 0`.
   - **Fix:** Guard `if OK and then Written > 0 then Output (1 .. Written) := Scratch (1 .. Written); end if;` in `ada/records.adb:54-56`; bind zero-length overlaid array views in `ada/record_abi.adb` to a local `Dummy : aliased Byte := 0;` address; guard `if !bytes.is_empty()` in `ffi::erase`.
2. **[Medium] `Locked::zeroed` OS Quota Exhaustion (WER 512-Entry Cap / `VirtualLock`) Misreported as `InvalidRecord`** ([`src/ffi.rs`](src/ffi.rs#L106-L125), [`src/ffi.rs`](src/ffi.rs#L333-L378))
   - **Evidence:** Windows caps `WerRegisterExcludedMemoryBlock` at 512 entries/process and `VirtualLock` at working-set quota (~200 KB). Both `ffi::open` (`L333`) and `ffi::open_owned` (`L378`) map `Locked::zeroed(...).map_err(|_| InvalidRecord)?`, misreporting authentic records as tampered under high key/buffer concurrency.
   - **Fix:** Distinguish cryptographic rejection from local resource failure (e.g., `enum OpenError { InvalidRecord, ResourceUnavailable }`) and consider pooling/sub-allocating `Keys` inside a shared locked/WER-excluded region.
3. **[Medium] `Budget::Persistent` Does Not Poison `Sealer` After Detecting Rollback/Duplication** ([`src/lib.rs`](src/lib.rs#L132-L151), [`tests/public_api.rs`](tests/public_api.rs#L195-L207))
   - **Evidence:** Returning a duplicate or regressed slot (`slot <= last`) rejects only that single call; the next call succeeds if the store returns any value `> last` (explicitly asserted in `tests/public_api.rs:197-207`).
   - **Fix:** Permanently poison `Budget::Persistent` (`last_slot = Some(u64::MAX)` or `poisoned = true`) on any observed `slot <= last`.
4. **[Medium] No Public `key_id()` Derivation or Accessor API** ([`src/lib.rs`](src/lib.rs#L94-L113), [`src/ffi.rs`](src/ffi.rs#L176-L189))
   - **Evidence:** `pub type KeyId = [u8; 16]` is public, but `ffi::key_id` is private. Callers cannot pre-register a new persistent key's `KeyId` in `UsageStore` before first `seal()`, encouraging auto-create-on-miss stores that defeat missing-state rollback protection.
   - **Fix:** Expose `pub fn key_id(master: &[u8; 32]) -> Result<KeyId, KeyError>` and/or `Sealer::key_id(&self) -> Option<KeyId>`.
5. **[Low] Per-Call `sodium_init()` Global Lock Contention & Missing `rspa_nativeinit()` Guard** ([`ada/record_abi.adb`](ada/record_abi.adb#L10-L172), [`ada/rspa.gpr`](ada/rspa.gpr#L8-L9))
   - **Evidence:** All four `Record_ABI` exports call `sodium_init()`, acquiring Windows' global libsodium `CRITICAL_SECTION` twice per valid open (`rspa_check_outer` + `rspa_open_*`). Raw C callers also have no `rspa_nativeinit()` guard (`Library_Auto_Init = "false"`).
   - **Fix:** Add an atomic fast-path flag in C before falling back to `sodium_init()`, and either ship a C header declaring `rspa_nativeinit()` or mark the symbols crate-private.
6. **[Low] Declarative-Part Code Outside `exception when others => Abort_Process` in `Record_ABI`** ([`ada/record_abi.adb`](ada/record_abi.adb#L64-L160))
   - **Evidence:** `Cap`, `Wipeable`, `Count_OK`, and `Overlap` calls execute in the declarative part before `begin`; any Ada exception during declarative elaboration bypasses the subprogram's own handler and unwinds into Rust/C (UB).
   - **Fix:** Move all declarations and helper calls into an inner `declare ... begin ... end;` block inside the outer `begin ... exception when others => Abort_Process; end;` barrier.
7. **[Low] `OnceLock<bool>` Permanently Latches Transient `sodium_init()` Failure** ([`src/ffi.rs`](src/ffi.rs#L82-L91))
   - **Evidence:** A single transient `sodium_init() == -1` caches `false` for the entire process lifetime; `sodium_version_string()` is not null-checked before `CStr::from_ptr`.
   - **Fix:** Run `rspa_nativeinit()` via `Once`, retry `sodium_init()` until it succeeds (caching success in an `AtomicBool`), and guard `!ptr.is_null()`.
8. **[Low] Writable Immutable Secrets (`sodium_mprotect_readonly`) & Borrowed `&[u8; 32]` Key Imports** ([`src/ffi.rs`](src/ffi.rs#L95-L152), [`src/lib.rs`](src/lib.rs#L65-L92))
   - **Evidence:** Immutable `Keys.enc`/`Keys.mac` and `Plaintext` remain `PAGE_READWRITE`; `from_persistent_key`/`from_key` take raw pageable `&[u8; 32]`.
   - **Fix:** Transition immutable `Locked` buffers to `sodium_mprotect_readonly` (restoring read/write before `sodium_memzero` in `Drop`) and consider an owned `MasterKey(Locked)` input type.
9. **[Low] API Extensibility & Error Sharp Edges** ([`src/lib.rs`](src/lib.rs#L24-L33), [`src/lib.rs`](src/lib.rs#L97-L153))
   - **Evidence:** `SealError` lacks `#[non_exhaustive]`; `StoreError`/`InvalidRecord`/`KeyError` are constructible unit structs dropping underlying causes; `last_slot` is per-handle only.
   - **Fix:** Add `#[non_exhaustive]` to `SealError`, use private fields on error types, and allow `StoreError` to carry diagnostic context.
10. **[Info] Double Outer-HMAC, Unwiped AAD Stack, & Pre-`initialize` `ffi::erase`** ([`src/ffi.rs`](src/ffi.rs#L191-L377), [`src/file.rs`](src/file.rs#L161))
    - **Evidence:** `file::decrypt` can call `sodium_memzero` via `check_eof` before `ffi::initialize()` (safe because `sodium_memzero` is stateless, though undocumented).

---

### 4. Windows OS, Filesystem I/O, Process Hygiene & CLI Audit

**Files Audited:** [`src/file.rs`](src/file.rs), [`native/windows_output.c`](native/windows_output.c), [`src/bin/rspa-file.rs`](src/bin/rspa-file.rs), [`src/ffi.rs`](src/ffi.rs), [`src/lib.rs`](src/lib.rs), [`tests/file_cli.rs`](tests/file_cli.rs).

#### Findings & Fixes

1. **[High] Raw Unencrypted 32-Byte Master Key Stored on Disk Without DPAPI or Passphrase Wrapping** ([`src/file.rs`](src/file.rs#L148-L171))
   - **Evidence:** `key.write_all(master.as_key())` writes bare raw key bytes. Despite the `SE_DACL_PROTECTED` user-only DACL, any same-user process (browsers, scripts, OneDrive/Dropbox sync running under the user's SID) has `FILE_ALL_ACCESS`, `SYSTEM`/`SeBackupPrivilege` (VSS, backups, AV/EDR) bypasses the DACL, and a 32-byte file resides inline inside its 1024-byte NTFS MFT record (surviving deletion/abort after `sync_all()`).
   - **Fix:** Add authenticated key-file wrapping using libsodium `crypto_pwhash` (Argon2id) for portable passphrase keys and/or Windows DPAPI (`CryptProtectData`) for machine-local keys, with a versioned header and `KeyId`; keep raw-key mode opt-in with explicit warnings.
2. **[Medium] TOCTOU Race in `with_disk_path` — `FILE_READ_ATTRIBUTES` Bypasses NT `IoCheckShareAccess`** ([`src/file.rs`](src/file.rs#L12-L83))
   - **Evidence:** Ancestor directories are pinned with `.access_mode(READ_ATTRIBUTES).share_mode(SHARE_READ)`. On Windows NT, metadata-only opens (`0x80`) register **no share locks**. Between the `REPARSE_POINT` attribute check (`L77`) and `open(&full)` (`L82`), a concurrent writer on an empty parent directory can call `FSCTL_SET_REPARSE_POINT` in place, redirecting the full-path leaf open through an injected junction.
   - **Fix:** Use handle-relative traversal via `NtCreateFile` (`OBJECT_ATTRIBUTES.RootDirectory` + `FILE_OPEN_REPARSE_POINT`), or pin directories with `FILE_LIST_DIRECTORY | SYNCHRONIZE` (omitting `FILE_SHARE_DELETE`) and verify the opened leaf's canonical path/file ID via `GetFinalPathNameByHandleW` / `GetFileInformationByHandle`.
3. **[Medium] Path Validation Runs Before `std::path::absolute`, Permits UNC/SMB Coercion, & Omits `GetFileType`** ([`src/file.rs`](src/file.rs#L48-L67), [`native/windows_output.c`](native/windows_output.c#L45-L75))
   - **Evidence:** `path.components()` runs before `std::path::absolute(path)`, skipping prefix/component validation for inherited CWD prefixes (e.g., `\\?\Volume{...}\` or UNC CWDs). `Prefix::UNC`/`VerbatimUNC` are explicitly permitted (`L53-L57`), enabling SMB/NTLMv2 auth coercion and unencrypted SMB key transit. Neither `open_input` nor `rspa_create_output` verifies `GetFileType(handle) == FILE_TYPE_DISK`.
   - **Fix:** Validate *both* raw `path` and resolved `full`; reject `Prefix::UNC`/`VerbatimUNC` for local-disk operation (especially `private = true`); assert `GetFileType(handle) == FILE_TYPE_DISK` on every opened handle.
4. **[Medium] Post-Publish `sync_all()` Gap & Cross-Filesystem Orphaned Key** ([`src/file.rs`](src/file.rs#L144-L154), [`native/windows_output.c`](native/windows_output.c#L48-L93), [`README.md`](README.md#L106))
   - **Evidence:** `sync_all()` runs *before* `ffi::publish(...)` (`FileDispositionInfoEx`), leaving the NTFS disposition-clear metadata change unflushed on abrupt power loss. Moreover, `rspa_create_output` arms `FILE_FLAG_DELETE_ON_CLOSE` on *non-private* ciphertext outputs too without checking volume capabilities; writing ciphertext to FAT32/exFAT while storing the key on NTFS permanently publishes `key` (`L152`) and then fails at `publish(&encrypted)` (`L153`), silently leaving an orphaned key.
   - **Fix:** Call `sync_all()` immediately *after* each `ffi::publish(...)` call; wrap `L153` errors with explicit notice that `key_path` was already published; clarify in `README.md:106` that *all* CLI outputs require `FileDispositionInfoEx`-capable volumes (NTFS / Win10 1703+).
5. **[Low] Private Outputs Omit `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`** ([`native/windows_output.c`](native/windows_output.c#L48))
   - **Evidence:** Restored plaintext uses `FILE_ATTRIBUTE_NORMAL`, allowing Windows Search (`SearchIndexer.exe`, running as `SYSTEM`) to bypass the user-only DACL and persist plaintext inside `Windows.db`.
   - **Fix:** Pass `private_file ? FILE_ATTRIBUTE_NOT_CONTENT_INDEXED : FILE_ATTRIBUTE_NORMAL` to `CreateFileW`.
6. **[Low] Process, Secret-Lifetime, & CLI Hardening Gaps** ([`src/file.rs`](src/file.rs#L137-L180), [`src/bin/rspa-file.rs`](src/bin/rspa-file.rs#L32-L35), [`Cargo.toml`](Cargo.toml#L15))
   - **Evidence:** `sealer`/`master`/`opener`/`plaintext` remain live across blocking disk I/O and `sync_all()`; `println!` panics on closed stdout pipe under `panic = "abort"` (skipping `Drop`); missing `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, `SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX)`, and application manifest (`asInvoker`, `longPathAware`); `--key` path is logged in Event ID 4688 and PowerShell `ConsoleHost_history.txt`.
   - **Fix:** Explicitly `drop(sealer)`/`drop(master)`/`drop(opener)`/`drop(plaintext)` immediately after last use; handle stdout `BrokenPipe` cleanly without panicking; add Win32 DLL/error-mode hardening and an app manifest at CLI startup.
7. **[Info] Windows CLI Test Coverage Gaps** ([`tests/file_cli.rs`](tests/file_cli.rs))
   - **Evidence:** Missing tests for DOS device names (`CON`, `NUL`, `COM1`, `CON.txt`), output/key junctions, UNC paths, trailing spaces/dots, long paths (`>= 260` WCHARs), and CLI exit codes `0`/`2`.
   - **Fix:** Add targeted CLI regression tests for each Windows path edge case.

---

### 5. Compiled Binary Hardening, Disassembly & Side-Channel Audit

**Artifacts Audited:** `target\release\rspa-file.exe` (1,399,808 B, PE32+ x86-64), active `target\release\build\rspa-record-23b19f97291dce88\out\obj\*.o`, `librspa_sodium_1022.a`, `librspa_ssp.a`, [`benches/tag_positions.rs`](benches/tag_positions.rs), [`tests/ada/provider_vectors.adb`](tests/ada/provider_vectors.adb), [`Cargo.toml`](Cargo.toml), [`ada/rspa.gpr`](ada/rspa.gpr).

#### Exact Verified Stack Frames (`rspa-record-23b19f97291dce88` / `rspa-file.exe`)

| Function | `rspa-file.exe` VMA | Stack Alloc | Saved Regs | Total Frame | `___chkstk_ms` | SSP Canary |
| --- | --- | --- | --- | --- | --- | --- |
| `records__check_outer` | `0x1400081d0` | `0x10a8` (4,264 B) | 64 B | 4,328 B | Yes | Yes |
| `records__open_private` | `0x140008490` | `0x1178` (4,472 B) | 64 B | 4,536 B | Yes | Yes |
| `records__open_record` | `0x140008ab0` | `0x98` (152 B) | 64 B | 216 B | No | No (delegates) |
| `records__seal_record` | `0x140008d00` | `0x1158` (4,440 B) | 64 B | 4,504 B | Yes | Yes |
| `rspa_frame_mac` | `0x140007080` | `0x1e0` (480 B) | 56 B | 536 B | No | Yes |
| `rspa_open_record` | `record_abi.o:0x460` | `0x108` (264 B) | 64 B | 328 B | No | Yes |

#### Findings & Fixes

1. **[Medium] Missing Control Flow Guard (CFG), Legacy `msvcrt.dll`, & Unprotected `libsodium` Stack Frames** (`target\release\rspa-file.exe`, `librspa_sodium_1022.a`)
   - **Evidence:** `objdump -p` shows `DllCharacteristics = 0x0160` (`GUARD_CF = 0x4000` absent, Load Config Directory `00000000`), `msvcrt.dll` + 26 `WS2_32.dll` imports, and `nm -u librspa_sodium_1022.a` confirms **0** `__stack_chk_*` references (only Ada/C `rspa_native` + `libgnat` carry stack canaries). Indirect calls (libsodium dispatch tables, `dyn UsageStore` vtables) lack CFG validation.
   - **Fix:** Rebuild `librspa_sodium_1022.a` from verified source with `-fstack-protector-strong`, evaluate `x86_64-pc-windows-gnullvm` (`lld --guard-cf` + UCRT) or MSVC for enterprise CFG needs, or keep the MinGW limitation explicitly documented.
2. **[Medium] `benches/tag_positions.rs` Statistical Methodology Masks Real Timing Leaks** ([`benches/tag_positions.rs`](benches/tag_positions.rs#L9-L67))
   - **Evidence:** Times 8 full `open_record` calls including `VirtualAlloc`/`VirtualLock`/`WerRegister*` syscalls per inner-AEAD check (tens of microseconds of kernel jitter drowning out 1–20 ns leaks), uses untrimmed sample variance (single OS preemptions shrink `|t|`), reports no effect-size CI / minimum detectable effect / TOST equivalence bound, and tests only byte 0 vs last byte (missing SIMD 16-byte lane boundaries and fixed-vs-random classes).
   - **Fix:** Benchmark primitives directly (or reuse a pre-allocated scratch buffer without per-call syscalls) using serialized `rdtsc`/`rdtscp`, apply `dudect`-style percentile cropping + Welch's $t$-test with 95% CI / MDE, and add SIMD lane-boundary & fixed-vs-random classes.
3. **[Low] Empty-Slice Dangling/NULL Pointer Passed to `msvcrt.dll!memmove`** (`records.o:0xb3e..0xb91`, `rspa-file.exe:0x140008c7e..0x140008cd1`, [`ada/records.adb`](ada/records.adb#L54-L56))
   - **Evidence:** Independently verified at `0x140008c7e..0x140008cd1` (`xor r8d, r8d; ... call memmove` with `rcx = 0x1` or `NULL`). (Corroborates **H-01** / Auditor 3 F-01.)
   - **Fix:** Guard `Written > 0` before the slice assignment in `ada/records.adb:54-56` and guard `!bytes.is_empty()` in `src/ffi.rs:191-194`.
4. **[Low] Unwiped Stack Key-Word Spills in `crypto_core_hchacha20` & Non-Production `crypto_auth_hmacsha512256_verify`** (`librspa_sodium_1022.a`)
   - **Evidence:** `core_hchacha20.o:0x5a, 0x63, 0x17f, 0x1a1` spills key words `k[6..7]` and ChaCha state to `[rsp+0x10..0x1f]` and returns at `0x231` without `sodium_memzero`. Non-production `auth_hmacsha512256.o:0x147..0x178` leaves 32 B expected tag and 416 B `hmacsha512_state` unzeroed (confirmed NOT used in production `rspa_frame_mac`, only in `provider_vectors.adb`). `crypto_verify_32` leaves the second 16 tag bytes in `xmm2`.
   - **Fix:** Continue avoiding `crypto_auth_hmacsha512256_verify` in production; if post-call stack/register forensics is in scope, scrub a small stack red-zone after AEAD calls and consider GCC `-fzero-call-used-regs=used` on native builds.
5. **[Low] `librspa_ssp.a` `__guard_setup` Uses Deprecated CryptoAPI with Predictable Static Fallback Canary** (`rspa-file.exe:0x14010d7c0..0x14010d848`)
   - **Evidence:** Calls `CryptAcquireContextA` (`0x14010d7f2`) + `CryptGenRandom` (`0x14010d81f`), silently falling back to static `0xff0a000000000000` (`0x14010d7fc..0x14010d805`) on failure.
   - **Fix:** Acceptable MinGW baseline, or provide a tiny custom fail-closed `__guard_setup` backed by `BCryptGenRandom` / `SystemFunction036`.
6. **[Info] Unconditional 4,133 B `Header_Buffer` Zeroing, Redundant `Combined` Pre-Zeroing, & Stale Build Dir** (`rspa_format.o:0x13e..0x16b`, `sodium_provider.o:0x381..0x394`)
   - **Evidence:** `rspa_format__header` runs `rep stosq` over 4,133 B twice per valid open (>8 KiB); `sodium_provider__encrypt` calls `memset(Combined, 0, len)` right before `C_Encrypt` overwrites it; stale `target\release\build\rspa-record-f82a966fde7b27be` remains on disk.
   - **Fix:** Remove redundant `Combined := (others => 0)` in `ada/sodium_provider.adb:53` (failed seals already erase `Wire`), consider streaming `Header` if stack writes matter, and run `cargo clean` before release builds.

---

### 6. Build System, Supply Chain, Reproducibility & QA Audit

**Files Audited:** [`build.rs`](build.rs), [`Cargo.toml`](Cargo.toml), [`Cargo.lock`](Cargo.lock), [`tools/setup.ps1`](tools/setup.ps1), [`tools/env.ps1`](tools/env.ps1), [`tools/verify.ps1`](tools/verify.ps1), [`ada/rspa.gpr`](ada/rspa.gpr), [`tests/ada/provider_tests.gpr`](tests/ada/provider_tests.gpr), [`.gitignore`](.gitignore), [`.gitattributes`](.gitattributes), [`LICENSE`](LICENSE), [`src/ffi/tests.rs`](src/ffi/tests.rs), [`tests/public_api.rs`](tests/public_api.rs), [`tests/file_cli.rs`](tests/file_cli.rs), [`tests/common/mod.rs`](tests/common/mod.rs), [`tests/ada/provider_vectors.adb`](tests/ada/provider_vectors.adb).

#### Findings & Fixes

1. **[High] Unverified Toolchain Binaries, `sodium.h` Headers, & Unhashed `libsodium.a` in `verify.ps1` / `build.rs`** ([`build.rs`](build.rs#L48-L94), [`tools/verify.ps1`](tools/verify.ps1#L4-L22), [`tools/env.ps1`](tools/env.ps1#L3-L6), [`tests/ada/provider_tests.gpr`](tests/ada/provider_tests.gpr#L12))
   - **Evidence:** `build.rs` pins `.a` archives (`libsodium.a`, `libgnat.a`, `libssp.a`) but never hashes `sodium/include/*.h` (included by `native/frame_mac.c`) or `gprbuild.exe`/`gcc.exe`, and leaves `GPR_PROJECT_PATH`/`C_INCLUDE_PATH`/`CPATH`/`GCC_EXEC_PREFIX` uncleaned. `tools/verify.ps1` never re-runs `setup.ps1`'s `Get-PackageDigest`, invokes bare `cargo`/`gprbuild`/`gnatprove` via `$env:Path`, and links unhashed `external("RSPA_SODIUM")` in `provider_tests.gpr`.
   - **Fix:** Invoke `setup.ps1` (or a `-VerifyOnly` check) at the start of `verify.ps1` and call `gprbuild.exe`/`gnatprove.exe` by full path; hash `sodium/include` (copying verified headers into `OUT_DIR/include`) + `gprbuild.exe`/`gcc.exe` in `build.rs`, strip compiler-override env vars, and assert tool paths exist in `tools/env.ps1`.
2. **[Medium] `tools/setup.ps1` Archive Extraction TOCTOU, Non-Atomic Cache, & Volatile `%TEMP%` Default** ([`tools/setup.ps1`](tools/setup.ps1#L3-L76))
   - **Evidence:** Verifies `$archive` hash (`L67`) then extracts by path (`L70/72`) into final `$dir` (leaving broken `$dir` wedging future runs on failure); omits `-LiteralPath` on `Test-Path $archive` (`L63`) and `--proto =https --tlsv1.2` on `curl.exe` (`L64`); defaults to `%TEMP%\rspa-tools`; retains dead `.installed` filter (`L35`).
   - **Fix:** Default to `$env:LOCALAPPDATA\rspa-tools`, download with `--proto =https --tlsv1.2` to a temp file, extract to a staging sibling dir, verify `Get-PackageDigest` on staging (removing `.installed` exemption), and atomically rename on success.
3. **[Medium] `tests/ada/provider_tests.gpr` Diverges from Production Hardening** ([`tests/ada/provider_tests.gpr`](tests/ada/provider_tests.gpr#L1-L14) vs [`ada/rspa.gpr`](ada/rspa.gpr#L1-L16))
   - **Evidence:** Omits `Local_Configuration_Pragmas use "runtime.adc"`, `-fstack-protector-strong`, and `-lssp`, and reuses `target/provider-tests` across runs without cleaning or verifying `RSPA_SODIUM`.
   - **Fix:** Align compiler/linker switches with `ada/rspa.gpr`, clean `target/provider-tests` in `verify.ps1`, and link a hash-verified copy of `libsodium.a`.
4. **[Medium] Unenforced `link-self-contained=yes` & Rust Toolchain Pin + Reproducibility Gaps** ([`tools/env.ps1`](tools/env.ps1#L7-L10), [`build.rs`](build.rs#L42-L94), [`Cargo.toml`](Cargo.toml#L1-L15))
   - **Evidence:** No `rust-toolchain.toml`, no `rust-version`, no `CARGO_ENCODED_RUSTFLAGS` check in `build.rs` (missing `link-self-contained=yes` silently links ambient MinGW CRT); `env.ps1` overwrites existing `RUSTFLAGS`; `OUT_DIR/obj` is never cleaned before `gprbuild`; no `--remap-path-prefix` / `-ffile-prefix-map`; `[profile.release]` omits `overflow-checks = true`; C files omit `-Wall -Wextra -Werror -D_FORTIFY_SOURCE=2`; `build.rs` links Windows `crypt32` on the host, preventing non-Windows cross-builds.
   - **Fix:** Add `rust-toolchain.toml` & `rust-version`, verify `link-self-contained=yes` and clean `OUT_DIR/{obj,lib}` in `build.rs`, enable `overflow-checks = true` in release profile, add `-Wall -Wextra -Werror -ffile-prefix-map` in `ada/rspa.gpr`, and append `--remap-path-prefix` in `env.ps1`.
5. **[Medium] Libsodium Audit Delta (`1.0.12`/`1.0.13` vs `1.0.22`) & Prebuilt Binary Provenance** ([`tools/setup.ps1`](tools/setup.ps1#L6-L11), [`README.md`](README.md#L237))
   - **Evidence:** All four native packages are downloaded as prebuilt GitHub release archives without Minisign signature verification or source builds; libsodium `1.0.22` is 9 minor releases past the 2017 audit.
   - **Fix:** Verify upstream Minisign signatures when updating pins (or compile libsodium from Minisign-verified source with pinned GCC) and audit the 5 used modules' `1.0.13 → 1.0.22` source diff.
6. **[Low] Missing Third-Party License Notices for Statically Linked Native Archives** ([`LICENSE`](LICENSE), [`build.rs`](build.rs#L100-L102))
   - **Evidence:** Binaries statically link `libsodium.a` (ISC license requiring copyright/permission notice in binary redistributions) and `libgnat.a`/`libssp.a` (GPL-3.0 + GCC Runtime Library Exception 3.1), with no `THIRD_PARTY_NOTICES` / `NOTICE` file; `LICENSE:189` retains the placeholder template.
   - **Fix:** Add `THIRD_PARTY_NOTICES.md` with libsodium's ISC notice and GNAT's GPL-3.0 + GCC Runtime Library Exception 3.1 notice, and reference it in `README.md`.
7. **[Low] Line-Ending & Ignore-File Hygiene** ([`.gitattributes`](.gitattributes), [`.gitignore`](.gitignore))
   - **Evidence:** Mixed CRLF/LF across source files under `* text=auto`; `/ada/gnatprove/` not in `.gitignore`.
   - **Fix:** Pin explicit `eol=lf`/`eol=crlf` rules in `.gitattributes` and add `/ada/gnatprove/` to `.gitignore`.
8. **[Info] `verify.ps1` Report & Lint Checks** ([`tools/verify.ps1`](tools/verify.ps1#L9-L25))
   - **Fix:** Assert `Test-Path -LiteralPath $report` and optionally run `cargo clippy --offline --locked --all-targets -- -D warnings`.

---

## Consolidated Missing High-Value Security Tests

1. **Direct C ABI (`ada/record_abi.adb`):**
   - Direct tests for `rspa_open_private` and `rspa_check_outer` (currently 0 direct tests): null keys/buffers, `Work` overlapping inputs, `Wire_Len != Work_Len + OVERHEAD`, valid outer + bad inner (non-empty and 0-byte empty).
   - Partial/mid-slice pointer overlaps exercising both `X <= Y` and `X > Y` branches of `Overlap` across `Scratch`/`Dest`/`Written`/inputs in `rspa_open_record` and `rspa_seal_record`.
   - Empty valid record + `null`/`&mut []` output (regression test for **H-01** `memmove` UB), and empty valid-outer/bad-inner record passed to `Opener::open` and raw `rspa_open_record(null, 0)`.
2. **Ada Provider Vectors ([`tests/ada/provider_vectors.adb`](tests/ada/provider_vectors.adb)):**
   - 0-byte `Message`/`Scratch`/`H`/`Cipher` vectors for `Encrypt`, `Decrypt`, `Sign_Frame`, `Verify_Frame`, plus explicit `Erase` test, multi-block RFC 4231 Cases 6 & 7, and BLAKE2b KDF KATs.
3. **Cryptographic KATs ([`src/ffi/tests.rs`](src/ffi/tests.rs), [`tests/common/mod.rs`](tests/common/mod.rs)):**
   - Independent complete-record KATs at `plaintext.len() = 257` and `65,536` (testing byte 2 of `BE32(C_Len)`) + `aad.len() = 4,096`; valid outer HMAC paired with tampered ciphertext, nonce, and AAD; deterministic `rspa-file` KAT.
4. **Rust API & Resource Limits ([`tests/public_api.rs`](tests/public_api.rs)):**
   - Small-stack thread tests (`stack_size(32 KiB / 64 KiB)`) running `seal`/`open`/`open_record` at `MAX_PLAINTEXT` + `MAX_AAD`.
   - `UsageStore` edge cases: slot `0` followed by `0`, `u64::MAX` lockout, oversized input asserting `reserve_next` is not called, and permanent poisoning after rollback (**M-05**).
5. **Windows CLI & Filesystem ([`tests/file_cli.rs`](tests/file_cli.rs)):**
   - Truncated (0-byte, 31-byte) key files; ADS on *all* input/output/key positions; directory junctions on output/key parent dirs; DOS reserved names (`CON`, `NUL`, `COM1`, `CON.txt`); trailing spaces/dots; UNC/PIPE rejection; long paths (`>= 260` WCHARs); valid-outer/bad-inner ciphertext to `rspa-file decrypt`; CLI exit codes `0`/`1`/`2`.

---

## Prioritized Remediation Roadmap

### Priority 1 — Fix Immediately (High Severity & Low-Effort Security Wins)
1. **H-01 (C UB):** Guard `Written > 0` before `Output (1 .. Written) := Scratch (1 .. Written)` in [`ada/records.adb`](ada/records.adb#L54-L56), bind zero-length overlays in [`ada/record_abi.adb`](ada/record_abi.adb) to `Dummy'Address`, and guard `!bytes.is_empty()` in `ffi::erase`.
2. **H-02 + M-15 (Supply Chain):** Re-verify tool tree digests at the start of [`tools/verify.ps1`](tools/verify.ps1), hash `sodium/include` + `gprbuild.exe`/`gcc.exe` in [`build.rs`](build.rs), call tools by full path, clean `OUT_DIR/{obj,lib}`, and align [`tests/ada/provider_tests.gpr`](tests/ada/provider_tests.gpr) with `ada/rspa.gpr`.
3. **M-01 + M-02 + M-03 + L-05 (Windows Filesystem):** Re-validate `full` after `std::path::absolute`, reject UNC paths, check `GetFileType == FILE_TYPE_DISK`, upgrade ancestor directory pins (or use handle-relative `NtCreateFile` + `GetFinalPathNameByHandleW` verification), add post-publish `sync_all()`, and add `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` on private outputs.
4. **M-05 + M-06 (Rust `UsageStore` / `KeyId`):** Permanently poison `Budget::Persistent` on observed `slot <= last`, expose `pub fn key_id(&[u8; 32])`, and document `RSPKID03` in `rust-spark-aead-design.md`.

### Priority 2 — Next Hardening Pass
5. **H-03 (Key-at-Rest Protection):** Add Argon2id passphrase wrapping and/or Windows DPAPI wrapping for `rspa-file` recovery keys.
6. **M-04 + L-04 + L-01 + L-02 + L-03 (Rust/Ada FFI):** Separate OS resource exhaustion (`Locked::zeroed` WER/working-set errors) from `InvalidRecord`, add `sodium_mprotect_readonly` for immutable secrets, use an atomic fast path before `sodium_init()` in `Record_ABI`, move `Record_ABI` declarations inside `begin ... exception`, and allow retrying transient `sodium_init()` failure.
7. **M-10 + M-11 + M-12 + L-09 (SPARK Proofs):** Tighten `README.md` proof claims (or add ghost order/precondition predicates), add suffix preservation to `Seal_Record`/`Open_Private`, assert zero `pragma Assume`/`Justified` in `verify.ps1`, and clean stale `target/` proof runs.
8. **M-14 + L-06 + L-13 (Timing, Process, Legal):** Upgrade `benches/tag_positions.rs` to syscall-free `rdtsc`/dudect methodology, drop secrets before disk syncs and handle `BrokenPipe` in `rspa-file`, add `THIRD_PARTY_NOTICES.md`, and expand the missing security test matrix.

### Priority 3 — Future Format / Architecture Evolution
9. **H-04 + M-07 + M-08 + M-09 (Format `0x04` / Protocol Layer):** Design hedged synthetic nonces or an MRAE successor (`0x04`) for VM-rollback resistance, directional channel constructors, a STREAM-style chunked wrapper for files > 64 KiB, and opt-in inner padding.
10. **M-13 + L-07 + L-08 (Binary Hardening):** Build `librspa_sodium_1022.a` from Minisign-verified source with `-fstack-protector-strong`, audit the `1.0.13 → 1.0.22` delta of the 5 linked modules, and evaluate a CFG-capable UCRT linker target.

---

## Trusted Computing Base (TCB) & Out-of-Scope Boundaries

- **Excluded from SPARK (`SPARK_Mode => Off`):** [`ada/record_abi.adb`](ada/record_abi.adb), [`ada/sodium_provider.adb`](ada/sodium_provider.adb), [`native/frame_mac.c`](native/frame_mac.c), [`native/windows_output.c`](native/windows_output.c), and all Rust code ([`src/`](src/)).
- **Prover & Toolchain TCB:** Stock libsodium `1.0.22` binary (exact-version independent audit absent; 2017 audit covered `1.0.12`/`1.0.13`), GNAT 15.2.0 / GCC / LLVM codegen, GNATprove 15.1.0 / Why3 / CVC5 / Z3 / Alt-Ergo, and Windows OS kernel/CSPRNG (`RtlGenRandom`).
- **Not Performed in This Read-Only Audit:** Dynamic fuzzing (`libFuzzer`/ASan/UBSan), live heap/minidump scraping, hardware `rdtsc`/cache-line side-channel profiling (`dudect`/`Binsec/Rel`), exhaustive disassembly of every AVX2/SSE2 SIMD kernel inside `librspa_sodium_1022.a`, or a mechanized cryptographic game proof (`CryptoVerif`/`EasyCrypt`) of the bespoke EtM-over-AEAD composition.
