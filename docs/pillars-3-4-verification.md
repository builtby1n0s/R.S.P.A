# Pillar 3 and 4 release verification

This report covers the Windows x64 release candidate for the formal-proof and Windows-hardening roadmap items. The previous key-custody gate is recorded in the [Pillar 2 report](key-custody.md#verification-on-windows).

The combined gate exited successfully on December 4, 2026, at 10:30 p.m. Eastern. Its local receipt is `target/proof/814152379bac47a1813c1d725f1567f0/verification.json`. The verified executable has SHA-256 `6CDF67FF6C0A0E5227F71771DF481BB9D2349849790D925642B253EFDA291D2C`. A separate clean build matched all 94 verification inputs by SHA-256. The command transcript is in `target/pillars-3-4-verification.log`.

| Evidence | Observed result | Scope |
| --- | --- | --- |
| Built | A fresh source-only snapshot compiled and linked the release CLI offline with zero warnings. It encrypted, verified and restored a two-frame file byte for byte. | Pinned Rust, GNAT, LLVM-MinGW and source-built libsodium on this Windows host. |
| Tested | 88 tests passed in debug and 88 in release, with zero failures or ignored tests. The release CLI also restored a file with a real TPM key. The independent record, file, recovery, paper-share, epoch and signed-archive fixtures matched. | Includes CLI publication decisions, caller-buffer preservation, Windows policies, key recovery and cross-process counter reservations. |
| Formally proved | GNATprove discharged 644 checks, 56 by flow analysis and 588 by provers. Zero justified, zero unproved and zero `pragma Assume` statements. Each of 15 deliberate mutations triggered its expected diagnostic. | Includes the per-call outer-before-inner gate, unchanged caller output on failed open, stream-state routines and address arithmetic. Foreign-provider behavior, valid memory and correct integration remain assumptions. [SPARK scope](formal-assurance.md) |
| Computational reductions | CryptoVerif 2.13 proved IND-CCA, INT-CTXT and CMT-4 for the modeled single-record construction under the stated assumptions. | The commitment reduction has three collision terms. A concrete commitment-bit rating and independent review of model-to-code correspondence remain open. [Games and bounds](formal-assurance.md#computational-reductions) |
| Binary and OS checks | The release image used UCRT and had 1,163 CFG targets, DEP, high-entropy ASLR and `DependentLoadFlags = 0x0800`. The parent-process test read the active mitigation flags. A separate test observed 544 locked buffers sharing 17 WER registrations. | GCC-built Ada lacks per-site CFG instrumentation. The mounted-volume test ran on local fixed NTFS. Physical qualification on Storage Spaces, VHDX, dynamic disks and BitLocker remains open. [Windows evidence](windows-hardening.md) |

An earlier parallel test run exhausted the Windows locked-memory quota during a maximum-size record test. The final pool locks live runs on demand and releases idle locked pages under pressure. Both final Cargo test runs passed at default concurrency. The 544-buffer stress test used an explicitly enlarged 8 MiB minimum working set in its own process. [Memory behavior](windows-hardening.md#protected-memory)

Whole-file EOF, syncing and the decision to publish staged plaintext are covered by the Rust type boundary and CLI tests. Independent professional review of the release remains outstanding. [Publication rules](spec-v2.md#6-output-state-and-evidence)

## Reproduce

From the configured project directory on a Windows machine with a TPM 2.0, run the following. The verifier creates a fresh directory under `target/proof` for its receipt, provider tests, proof report, reductions and mutation logs.

```powershell
$env:RSPA_REQUIRE_TPM = '1'
.\tools\verify.ps1 -ProofMutations -Python (Get-Command python.exe).Source
```

## Files changed since the Pillar 2 receipt

The following inputs were compared by SHA-256 with the Pillar 2 receipt `293c497911e046b098f78e56ac058d2b`. Source paths under each directory are relative to that directory.

| Directory | Added verification inputs | Changed verification inputs |
| --- | --- | --- |
| Project root | | `build.rs` |
| `ada/` | `memory_extents.adb`, `memory_extents.ads`, `stream_abi.adb`, `stream_abi.ads`, `stream_frames.adb`, `stream_frames.ads` | `record_abi.adb`, `records.adb`, `rspa.gpr`, `sodium_provider.adb`, `sodium_provider.ads` |
| `docs/` | `formal-assurance.md`, `windows-hardening.md` | `spec-v2.md` |
| `native/` | `gnat_ucrt.c`, `process_policy.c` | `frame_mac.c`, `record_entry.c`, `windows_output.c` |
| `proofs/cryptoverif/` | `cmt4.ocv`, `indcca.ocv`, `intctxt.ocv` | |
| `src/` | `ffi/arena.rs`, `ffi/stream.rs` | `bin/rspa-file.rs`, `bin/rspa-file/profiles.rs`, `ffi.rs`, `ffi/tests.rs`, `file.rs`, `file/epoch.rs`, `file/reader.rs`, `file/slots.rs`, `lib.rs`, `stream.rs` |
| `tests/` | `windows_host.rs` | `ada/provider_vectors.adb`, `file_cli.rs`, `paper_cli.rs`, `seek.rs` |
| `tools/` | `build-provider.ps1`, `libsodium-1.0.22.minisig`, `proof-mutations.py`, `verify-cryptoverif.ps1`, `verify-volume.ps1` | `bench-ciphers.ps1`, `check-pe.ps1`, `env.ps1`, `provenance.ps1`, `setup.ps1`, `verify.ps1` |

Documentation and notices outside the receipt's input set include edits to `README.md`, `SECURITY_AUDIT.md`, `THIRD_PARTY_NOTICES.md`, `docs/key-custody.md`, `docs/medium-findings.md` and `docs/pillar-cli.md`, plus this report and the new `licenses/LLVM.txt`.
