# R.S.P.A. file and recovery verification

On December 4, 2026, the Windows x64 candidate passed the three gates in order. Streaming encryption and portable recovery were already implemented at the start of this run. The changes strengthened failure handling, tests and the byte-level specification. The comparison against the starting checkout found no changes under `ada/`.

| Gate | Command | Observed result |
| --- | --- | --- |
| Tier 1 · streaming | `cargo test --offline --locked` | 62 passed, 0 failed on the gate run. The first run encountered a locked-memory allocation error in a parallel unit test. |
| Tier 2 · portable recovery | `cargo test --offline --locked` | 62 passed, 0 failed with the additional recovery assertions. |
| Tier 3 · final tests | `cargo test --offline --locked` and `cargo test --offline --locked --release` | 63 passed, 0 failed, 0 ignored in each profile. Each comprised 35 library, 10 file CLI, 11 public API, 4 seek and 3 stream tests. Child-process checks count once. |
| Clean release | `cargo build --release --offline --locked` | Exit 0, zero compiler warnings. An empty build directory in a clean local checkout of the candidate sources produced the executable in 6.39 s. A separate release test then opened a known record through the public Rust API. |
| Independent file fixtures | `python tests/reference_v2.py --check` | `All v2 fixture bytes match the independent generator.` |
| Record proof | `.\tools\verify.ps1` | Exit 0. GNATprove reported 558 total, 30 flow, 528 prover, 0 justified, 0 unproved, and 0 `pragma Assume` statements. The native provider also passed all four printed vector checks. |

## What the evidence establishes

| Evidence | Property and limit |
| --- | --- |
| Formally proved | For every call satisfying the SPARK preconditions, failed `Records.Open_Record` sets `Written = 0` and preserves every byte of the caller's destination. The proof trusts the caller's live and disjoint buffers and the provider's specified writes, erasure and return codes. [Contracts](../ada/records.ads) |
| Checked by the Rust compiler | Whole-file restore moves the same staging handle through authenticated completion and successful flush before publication. In a disposable checkout, Rust rejected a bare stage and an unflushed completion with E0308. Trying to construct the private synced token produced E0603. [Reader](../src/file/reader.rs) · [Publisher](../src/ffi.rs) |
| Tested on Windows | A 1,100,000-byte file and inputs of 0, 65,531 and 65,532 bytes round-tripped. Both CLI readers rejected every one of the 207 strict prefixes of a two-frame fixture, as well as frame reordering, header or ciphertext changes, and trailing data. Rejected restores left no output. Legacy raw keys, DPAPI and Argon2id recovery, wrong passphrases, bounded KDF work, and rewrap of an existing backup were exercised. [CLI suite](../tests/file_cli.rs) · [Vectors](test-vectors-v2.md) |
| Tested at process exit | A child flushed the first authenticated chunk to NTFS and exited before file completion. Windows removed the stage. In a separate release-CLI run, terminating a 64 MiB restore after its staging name appeared also left no output. A subsequent verify and restore succeeded with plaintext SHA-256 `53533a909d7179bf06ded406612e4afd5bf53fe972658495580ab6ff2bc2f05d`. |
| Awaiting independent review | The file composition and commitment claims, parser, recovery workflow, Windows staging and compiled release still require independent review. The 558 checks apply to the SPARK core. The OS observations cover process exit on the tested NTFS system. Physical erasure and arbitrary power-loss behavior have no corresponding guarantee here. |

The dedicated-key payload ceiling for `RSPAFS01` is **2²⁰ × 65,531 = 68,714,233,856 bytes (64 GiB minus 5 MiB)**. The suite checks the exact arithmetic boundary and rejection one byte above it. Underfilled or padded chunks use the record budget faster. Anyone obtaining a file master can read and forge all its chunks. Other independently keyed files retain protection while their masters and unlock material stay secret. [Format and threat model](spec-v2.md)

## Changes in this run

| Files | Change |
| --- | --- |
| `src/file/reader.rs`, `src/file.rs`, `src/ffi.rs`, `src/file/seek.rs` | Require successful sync of the authenticated handle before calling the publisher. Clearing delete-on-close is its final fallible operation. Preserve the existing separate range-extraction authorization. Add the process-exit regression. |
| `src/ffi/tests.rs`, `src/file/epoch.rs`, `src/ffi.rs` | Give the tests that exercise large guarded allocations separate Windows process quotas. After reproducing intermittent allocation failures, 24 consecutive default-parallel library runs passed. |
| `tests/file_cli.rs` | Check passphrase argument rejection, wrong-passphrase status, verify and decrypt on envelope tampering, and fresh salts on rewrap. |
| `tests/reference_v2.py`, `docs/test-vectors-v2.md` | Provide read-only fixture regeneration checks and identify both the historical and current writers' known answers. |
| `docs/spec-v2.md`, `rust-spark-aead-design.md`, `README.md` | Align nonce transcripts with the current writer. Record the receiver and publication transitions, compromise assumptions and evidence. |
| `tools/verify.ps1`, `tools/provenance.ps1` | Build the release executable explicitly before inspecting it. Include the specification and the additional compiled-in fixture document in the source receipt. |
| `docs/tiers-1-3-verification.md` | Add this report. |

## Run artifacts

The working-tree receipt records Git HEAD `808b77bf01e2acd025586787f64e91de53d1adab` and marks the tree dirty. All 59 recorded input hashes, the executable hash and the proof report hash were checked against the final artifacts. A separate clean-checkout build used a local snapshot of these uncommitted candidate sources.

| Artifact | SHA-256 |
| --- | --- |
| Verified release `rspa-file.exe` | `FF4DE2308E39B24F70955C53C8558AAFE1E885EA4ACAAC1E5D4A2EED4E54798E` |
| GNATprove report | `EBF78F54B5A1E603FCA7B05679971387DCFBF0C94AA04A6693BF9FCB87964C2F` |
| Pinned libsodium archive | `5E5EFCBF20369A1B65DB07EC90A83E3E728B9059D5384D267EF770AC44DDEDAD` |

The local build directory retains the exact console outputs.

- `target/tiers-1-gate.log`, `target/tiers-1-gate-retry.log`, `target/tiers-2-gate.log`
- `target/tiers-3-verification.log`, `target/tiers-3-clean-build.log`
- `target/tiers-3-publication-types.log`, `target/tiers-3-release-interrupt.log`, `target/tiers-working-set.log`
- `target/proof/65375470750347ad9911d2212d866da5/verification.json` and `obj/gnatprove/gnatprove.out` in the same session

A new run of `tools/verify.ps1` creates its own receipt under `target/proof/`.
