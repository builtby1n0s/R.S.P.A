# Security triage and remediation

This engineering review tracks the supplied AI-generated findings for the Windows Rust/SPARK checkout. The highest priority was to prevent a routine command from exporting a key under the wrong role or silently selecting the wrong recovery method. The second priority was to make directory verification and failed extraction match the CLI's promises.

| ID | Disposition in this checkout | How to check or interpret it |
| --- | --- | --- |
| U-01 | New DPAPI file, recipient and signing keys bind separate eight-byte purposes as optional entropy. Export of an untyped legacy file key first requires an authenticated backup. Backing up a legacy identity requires matching a trusted public key. | Run the legacy migration and portable identity restoration tests. An application running as the DPAPI user remains inside the trust boundary. |
| U-02 | A separated `--aad` rejects a following option as a missing argument. `--aad=` and `--aad=--literal` are explicit. | The CLI regression checks exit status, absence of both outputs and the actual portable key magic. |
| U-03 | Paper-key alphabet mapping scans all 32 candidates. The case policy and checksum remain compatible with the existing text vectors. | Use the independent Bech32m and recovery vectors. Whole-command constant time has no proof. |
| U-04 | The slot reader returns a common credential rejection across capsule, inner wrap and table authentication. | Tests compare the reported errors. Distinct credential technologies can have different runtimes. |
| U-05 | Directory extraction rejects an existing target, then creates a bounded, private tree inside one NTFS transaction after authentication and manifest validation. | The abrupt child-exit test writes and flushes a member before exit and checks an empty parent. The normal CLI test restores the complete tree. This requires transaction support on the destination. Microsoft recommends alternatives and flags future TxF availability as uncertain. [Microsoft TxF guidance](https://learn.microsoft.com/en-us/windows/win32/fileio/transactional-ntfs-portal) |
| U-06 | Both `verify-dir` and `decrypt-dir` parse the full manifest, including sibling collisions under Windows ordinal case-insensitive comparison. Transactional creation enforces the actual volume's rules on extraction. | A correctly authenticated stream containing colliding sibling names is rejected by both commands. |
| U-07 | Whole-file stdout spools the original ciphertext. Directory processing spools authenticated blocks under an ephemeral key. Temp files use temporary and delete-on-close attributes. | Whole-stream and directory tests cover empty and multi-frame reads. The result of a requested disk extraction is plaintext on the user's volume. |
| U-08 | New slot kinds 7 and 8 bind the header, ordinal and kind inside the passphrase and TPM capsules. | TPM OAEP uses an empty provider label and checks an encrypted context digest. Test on a real TPM with a matching and a different context. Legacy kinds remain readable. |
| U-09 | Kind 6 fixes the original Argon2id cost independently of writer defaults. Portable envelopes require a whole-KiB memory cost inside the configured bounds. | Rejected-cost tests check the KDF invocation count. |
| U-10 | Exhaustion from the durable counter maps to `BudgetUnavailable`. I/O errors retain their source. Equality compares the two documented failure categories. | The durable-store test commits the last available reservation before checking the public error mapping. |
| U-11 | `StreamReceiver::receive_all` checks finalization after its reader reports EOF. The file CLI uses it. | Incremental callers must stage their output and call `finish`. Dropping a bound Rust value cannot establish completion. |
| U-12 | Named `KeyPairPaths { public, private }` destinations are used for both signing and recipient generation. | Old positional entry points are deprecated for source compatibility. |
| U-13 | Help explains account-bound recovery, portable recovery, device loss and continued access via an old envelope. Typed portable identity backup and restore support signing and recipient identities. | Supplying a trusted public key verifies the restored identity. Loss of all independent recovery methods loses access. |
| U-14 | Seek verification and range extraction require `--signer PUBLIC` or `--allow-unsigned`. The signed flag must match the selected policy. | Tests exercise omitted policy, explicit unsigned and a trusted signer. |
| U-15 | The v1 header documents exact lengths, replay, ordering, argument order and caller ownership. `rspa_v1_memzero` provides caller-buffer erasure. | External C contract tests and the DLL export check exercise the additive symbol. |
| U-16 | New passphrases reject encoding artifacts and trailing ASCII spaces/tabs. Historical unlocks preserve exact input bytes. The CLI explains credential/format mismatches, and Rust offers public argument preflight. | Shell tests, reader-policy tests and `Opener::check_buffers` exercise separate argument and authentication cases. |
| U-17 | Stdout encryption finishes producing the ciphertext before publishing the key. A reported pipe failure re-arms deletion. | The closed-pipe regression checks the final status and key path. Process death between key publication and delivery still permits an orphan because stdout and NTFS have separate commit points. |
| U-18 | Secret equality uses libsodium. Recovery combines the consistency checks for supplied shares before deciding. | Paper recovery vectors and wrong-share tests exercise these paths. |
| U-19 | Checksum and GF(256) masks have explicit compiler barriers. | The local x64 release GF multiply executed 100 instructions with both operands symbolic and public branch and memory addresses in the Triton check. This is scoped to that routine and binary. Each compiler and target requires separate evaluation. |
| U-20 | For structurally valid padded frames the zero-padding scan visits the full public bucket length in the stream and epoch paths. | SPARK proves the predicate's result. Its proof does not cover machine timing, later copying or output length. |
| U-21 | Leases use random per-allocation guards, compare both ends and wipe the writable run before aborting on mismatch. The allocator prefers idle locked pages. The signing and nonce paths clear stack scratch. | Allocation and wipe tests cover reuse. A failure to restore page write access, abrupt termination or privileged capture still limits process-level erasure. |
| U-22 | New Ed25519 public files include a role header. Inspection accounts for epoch buckets and the actual minimum framed stream length of 78 bytes. | Older raw public keys remain readable. Inspection of an untyped 32-byte file cannot determine its role. |
| U-23 | Retained directory names, paths and collision keys share packed, locked, WER-excluded pages. Directory operations request up to an 8 MiB minimum process working set when the current minimum is smaller. Temporary conversion and enumeration buffers are wiped on ordinary release. | Filesystem metadata, OS copies and application memory observed while processing remain outside this guarantee. |
| U-24 | The public C bridge validates handle alignment and numerical range overlap before accessing caller outputs. | External C checks cover success, unchanged error output and handle/output overlap. The caller still supplies live handles and valid pointers. |
| U-25 | The internal stream bridge initializes the provider and checks numerical ranges, nulls, alignment and overlap before calling Ada. Nontrivial Ada adapters terminate on an unexpected exception. | Native boundary tests and the public stream tests cover empty, valid and rejected calls. The public DLL exports only the versioned record interface. |

ML-08 was closed during triage. Negative NTSTATUS failure detection, the stack guard exclusions and DPAPI's temporary OS allocation do not by themselves demonstrate a vulnerability. The allocation is wiped before release. Explicit incremental output, exclusive use of a sealer, a non-exporting generated key and public random nonce bytes retain their documented behavior.

## Evidence boundaries

Run `tools/verify.ps1` for the pinned provider, debug and release suites, release image, SPARK report and CryptoVerif models. Set `RSPA_REQUIRE_TPM=1` for the hardware gate. Run `tools/verify-bindings.ps1` for external caller tests and the export list. Security claims apply to the verified checkout and toolchain. Recovery workflows, Windows filesystem behavior and caller discipline have separate empirical evidence. Independent third-party review remains outstanding.

### Local Windows verification on 2026-12-05

| Check | Observed result |
| --- | --- |
| Build and integration | Release build completed without compiler warnings. Debug and release each passed 111 top-level tests with zero failures. The three opt-in release diagnostics also passed separately. |
| Native boundaries and interoperability | The provider passed XChaCha20-Poly1305 and RFC 4231 vectors. The instrumented native runner passed 12 record round trips. ASan and UBSan covered project C and UBSan covered Ada. Rust and the pinned provider were uninstrumented in this runner. External v1 callers passed in C, C++, Python, C# and Go. |
| Windows and recovery | Local NTFS round trip and truncation checks passed. TPM provisioning, device-backed unwrap and restore, wrong credentials, context mismatch, rejection and alias cleanup passed on this host. |
| Formal verification | GNATprove reported 657 checks (58 flow, 599 prover), zero justified, zero unproved and zero `pragma Assume`. The three existing conditional CryptoVerif record models replayed successfully. See the GNATprove contracts and the model assumptions for scope. |
| Artifact identity | The local release executable's SHA-256 is `528d380089895f453439beb64fc40f047b65e7b24716dd0c7e81719e24cc0f74`. The verification receipt matched this executable. |
| Outstanding assurance | Physical power-loss behavior on other storage devices, whole-application side-channel resistance and an independent human audit remain outside these results. |

## Changed files

| Area | Paths relative to this checkout |
| --- | --- |
| Ada | `ada/rspa.gpr`, `ada/sodium_provider.adb`, `ada/stream_abi.adb`, `ada/stream_abi.ads`, `ada/stream_frames.adb`, `ada/stream_frames.ads` |
| Native and ABI | `include/rspa.h`, `native/nonce.c`, `native/record_entry.c`, `native/windows_output.c` |
| Library and CLI | `src/lib.rs`, `src/ffi.rs`, `src/file.rs`, `src/stream.rs`, `src/usage_store.rs`, `src/bin/rspa-file.rs`, `src/bin/rspa-file/profiles.rs`, `src/bin/rspa-file/workflows.rs` |
| Rust FFI under `src/ffi/` | `archive_io.rs`, `arena.rs`, `c_api.rs`, `disk.rs`, `dpapi.rs`, `portable.rs`, `stream.rs`, `tpm.rs` |
| Workflows under `src/file/` | `archive.rs`, `archive/names.rs` (added), `epoch.rs`, `paper.rs`, `reader.rs`, `seek.rs`, `slots.rs`, `spool.rs` (added), `workflows.rs` |
| Tests and tools | `tests/bindings/caller.c`, `tests/file_cli.rs`, `tests/pillar_cli.rs`, `tests/public_api.rs`, `tests/seek.rs`, `tests/tpm-cli.ps1`, `tests/workflows_cli.rs`, `tools/verify-bindings.ps1` |
| Documentation | `README.md`, `docs/bindings.md`, `docs/cli-workflows.md`, `docs/high-findings.md`, `docs/key-custody.md`, `docs/seek.md`, `docs/slots.md`, `docs/spec-v2.md`, `docs/tpm.md`, `docs/triage-remediation.md` (added) |
