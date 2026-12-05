# Windows Tiers A–E release candidate

This report identifies the Windows x64 `rspa-file` executable with SHA-256 `BFFF91931DF052E2A85D77F89129C32689860CB26D421EFEEB164D73FD4BB113`. The format identifier for ordinary records remains `0x03`.

| Tier | What shipped | Evidence |
| --- | --- | --- |
| A · Windows workflows | Metadata inspection, authenticated user-supplied context, binary pipes with whole-file or chunk release, and deterministic directory packing with bounded extraction. | CLI tests exercise actual processes and pipes, malformed archives and cleanup after failure. [Commands and release rules](cli-workflows.md) · [Integration tests](../tests/workflows_cli.rs) |
| B · Library and bindings | Optional Cargo features and a versioned Windows DLL with eight C exports. The core still uses the hosted Rust runtime. | Library tests passed in all eight configurations, from the core alone to the full CLI. Independent callers passed in C, C++20, C#, Go and Python. [Feature matrix and ABI](bindings.md) · [Header](../include/rspa.h) |
| C · Adversarial verification | A locked independent test oracle, scoped compiler instrumentation, synthetic memory checks, concurrency and storage faults, timing and binary tag comparison checks. | 100,000,000 generated cases matched the oracle. A separate 1,024 cases used the public Rust API. The instrumentation and timing coverage, case mix and host limits are recorded with the results. [Tier C measurements](tier-c.md) |
| D · Build and release | Isolated offline builds, provider source and header review from the release link map, a signed file manifest and a two-runner CI workflow. | Two clean directories on one Windows host produced identical executable bytes. The final link map retained 70 provider objects. The source-delta inventory matched the regeneration from that map. Separate CI hosts still need qualification. [Release procedure](tier-d.md) · [Provider review](provider-delta.tsv) |
| E · Performance | Reusable locked record workspace and bounded parallel processing for seekable files. The Ada encryption output pre-clear was retained following measurement and fault tests. | On the measured host, four callers opening maximum-size records rose from about 10,235 to 17,300 records/s. Two admitted seek workers raised 32 MiB file throughput from 151 to 247 MiB/s. [Test conditions and full results](tier-e.md) |

## What the evidence covers

| Claim | Evidence and boundary |
| --- | --- |
| Built | Two builds used fresh source and object directories at different paths. Their SHA-256 matched the executable built by the proof-and-test run. The source and tool digests are recorded in the release receipts. |
| Works on the tested inputs | Debug and release each passed 101 tests. All three diagnostics omitted from ordinary runs were exercised separately. Existing vector, CLI, Windows TPM, ABI caller and differential checks ran against the configured Windows toolchain. |
| Properties formally proved | GNATprove discharged 644 checks, 56 by flow analysis and 588 by provers, with zero justified and zero unproved. No project Ada source contains `pragma Assume`. The record and stream contracts describe the release of plaintext, provider call order and stream-state transitions under their FFI assumptions. The three CryptoVerif games have their own published reductions and assumptions. [Formal scope](formal-assurance.md) |
| Plaintext publication | Rust's completion token gates the normal file publication path. Authentication of the final frame, physical EOF and sync precede publication. Windows and CLI tests exercise those decisions. Whole-file stdout buffers until completion. Explicit chunk mode can expose an authenticated prefix before a later failure. A crash during authenticated directory materialization can leave a private staging directory. [File and directory semantics](cli-workflows.md) |
| Independent assessment | The candidate has local engineering evidence. An external security review of the implementation, recovery workflow and cryptographic composition remains outstanding. |

Each fresh record key seals at most 1,048,576 records. At 65,531 user bytes per unpadded full chunk, the maximum is **64 GiB minus 5 MiB**. Smaller chunks, padding and archive metadata reduce the usable payload. Compromise of a file master permits decryption and forgery of that file. Files with independent masters remain protected while their own secrets remain safe. Deterministic epoch keys and static recovery material provide no forward secrecy against recovery of the master. [Format specification](spec-v2.md)

## Local signed candidate

The verifier issued its receipt at `2026-12-05T04:40:29Z`. All 15 deliberate proof mutations triggered their expected diagnostics. The 151 source and configuration digests in the receipt matched both clean builds and the final checkout. Both builders recorded this computer's Windows host name.

The detached Minisign signature covers the manifest of 21 artifacts. Verification passed again after moving the bundle to its final directory. A changed copy of the manifest failed signature verification. The disposable signing secret was deleted. The bundled public key identifies this local signing test. [Signed manifest](../target/final-ae-01/signed-candidate/SHA256SUMS) · [Verification receipt](../target/final-ae-01/signed-candidate/verification.json) · [Mutation results](../target/final-ae-01/signed-candidate/mutations-results.txt)

The packaged executable encrypted a 65,532-byte fixture into two frames, verified it with its associated data and restored the original bytes. Removing one byte from the ciphertext caused both verification and decryption to fail. The requested plaintext path remained absent. [CLI smoke test result](../target/final-ae-smoke.log)

To check this bundle again from the checkout, run the following in PowerShell.

```powershell
$bundle = 'target/final-ae-01/signed-candidate'
.\tools\verify-release.ps1 -Bundle $bundle -PublicKey "$bundle/test-signer.pub"
```
