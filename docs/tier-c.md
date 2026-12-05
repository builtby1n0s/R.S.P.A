# Windows validation results

The final run covered release executable SHA-256 `BFFF91931DF052E2A85D77F89129C32689860CB26D421EFEEB164D73FD4BB113` on Windows x64 with an AMD Ryzen 9 7900X. The executable and native test builds used the pinned Rust 1.97.1, GNAT GCC 15.2 and LLVM-MinGW toolchains. The tests below use only public fixtures.

| Check | Inputs and result |
| --- | --- |
| Independent record and stream comparison | All **100,000,000** generated cases matched. Eight workers covered seeds 0 through 99,999,999 in 120.76 seconds including the supplemental public-API test. The suite split the cases into 12.5 million record cases across eight classes and 87.5 million compiled stream-parser cases. A separate 1,024-case check exercised the public Rust opener and two-frame receivers against an independent encoder. |
| Foreign buffer contract | A Rust caller exercised all four native ABI entries at six message sizes from 0 to 65,536, each with empty and maximum-size AAD. Lengths, sentinels and scratch erasure matched in all 12 round trips. Clang instrumented project C with ASan and UBSan. GNAT instrumented Ada with UBSan. The harness checks compiler callbacks in the objects and stops on diagnostics. The Rust caller, standard library and pinned upstream libsodium archive used ordinary code generation. |
| Synthetic dump scan | Two isolated copies of the test executable received no user keys or passphrases. DbgHelp captured the current process into an exclusive private delete-on-close file. A live heap control appeared in both snapshots. Three distinct 32-byte markers appeared while their guarded leases were live and disappeared after drop with the slab still mapped. This samples erasure in that process. WER registration counts and page lock behavior have separate tests. The capture does not establish universal erasure or OS-wide dump exclusion. |
| Threads and storage failures | 64 workers exercised a shared opener and independent senders. Windows supplied 65,536-byte stacks for both the 32 KiB and 64 KiB requests. The positive test provisioned an 8 MiB minimum working set for the test process. Injected Windows error 112 after a real staged plaintext write prevented publication and removed the staged file. Separate tests covered a real child process exiting between counter flushes, six writers reserving 144 distinct slots and rollback detection against an independently supplied floor. |

The independent oracle uses RustCrypto XChaCha20-Poly1305 and HMAC/SHA-512 with its own framing and stream decoder rules. Its Cargo manifest and lockfile are confined to the validation package. The shipping crate has zero third-party Cargo dependencies. The campaign is seeded and deterministic. Its totals count generated cases, including repeated categories and expected rejections. DPAPI truncation and malformed-header tests compare behavior with real Windows DPAPI recovery outside that count. [Oracle](../tests/tier_c/differential.rs) · [Foreign caller](../tests/tier_c/sanitized_io.rs) · [Synthetic fixture](../tests/tier_c/fixture_snapshot.rs) · [Counter semantics](usage-store.md)

## Timing and instruction data flow

The measurements used 20,000 randomized fixed/random pairs after warm-up, eight operations per sample, a pinned CPU and fenced RDTSCP. Both classes within a comparison used the same payload length. Pair differences are grouped into 100 blocks for the approximate 95% interval. The unit is timestamp-counter ticks per operation.

| Path and varying input | Welch t | Fixed minus random | 95% interval | Approximate difference detectable at 80% power |
| --- | ---: | ---: | ---: | ---: |
| Outer rejection, varying MAC key | 0.034 | 0.270 | −6.554 to 7.094 | 9.720 |
| Successful public Rust open through Ada and libsodium, varying sealed plaintext | −1.028 | −8.468 | −17.965 to 1.030 | 13.528 |

Both intervals include zero. These measurements leave smaller effects, other machines, other public lengths and other execution paths open. [Timing harness](../tests/tier_c/timing.rs)

The instruction check located `crypto_verify_16` and `crypto_verify_32` in the release PE using its matching link map. Triton propagated symbolic bytes from both tag buffers through the decoded instructions. The 16-byte comparison executed 26 instructions and the 32-byte comparison 37. Both returned the expected equality and mismatch results. The checks found straight-line control flow, tag-independent memory addresses and a return value dependent on the tags. The scope is these two compiled leaves. It provides no whole-program constant-time theorem. [Checker](../tools/check-tag-flow.py) · [Triton instruction semantics](https://triton-library.github.io/)

## Reproduce

Use a Windows x64 host, the configured project toolchain and Python with `triton-library==1.0.0rc4`. Fetch the locked test-only RustCrypto dependencies once if the Cargo cache is empty. The runner uses offline Cargo thereafter. Supply a PE and its matching build map. The local final run used `target/final-ae-01/builder-one`.

```powershell
. .\tools\env.ps1
cargo fetch --locked --manifest-path tests/reference-campaign/Cargo.toml
.\tools\verify-tier-c.ps1 -Executable target/final-ae-01/builder-one/rspa-file.exe -LinkMap target/final-ae-01/builder-one/rspa-file.map -Python (Get-Command python.exe).Source
```

Each run retains text results under `target/tier-c-runs`. The local receipt directory was `646fc8d89fef460f8e060cc4c46f394c`. The standalone sanitizer runner records its coverage in a separate fresh `target/sanitizers` directory. [Combined runner](../tools/verify-tier-c.ps1) · [Sanitizer build](../tools/verify-sanitizers.ps1)
