# Cipher evaluations for Pillar One

## 1.5 · AES-256-GCM-SIV under accidental nonce reuse

**Decision.** Keep Format `0x03` for this release. AES-256-GCM-SIV is a candidate for applications where a VM rollback can repeat a nonce. Adopting it would require a pinned implementation, a distinct wire version and an independent review of the resulting composition. The pinned Windows libsodium archive exposes no GCM-SIV symbol. The offline evaluation used Python's `cryptography` binding to OpenSSL. [Record specification](spec-v2.md) · [AESGCMSIV provider API](https://cryptography.io/en/latest/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCMSIV)

AES-256-GCM-SIV accepts a 32-byte key and a 12-byte nonce and appends a 16-byte tag. Encryption needs two passes over the plaintext. A proposed integration would need its own nonce construction and usage bounds, buffering policy and authentication-before-release checks. Format `0x03` uses a 24-byte wire nonce and an independently keyed outer MAC. Substituting an inner AEAD would require fresh evidence for the outer framing, key commitment and provider assumptions. [RFC 8452 §§4–5, 9](https://www.rfc-editor.org/rfc/rfc8452.html#section-4)

**Compromise and reuse.** With a secret key, repeating the nonce can reveal that the AAD and plaintext repeated. The RFC gives quantitative bounds that depend on message sizes, total use and nonce repetitions. Its guidance still calls for fresh nonces. If the AEAD key is compromised, ciphertexts under it can be read and new valid inner tags can be produced. Compromise of a static R.S.P.A. recovery master exposes all data and derived keys for that file. Independently keyed files remain protected while their secrets remain private. Misuse resistance and deterministic key derivation provide no forward secrecy against master-key compromise. [RFC 8452 §9](https://www.rfc-editor.org/rfc/rfc8452.html#section-9)

Run the public fixtures offline from the repository root with Python and `cryptography` installed.

```powershell
python experiments/gcm-siv/evaluate.py
```

On December 4, 2026, Python 3.14.7, `cryptography` 50.0.1 and OpenSSL 4.0.2 matched the ciphertext and tag byte for byte and recovered the expected plaintext in three Appendix C.2 examples. They cover empty input, an eight-byte plaintext, and a sixteen-byte plaintext with nonempty AAD. Changing the key, nonce, AAD, ciphertext or tag individually raised `InvalidTag`. Repeating an identical tuple produced identical output. These checks establish provider behavior on the selected public examples. [Evaluation script](../experiments/gcm-siv/evaluate.py) · [RFC 8452 Appendix C.2](https://www.rfc-editor.org/rfc/rfc8452.html#appendix-C.2)

## 1.9 · AEGIS-256 and XChaCha20-Poly1305 throughput

**Decision.** The pinned archive's software AEGIS-256 backend was slower at every tested size. At 65,536 bytes per seal, throughput was 44.1 MiB/s for AEGIS-256 and 1,527.6 MiB/s for XChaCha20-Poly1305. A decision about accelerated AEGIS requires a measurement where the actual provider dispatch selects its AES-NI backend. Libsodium also documents side-channel limitations for its software fallback. [Libsodium AEGIS-256](https://doc.libsodium.org/secret-key_cryptography/aead/aegis-256)

The December 4, 2026 run used Windows 11 Home x64 build 26300 on an AMD Ryzen 9 7900X. GCC 15.2.0 compiled the benchmark with `-O2` for `x86_64-w64-mingw32`. The pinned libsodium 1.0.22 archive SHA-256 was `5e5efcbf20369a1b65db07ec90a83e3e728b9059d5384d267ef770ac44ddedad`. At runtime, libsodium reported AES-NI = 1 and AVX = 0. Disassembly of the linked selector showed that it requires both flags before selecting AES-NI. GDB inspection at the first AEGIS encryption after `sodium_init()` confirmed the dispatch pointer held `aegis256_soft_implementation`. The provider flags describe this binary's execution environment.

| Payload bytes | XChaCha seal (MiB/s) | AEGIS seal (MiB/s) | XChaCha open (MiB/s) | AEGIS open (MiB/s) |
| ---: | ---: | ---: | ---: | ---: |
| 64 | 157.1 | 6.1 | 157.4 | 6.1 |
| 1,024 | 1,026.5 | 32.0 | 1,016.8 | 31.7 |
| 16,384 | 1,497.5 | 43.3 | 1,494.1 | 43.0 |
| 65,536 | 1,527.6 | 44.1 | 1,520.9 | 43.5 |

The benchmark uses the combined-mode provider APIs and 32 bytes of AAD. Each cell reports the median of seven timed 8 MiB batches following one warm-up batch, alternating the order of the suites. Every seal uses a new nonce. The open loop repeatedly authenticates a cached valid ciphertext and checks the recovered bytes after the batch. Timing uses Windows QueryPerformanceCounter. This measures provider throughput on in-memory buffers. R.S.P.A. framing, outer HMAC, key recovery, disk I/O, concurrency and SPARK checks all fall outside the timed region. Neither the benchmark nor these functional tests establish constant-time behavior. [Benchmark source](../benches/cipher_profiles.c)

Run the benchmark on a Windows host with the repository's pinned native toolchain installed. The script verifies the dependencies before compilation.

```powershell
.\tools\bench-ciphers.ps1
```

The local run saved the provider table to `target/pillar1-aegis-evaluation.log`, the debugger observation to `target/aegis-dispatch.log` and the RFC fixture results to `target/pillar1-gcm-siv-evaluation.log`. [Benchmark runner](../tools/bench-ciphers.ps1)
