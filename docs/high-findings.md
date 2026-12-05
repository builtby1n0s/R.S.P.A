# High findings in the December review

The findings are from the supplied AI review. The evidence below applies to the Windows x64 GNU build of this source tree.

| Finding | Change | Reproduction |
| --- | --- | --- |
| H-01, empty release | `Records.Open_Record` checks both successful authentication and a positive plaintext count before copying to the caller. Header construction skips the slice copy for empty AAD. The ABI maps each zero-length array view to a live local byte, and Rust skips the foreign erase call for an empty slice. | Run the public empty-record round trip and the direct ABI test with null zero-length views. Inspect the release `records.o` disassembly of `records__open_record` and the zero-count branch before the runtime copy. GNATprove checks the complete caller-output postcondition. |
| H-02, native inputs | Both Cargo's native build and the offline verifier hash complete pinned package trees, including the compiler, GPRbuild, their support files and the sodium headers. Verification also checks the prover tree. The Ada vector program links a fresh, hash-checked and write-locked copy of the sodium archive. The setup script locks each archive while hashing and extracting, verifies the staged tree, then publishes the directory. | Run `tools/setup.ps1` and `tools/verify.ps1`. Each completed verification session includes source-file hashes, compiler hashes, a report digest and a release executable digest in `verification.json`. The build assumes a trusted OS, build user, Rust installation and workspace. A malicious process running as that user can modify a live build or its evidence. |
| H-03, raw recovery keys | That revision wrote `RSPKEY01`. Current file keys use `RSPKEY03` and pass the same label to DPAPI as optional entropy. The file keeps its protected user-only DACL. Decryption also accepts the exact 32-byte legacy format. | The CLI tests check file ACLs and call the independent .NET DPAPI API to unwrap an actual generated envelope. Unit tests check recovered bytes, corrupted blobs and invalid envelopes. Record decryption authenticates the recovered key through both tags. |
| H-04, repeated random draws | The sender's third KDF subkey binds the reserved slot, 24 bytes of fresh randomness, AAD and plaintext into the 24-byte wire nonce. The sender consumes the slot before deriving the nonce. The wire layout and receiver algorithm support both old and new records. | The independent BLAKE2b fixture and repeated-randomness tests vary the slot, AAD, plaintext, random input and master key separately. The exact encoding is in the [design](../rust-spark-aead-design.md). |

**Key recovery.** DPAPI ordinarily requires the same Windows credentials and machine. A copied envelope alone is insufficient for recovery on another installation. Apps already running with the user's credentials may unwrap it. Old raw key files remain sensitive, including any prior copies or backups. The CLI does not rewrite existing keys. [Microsoft DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)

**Rollback.** Repeating both counter and random state with different record inputs now changes the nonce derivation input. A complete snapshot replay with identical inputs yields an identical record. The per-key cap still needs durable state outside the rollback boundary. This change has no independent security reduction for nonce misuse. [libsodium randomness and virtual machines](https://doc.libsodium.org/generating_random_data)

**Negative integrity checks.** In a separate cache fixture, replacing only `gcc.exe`, then only `gprbuild.exe`, then only `sodium.h` caused the build-time verifier to reject the corresponding package in each case. No modified executable was run. The original cache was preserved.

**Provider provenance.** The upstream Minisign signature over the BLAKE2b prehash of the MinGW archive and its signed trusted comment were verified against the signing key published in the libsodium installation guide. The authenticated archive SHA-256 is `1d99e0afaf27bce664249232e9dc628ae6bb7b49f0ab53ad6db372b028a35d9d`. A reviewer with Minisign can reproduce this independently using the two upstream release assets.

```powershell
minisign -Vm libsodium-1.0.22-mingw.tar.gz -P RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
```

The detached signature file must be alongside the archive under its upstream name, `libsodium-1.0.22-mingw.tar.gz.minisig`. The signature authenticates the distributed archive. An independent security assessment of the exact provider and composition remains outstanding. [Signing key](https://doc.libsodium.org/installation) · [Release assets](https://github.com/jedisct1/libsodium/releases/tag/1.0.22-RELEASE)
