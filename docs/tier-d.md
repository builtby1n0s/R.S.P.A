# Windows release engineering

The release target is the default-feature x64 Windows CLI. The signed manifest covers the executable, its link map, both builder receipts, verification evidence, the provider inventory and license notices. Each builder records its source hashes, compiler identity, executable hash and map hash. The CLI package uses detached Minisign signatures.

## Provider source delta

The 2017 assessment covered libsodium 1.0.12 and 1.0.13. This repository uses an internal, source-level delta review from the 1.0.13 commit `7d5d9204e515ce37cce6d5e5015a1f94d1d92492` to the 1.0.22 release commit `77e1ce5d6dee871c49ef211222ba18ef0c486bda`. The signed source tarball has SHA-256 `adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349`. [2017 assessment](https://www.privateinternetaccess.com/blog/wp-content/uploads/2017/08/libsodium.pdf) · [Upstream comparison](https://github.com/jedisct1/libsodium/compare/7d5d9204e515ce37cce6d5e5015a1f94d1d92492...77e1ce5d6dee871c49ef211222ba18ef0c486bda) · [Release notes](https://github.com/jedisct1/libsodium/releases/tag/1.0.22-RELEASE)

The CLI link map contains nonempty sections from 70 of 141 provider object files. Rebuilding the provider with Clang dependency recording reproduced archive SHA-256 `703c380fa91b05f49c914ea2bb37614859ce97d3a535765f0e6a7dba645fde98`. Those objects use 176 upstream files, including private headers, selected implementations and generated-version input. The inventory checks every input byte against its tagged Git blob and records its release SHA-256. Across these paths Git found 100 changed files, 51 added paths and 25 identical files. A moved or reorganized implementation can appear as an addition when Git cannot identify a rename. Each row identifies the contributing archive members. Signing checks that the map still contains precisely the reviewed member set. [Source inventory](provider-delta.tsv) · [Object-to-source join](../tools/review-provider.py)

| Surface | Changes and integration checks |
| --- | --- |
| XChaCha20-Poly1305 | The implementation now performs detached authentication and encryption locally using extended IETF ChaCha routines. HChaCha derives the subkey. Block zero supplies the Poly1305 key, payload encryption starts at counter one, and the tag includes padded AAD, ciphertext and both little-endian lengths. Opening computes and checks the tag before the acquire fence and decrypt. The HChaCha translation unit is byte-identical. Record vectors, tag rejection and scratch-buffer tests exercise the compiled default path. |
| HMAC and equality | HMAC-SHA-512 initialization checks null keys with nonzero lengths. The outer record tag takes the first 32 bytes of HMAC-SHA-512. The full temporary digest is wiped after truncation. The fixed-size comparison code now shares one implementation for 16, 32 and 64 bytes. Its x64 SSE2 path combines all lanes before forming the result. The Ada provider tests exercise the expected HMAC and reject modified tags. |
| BLAKE2b, KDF and stream records | The KDF C sources are byte-identical. They encode the subkey ID in the salt and the eight-byte context in the personalization field. BLAKE2b initialization, validation, reference compression and x86 SIMD backends changed. R.S.P.A uses those routines for key derivation, nonce generation and byte framing. Its own stream protocol chains authenticated records. The provider's separate secretstream API contributes no member to this CLI. Independent wire, KDF and stream fixtures exercise these boundaries. |
| SHA-256, Ed25519 and X25519 | The SHA-256/SHA-512 compression sources and ref10 implementation changed. The selected Ed25519 verification path checks scalar canonicality, point encodings and small-order points. Signed seek manifests exercise that API. The X25519 path uses the ref10 implementation. The suite includes the RFC 8032 empty-message vector and signed-container rejection checks. |
| Recovery and KEM | Argon2 gained fill-block changes and an AVX-512 backend. The portable-key path bounds the memory and iteration fields before entering Argon2id. X-Wing, ML-KEM768, SHA-3, SHAKE and Keccak add code beyond the baseline. The X-Wing combiner hashes both shared secrets, the ephemeral X25519 public value, the recipient X25519 public key and the label. The adapter checks provider status and fixed sizes. The project includes a deterministic provider known answer and recipient-slot round trips. |
| RNG, memory and CPU dispatch | Windows uses `SystemFunction036` through the upstream `RtlGenRandom` declaration. The sysrandom branch checks its representable size and treats OS RNG failure as misuse. Initialization populates CPU features, stirs the RNG, initializes secure allocation and selects implementations under a process lock. The x86 path checks CPU and OS vector-state support. Initialization retains AEGIS, Salsa, Poly1305, Argon2 and BLAKE2b dispatch targets and their fallback implementations. Their presence in the map establishes binary inclusion. Per-host tests exercise only the implementations selected on that CPU. |

This review traced the interfaces, relevant changes, failure paths and dispatch from the CLI into the pinned provider. It provides no independent audit of the new primitives or instruction-by-instruction assessment of SIMD and ML-KEM arithmetic. The source inventory includes project headers read by the compiler. System headers and compiler intrinsics come from the separately pinned LLVM package. [Provider build flags](../tools/build-provider.ps1) · [Native vectors](../tests/ada/provider_vectors.adb) · [Pinned tool trees](../tools/setup.ps1)

To refresh the inventory, supply an upstream Git repository containing both commits. Use a new output TSV, compare it with the checked-in inventory and review any differences.

```powershell
. .\tools\env.ps1
.\tools\build-provider.ps1 -Source "$env:RSPA_TOOLS\provider-src-1022" -Llvm "$env:RSPA_TOOLS\llvm-ucrt-20261202" -OutputDirectory target\provider-review -RecordDependencies
python.exe tools\review-provider.py --link-map target\builder-a\rspa-file.map --source "$env:RSPA_TOOLS\provider-src-1022" --repo C:\src\libsodium --objects target\provider-review --output target\provider-review\delta.tsv
```

## Build, compare and sign

Run setup on each Windows x64 host. Build the same source bytes in a new output directory on each host. The manual GitHub Actions workflow provisions two Windows runners and compares their artifacts. Two builds at different paths on one machine test path independence. A completed remote workflow provides the separate-host comparison. [CI workflow](../.github/workflows/reproducible-release.yml)

```powershell
rustup toolchain install 1.97.1-x86_64-pc-windows-gnullvm --profile minimal --no-self-update
.\tools\setup.ps1
powershell.exe -NoProfile -File tools\release-build.ps1 -Destination target\builder-a
powershell.exe -NoProfile -File tools\release-build.ps1 -Destination "target\another path\builder-b"
.\tools\compare-builds.ps1 -First target\builder-a -Second "target\another path\builder-b"
.\tools\verify.ps1 -ProofMutations
```

Use the verification session containing the receipt printed by the final command. Signing checks the source inventory in the receipt against the current checkout, both executable hashes against the proof receipt, the provider member set and the recorded proof evidence. A mismatch stops assembly before a signed bundle appears. The following example uses a disposable test key outside the checkout and marks the bundle as a local signing test.

```powershell
$proof = 'target\proof\<session printed by verify.ps1>'
.\tools\sign-release.ps1 -First target\builder-a -Second "target\another path\builder-b" -ProofSession $proof -Destination target\signed-test -TestSigning
.\tools\verify-release.ps1 -Bundle target\signed-test -PublicKey target\signed-test\test-signer.pub
```

For a publisher release, use `-SecretKey <external key file> -PublicKey <publisher public key>` in place of `-TestSigning`. Recipients verify with a public key obtained independently from the publisher. A bundled test public key only checks the local signing round trip. The scripts leave publication to the owner.

## Build isolation and installation recovery

Rust is pinned by toolchain, version and commit. The environment selects the matching Cargo and compiler executables and resets compiler overrides. Each clean build copies its recorded inputs, fixes their modification times, remaps source paths, runs Cargo offline with an empty Cargo home and uses new target and native object directories. Build-owned scratch directories hold native temporary files. GPRbuild normally places absolute linker search paths into its GNAT binder object. Cargo supplies its own library paths, so the build removes just the binder's `.GPR.linker_options` section. The PE check requires timestamp zero, ASLR, DEP, CFG and System32-only dependent loads. [Build driver](../build.rs) · [PE checks](../tools/check-pe.ps1)

Setup serializes concurrent writers for each tool root, verifies downloaded archives before installation and publishes completed package directories by rename. It cleans the active staging directory on failure. After abrupt termination the next installer reclaims only marked, installer-owned staging directories. A legacy root `.installed` stamp must contain the exact pinned archive digest. All other files, including nested stamps, enter the tree digest. `tests/setup-recovery.ps1` interrupts an installer, retries with a corrupt archive and checks that an unrelated directory survives. [Recovery regression](../tests/setup-recovery.ps1)
