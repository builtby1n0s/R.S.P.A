# Format 0x03 and RSPSTR01 assurance

## Record opening

Each invocation of `Verify_And_Decrypt` creates its own ghost Boolean initialized to false. Its nested verification routine captures the MAC key, nonce, AAD, combined ciphertext and supplied tag from that invocation. It sets the Boolean from the actual verifier return code. The only production raw decryption call is inside the nested decryption routine, whose precondition requires the Boolean. Both routines capture the same immutable inputs, including the slice bounds. The preflight check uses a separate invocation and cannot authorize decryption. GNATprove checks this ordering at the call site. The provider implementation and its return-code contracts form the cryptographic trust boundary. [Provider implementation](../ada/sodium_provider.adb) · [Provider contracts](../ada/sodium_provider.ads) · [Release and erasure contracts](../ada/records.ads)

The Ada HMAC binding feeds the header-length prefix, framed version and nonce length, nonce, AAD length and AAD as individual pieces. It then feeds the ciphertext prefix and ciphertext, followed by the inner-tag prefix and tag. The SPARK model describes the resulting byte string. The foreign binding uses the pinned libsodium init, update and final functions, checks their statuses, uses constant-time tag comparison, and wipes its 416-byte aligned state on exit. C static assertions validate the state size and alignment and both key and tag widths against the selected headers. The provider vectors check these bindings against a published XChaCha fixture, RFC 4231 and a valid-outer, invalid-inner record. [Framing model](../ada/byte_strings.ads) · [ABI assertions](../native/frame_mac.c) · [Provider vectors](../tests/ada/provider_vectors.adb)

With GNAT 15.2 and the library's release optimization and stack-protection flags, GCC `-fstack-usage` reported these individual static frames on Windows x64. Provider calls, Rust callers, ABI wrappers and the operating system add their own stack use.

| Compiled Ada routine | Bytes |
| --- | ---: |
| Records.Check_Outer | 192 |
| Sodium_Provider.Verify_Frame | 160 |
| Sodium_Provider.Sign_Frame | 640 |
| Sign_Frame.Feed | 64 |
| Records.Open_Private | 352 |
| Sodium_Provider.Verify_And_Decrypt | 304 |
| Decrypt_This_Frame, including contiguous AEAD AAD | 4,304 |
| Records.Seal_Record, including contiguous AEAD AAD | 4,512 |

The standalone outer verifier carries no 4,133-byte header buffer. The sum of the four listed outer-path frames is 1,056 bytes before entering libsodium. The one-shot AEAD still requires the complete header for inner decryption and encryption. Reproduce the per-routine measurement by setting fresh `RSPA_ADA_OBJ` and `RSPA_ADA_LIB` paths in the configured shell and running `gprbuild -f -p -P ada/rspa.gpr -cargs:Ada -fstack-usage`. The resulting `records.su` and `sodium_provider.su` give the compiler estimates.

## Runtime stream transitions

The Rust sender and receiver call the compiled SPARK routines for the following operations. The bridge borrows live, disjoint Rust slices for the duration of each call. [Runtime stream](../src/stream.rs) · [Rust bridge](../src/ffi/stream.rs) · [Ada bridge](../ada/stream_abi.adb) · [Proof contracts](../ada/stream_frames.ads)

| Operation | Checked rule |
| --- | --- |
| Start | The position is zero and the initial 40 chain bytes are zero. |
| Advance | For an authenticated or freshly sealed record, increment the index once, encode it as BE64 and copy the last 32 bytes of that exact wire into the chain field. Index 2²⁰ closes the reading budget. Rust inserts this 40-byte field after the domain, direction and stream ID. |
| Encode | Emit final flag, BE32 user length, unchanged user bytes and zero padding. The payload ceiling is 65,536 bytes and user data occupies at most 65,531. |
| Inspect | Require a reading state, available index, flag 0 or 1, a BE32 length fitting the payload and all-zero padding. A valid final flag sets the state to complete. Other accepted chunks keep it reading. |
| Failure and EOF | An invalid record makes the receiver rejected. A resource failure preserves its state and index for retry. A call after completion is rejected. EOF succeeds only from complete. |

Rust authenticates the record before calling the stream parser and exposing its user bytes. Returning one chunk permits a caller to read that prefix. The separate Rust file restore path additionally requires final and physical EOF, then syncs and publishes its staged Windows handle. These file and OS operations have runtime tests and Rust ownership checks. The SPARK theorem ends at the stream routines. [File reader](../src/file/reader.rs) · [Stream tests](../tests/stream.rs)

## Foreign memory

`Memory_Extents` checks non-null positive extents, representable final addresses, disjointness, count alignment, bounded output prefixes and exact private-open size. Its modular subtraction implementation of overlap is proved equivalent to comparing both closed intervals, with empty extents excluded and potentially overflowing upper bounds saturated. The production Ada adapter converts addresses to words and uses these decisions before creating imported views or wiping buffers. Allocation lifetime, actual backing extent, exclusive mutable access and protection against concurrent mutation remain caller obligations. [Arithmetic and contracts](../ada/memory_extents.ads) · [Overlap implementation](../ada/memory_extents.adb) · [Foreign views](../ada/record_abi.adb)

## Computational reductions

CryptoVerif 2.13 checks three single-record games under explicit assumptions about the actual component primitives. The adversary chooses its inputs adaptively and sees the entire record. It interacts with one uniformly generated, secret master in the confidentiality and integrity games. The commitment game lets it choose both masters. The following model symbols have the concrete byte interpretations below. `F` concatenates fields, each prefixed with its four-byte unsigned big-endian length. [Wire specification](spec-v2.md) · [CryptoVerif](https://bblanche.gitlabpages.inria.fr/cryptoverif/) · [AEAD property definitions](https://www.rfc-editor.org/rfc/rfc9771.html)

| Symbol | Concrete operation |
| --- | --- |
| kdf(master, id1/id2/id3) | libsodium 32-byte BLAKE2b KDF, context RSPKAE03, IDs 1, 2 and 3. |
| nonce04(s,r,a,m), derive_nonce | F(ASCII RSPNON04, BE64(s), 24-byte random draw r, AAD a, plaintext m). Compute keyed BLAKE2b with a 24-byte output under ID 3. |
| header03(n,a) | F(single byte 03, 24-byte nonce n, a). |
| xchacha, open_aead | XChaCha20-Poly1305-IETF with key ID 1, transmitted nonce and that exact header. Combined output is ciphertext followed by its 16-byte tag. |
| mac_frame(h,c), hmac | Split the last 16 bytes from combined output c. Compute HMAC-SHA-512 truncated to its first 32 bytes under ID 2 over F(h, ciphertext, inner tag). |
| Seal/Open arguments | The parsed wire tuple (n,c,t) represents 03 followed by n, c and the outer tag t. AAD travels separately. The runtime rejects malformed encodings and lengths before cryptographic acceptance. |

The models represent uniquely decodable byte encodings as typed constructors. The SPARK framing contracts and independent byte fixtures support this interpretation. CryptoVerif proves at the primitive-interface level. The correspondence to machine code, C/Rust FFI behavior, randomness generation and primitive security themselves are external to its proof. These games cover the current raw record writer and reader. Other KDF contexts, the public key-ID API, channel composition, file oracles, key exposure, side channels and snapshot-repeated randomness require their own modeling.

For the bounds below, Qe counts seal queries and Qd counts open queries. K is the BLAKE2b KDF PRF advantage at three labels. M is the truncated HMAC strong-unforgeability advantage at Qe sign and at most 2Qd verification queries in CryptoVerif’s bound. N is the 192-bit nonce-derivation PRF advantage at Qe queries. E is the nonce-respecting XChaCha20-Poly1305 IND-CPA advantage at Qe queries. The replay script logs the exact runtime and maximum-input-length arguments to every advantage function.

| Game | Checked adversary objective and bound |
| --- | --- |
| IND-CCA | Across all seal queries, distinguish a hidden bit selecting one of two equal-length messages with the same AAD. Open accepts arbitrary candidate tuples except exact challenge (wire, AAD) pairs. The adversary controls slots and each seal draws fresh independent randomness. Twice the guessing bias is at most 2(K + M + N + E + Qe²/2¹⁹²). At Qe = 2²⁰ the explicit nonce term, including the factor of two, is 2⁻¹⁵¹. [Game](../proofs/cryptoverif/indcca.ocv) |
| INT-CTXT | Produce an accepted (wire, AAD) pair absent from the sealing history. Previous outputs and their submitted plaintexts are known to the adversary. Success probability is at most K + M. The proof requires AEAD correctness and obtains integrity through the outer MAC. [Game](../proofs/cryptoverif/intctxt.ocv) |
| CMT-4 | Find two distinct (master, nonce, AAD, plaintext) openings of the same wire. The transmitted nonce is necessarily shared. The adversary can submit arbitrary keys, nonce, combined bytes, tag and both AADs. Successful deterministic decoding supplies both plaintext candidates. The bound is the sum of three collision-search advantages. They concern the fixed ID-2 KDF projection on chosen masters, full SHA-512 on the HMAC inner inputs, and the first 32 bytes of SHA-512 on the HMAC outer inputs. [Game](../proofs/cryptoverif/cmt4.ocv) |

For CMT-4 the model expands HMAC. The 32-byte MAC key takes 96 trailing zero bytes to fill one SHA-512 block. The inner hash prefixes the framed message with that block XORed with 128 copies of 0x36. The outer hash prefixes the 64-byte inner digest with the key block XORed with 128 copies of 0x5c, then retains the first 32 digest bytes. These fixed-length prefixes uniquely determine the MAC key. The proof compares the two outer inputs first. Equality gives the same MAC key and inner digest. Comparing the corresponding inner inputs gives the same framed message or a full SHA-512 collision. Two masters yielding the same MAC key yield the remaining ID-2 KDF collision. [RFC 2104, HMAC definition](https://www.rfc-editor.org/rfc/rfc2104.html#section-2) · [HMAC-SHA-512 conformance vectors](https://www.rfc-editor.org/rfc/rfc4231.html)

These fixed-function collision assumptions include the adversary’s offline work. The two SHA-512 terms apply to the same public hash function on the indicated input domains. The reasoning uses a sum of collision advantages and requires no independence between hash calls. The conditional result supplies no numerical collision bound for the deployed BLAKE2b KDF or truncated SHA-512. A concrete commitment-bit rating remains open.

## Reproduction

```powershell
. ./tools/env.ps1
./tools/verify.ps1
python.exe tools/proof-mutations.py
./tools/verify-cryptoverif.ps1
```

The mutation suite takes an isolated source snapshot, requires a clean baseline, mutates a separate temporary copy per case and checks for the expected GNATprove diagnostic. It retains baseline and case logs in `target/proof-mutations`. The 15 cases cover call order, its successful witness, inner status, private and public wiping, byte release, version, wire size, destination bounds, field offsets, stream index and previous tag, padding, final state and overlap. The result measures sensitivity to these specific mutations. The CryptoVerif replay checks the Windows executable and standard assumption library hashes and saves the complete game transformations. The first run downloads the pinned 2.13 distribution to `target/verification-tools`. An existing verified installation can be supplied with `-CryptoVerif`. [Mutation driver](../tools/proof-mutations.py) · [Computational proof replay](../tools/verify-cryptoverif.ps1)
