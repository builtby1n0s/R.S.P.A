# Authenticated encryption with Rust and SPARK

**Research design · PSIV (0x01), IETF ChaCha20-Poly1305 (0x02), and XChaCha20-Poly1305 (0x03)**

A standalone library seals one byte string and its public context into an authenticated record. Rust owns the key, nonce selection, and all memory that crosses the public API. SPARK Ada handles the record format and calls a cryptographic library for encryption and authentication. Its central contract is that the caller receives plaintext only after both authentication checks succeed.

Version 1 uses ChaCha20-Poly1305-PSIV, a published ChaCha variant designed to tolerate accidental nonce reuse. It incorporates a tag derived from the message into keystream generation. The proposed record format adds an outer HMAC with a separate key so the receiver can authenticate ciphertext before decryption. If the PSIV subkey leaks on its own, secrecy for that key is lost, but creating a new accepted record still requires the outer MAC key. Exposure of the master secret exposes both keys. The PSIV paper analyzes the core under an ideal-permutation assumption. The full composition needs its own cryptographic analysis. [PSIV paper](https://eprint.iacr.org/2025/222)

## Language ownership

| Component | Owner | Responsibility |
| --- | --- | --- |
| Public API and storage | Safe Rust | Own secrets, select a nonce according to the configured format, allocate bounded buffers, and expose authenticated output through a result type. |
| Language boundary | One private Rust FFI module and a small Ada adapter | Translate byte buffers and explicit lengths across a C ABI. Validate lengths before converting them to bounded Ada types. |
| Record format and plaintext release | SPARK Ada | Encode associated data, parse records, check lengths, call the provider to verify the outer HMAC, and copy plaintext out only after authenticated decryption succeeds. |
| Cryptography | Existing library with independent audit evidence | Provide key derivation, authenticated encryption and decryption, HMAC, and tag verification. Derive encryption and MAC subkeys once when constructing each key handle. |
| Reference implementation | Rust, in tests | For version 1, compare any candidate PSIV provider against the authors’ Rust implementation byte for byte. Each format also needs independent known-answer vectors for the complete record. |

The Rust crate links a GNAT-built library. The adapter exports two cryptographic operations, `seal_record` and `open_record`. Build and initialization glue handles any GNAT runtime setup required by the target before the first call. [Rust FFI guide](https://doc.rust-lang.org/nomicon/ffi.html) · [GNAT interoperability guide](https://docs.adacore.com/gnat_rm-docs/html/gnat_rm/gnat_rm/interfacing_to_other_languages.html)

## Which cryptography can be reused?

**Version 1 keeps nonce-misuse resistance as a requirement.** The PSIV authors publish a Rust reference and a C patch for libsodium 1.0.18. An independent audit of a concrete PSIV implementation could not be verified. Version 1 therefore remains a research format under the audited-library requirement. A review of stock libsodium cannot cover a separately published patch. [KU Leuven publication and reference code](https://rdr.kuleuven.be/dataset.xhtml?persistentId=doi:10.48804/PHGTNN)

**Two formats use libsodium’s public C interface.** Cryptography Engineering LLC’s assessment of libsodium 1.0.12 and 1.0.13 discusses the IETF and extended-nonce XChaCha20-Poly1305 modes, HMAC-SHA-512, and the BLAKE2b-based `crypto_kdf` interface. The library’s HKDF interface first shipped in 1.0.19. An exact-version audit claim requires matching the selected maintained release and backend to the report and establishing independent coverage of subsequent security-relevant changes. No current build has been qualified here. The Rust–SPARK adapter and this record composition need their own review. [Independent assessment, §§2–3.2](https://www.privateinternetaccess.com/blog/wp-content/uploads/2017/08/libsodium.pdf) · [HKDF version history](https://doc.libsodium.org/key_derivation/hkdf)

### IETF ChaCha20-Poly1305 with a counter (0x02)

| Operation | Library API and parameters |
| --- | --- |
| Provision a key | Use `crypto_kdf_keygen` for a fresh master key dedicated to this format and one sending direction. |
| Derive two keys | Use `crypto_kdf_derive_from_key` with the eight ASCII bytes `RSPKAE02`. ID 1 selects a 32-byte encryption key. ID 2 selects a separate 32-byte HMAC key. |
| Encrypt and authenticate | Use the IETF ChaCha20-Poly1305 AEAD with the 12-byte counter as nonce and `F(version, nonce, associated_data)` as authenticated data. Retain the whole 16-byte AEAD tag. |
| Add and verify the outer tag | Use libsodium’s HMAC-SHA-512 truncated to 32 bytes. The explicit APIs are `crypto_auth_hmacsha512256` and `crypto_auth_hmacsha512256_verify`. Authenticate `F(header, ciphertext, inner_tag)`. |

The byte order, framing function, limits, and outer-first verification order are the same as in the format below, with version byte `0x02` and the primitives in this table. Each opener accepts only its configured version. The application must enforce nonce uniqueness under each key, including across restores or live VM clones. Repeating an encryption key and nonce repeats the keystream and leaks the XOR of the plaintexts even when both outer HMACs are valid. A deployment that requires confidentiality through an undetected rollback must choose a misuse-resistant construction. [IETF AEAD API](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/ietf_chacha20-poly1305_construction) · [HMAC API](https://doc.libsodium.org/advanced/hmac-sha2) · [Key derivation API](https://doc.libsodium.org/key_derivation) · [RFC 8439, §4](https://www.rfc-editor.org/rfc/rfc8439.html#section-4)

A local API check with stock libsodium 1.0.18 round-tripped empty, short, and 64 KiB payloads. It also exercised a bad outer tag and a good outer tag paired with a bad inner tag. The derived keys and outer tags matched independent BLAKE2b and HMAC-SHA-512 calculations. This check exercised the C provider directly. The Rust–SPARK integration and its proofs remain design work.

### XChaCha20-Poly1305 with a sender-derived nonce (0x03)

Use libsodium’s authenticated `crypto_aead_xchacha20poly1305_ietf_encrypt` and `crypto_aead_xchacha20poly1305_ietf_decrypt` functions. Each record has one inner AEAD and one separately keyed outer HMAC. Select the format when constructing the key handle. A version mismatch or a failed tag check ends the operation with `InvalidRecord`. [XChaCha20-Poly1305 API](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction)

1. Provision a fresh master key for this format and writer. Derive 32-byte subkeys with libsodium’s `crypto_kdf_derive_from_key`, the eight ASCII context bytes `RSPKAE03`, and IDs 1 (encryption), 2 (outer HMAC) and 3 (sender-only nonce derivation).
2. Reserve a usage slot and draw 24 bytes from libsodium. The current sender hashes five length-prefixed fields in order using keyed BLAKE2b with the nonce subkey and a 24-byte digest. The fields are ASCII `RSPNON04`, the eight-byte big-endian slot, the random draw, AAD and plaintext. The receiver uses the transmitted nonce directly, including nonces generated by earlier senders. A snapshot that repeats every input can reproduce a record and reveal equality. [Byte-exact nonce specification](docs/spec-v2.md)
3. Form `header = F(0x03, nonce, associated_data)`, with `0x03` encoded as one byte. Pass the header as AEAD associated data and the nonce as the AEAD nonce. Split libsodium’s combined output into ciphertext and its trailing 16-byte tag. Compute the outer tag with `crypto_auth_hmacsha512256` over `F(header, ciphertext, inner_tag)`. Its verifier checks all 32 bytes.
4. Write `version || nonce || ciphertext || inner_tag || outer_tag`. The fixed fields occupy **73 bytes** (1 + 24 + 16 + 32). Accept records from **73 to 65,609 bytes**, with the same 64 KiB plaintext and 4 KiB associated-data limits. On opening, verify the outer tag first, then perform authenticated decryption into private workspace and release the result only on success.

**Public interoperability fixture.** All byte values below are hexadecimal. Use the public 32-byte master key `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`, associated data `637478` (ASCII `ctx`), and plaintext `68656c6c6f` (ASCII `hello`). The fixture fixes the nonce for reproducibility. The public Rust API chooses its nonce internally. Concatenate the five fields in the listed order to obtain the 78-byte record.

```text
version     03
nonce       000102030405060708090a0b0c0d0e0f1011121314151617
ciphertext  e8d9eb2727
inner_tag   f5a6808d51ab5c53828e28540904de06
outer_tag   be6d1bd25f4a5ff77a440d65a2aa0a22b1e034b619691f30d362102064105f6a
```

A local check against stock libsodium 1.0.18 matched the published inner AEAD test vector and exercised the full record format with empty, short, and maximum-size messages. Changing the version, key, associated data, or outer tag triggered rejection. A bad inner tag also triggered rejection when paired with a freshly computed valid outer tag. These checks exercise the provider and record calculation. The Rust–SPARK integration and its proofs remain design work. [XChaCha draft, Appendix A.3.1](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#appendix-A.3.1)

### Persistent key identifier

`key_id(master)` derives 16 bytes with libsodium `crypto_kdf_derive_from_key`, ID 0 and the eight ASCII bytes `RSPKID03`. Register this public identifier with the counter store at provisioning. An existing identifier with missing durable state is a provisioning error. The identifier permits offline checking of candidate master keys, as does an authenticated record. Use a uniform 32-byte master or perform password-based derivation separately with a salted, memory-hard password KDF.

### Ordered stream profile

`RSPSTR01` is an opt-in application profile layered on ordinary format-03 records. The stream encryption and MAC keys each come from a second 32-byte libsodium KDF derivation. Use the corresponding raw format-03 encryption or MAC subkey as the KDF master, ASCII context `RSPSTR01` and subkey ID 1 (initiator to responder) or 2 (responder to initiator). The sender shares the original key budget and nonce-hedging key across raw records and all streams. The sender chooses a fresh 24-byte stream ID. A receiver must obtain the expected ID independently or consult a durable registry to reject a whole stream replayed into a new receiver. Snapshot duplication can repeat stream IDs. Use a fresh independent master after rollback.

For each bounded record, concatenate these AAD fields in order. All integer fields below are unsigned big-endian.

| Field | Bytes |
| --- | --- |
| ASCII profile label | 8 (`RSPSTR01`) |
| Direction | 1 (1 for initiator to responder, 2 for reverse) |
| Stream ID | 24 |
| Zero-based index | 8 |
| Previous outer tag | 32 (initially all zero) |
| Application context | 0 through 4,023 |

The encrypted plaintext consists of one final flag byte (0 or 1), four bytes of user-data length, that many data bytes, then zero padding to the chosen payload size. The maximum user-data length is 65,531. Padding to a fixed payload size hides the exact data length inside that bucket. Record boundaries, bucket sizes, timing and the number of records are public. The transport supplies record boundaries.

A receiver starts at index zero with the expected direction, ID and context. It checks both tags, validates the encrypted length and zero padding, advances its expected index and previous tag, and returns that chunk. Authentication or framing errors reject the stream. A guarded-memory failure can be retried without advancing. At physical EOF the final record must have been received exactly once. An empty stream consists of a single empty final record. Defer irreversible actions until receiver finalization succeeds. This Rust profile has regression coverage and sits outside the SPARK proof of individual records.

For an interoperable single final record, take the public master bytes 0 through 31, stream ID bytes 0 through 23, nonce bytes 24 through 47, initiator-to-responder direction, context `test`, data `hi` and a 16-byte padded payload. A separate calculation used Python BLAKE2b, HChaCha20, ChaCha20-Poly1305 and HMAC-SHA-512. The Rust receiver opened the following wire bytes and accepted EOF.

```text
03
18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
0196a78b9700f40fb542619f71eabfbf
1679287f35cf124a1f24c13093fc70a3
7456b523d6ecec64bc8b7bd32f6671886b0290a66601a3ff11df4e4e2b3ca4fe
```

## Rust API

```rust
// Both handles have been provisioned with the same symmetric secret.
let record = sealer.seal(b"document/v1", b"example payload")?;
let clear = opener.open(b"document/v1", record.as_bytes())?;
assert_eq!(clear.as_bytes(), b"example payload");
```

`Sealer::seal(&mut self, aad, plaintext)` chooses the nonce internally according to the key handle’s format. The key and sealer types omit `Copy`, `Clone`, and secret-revealing debug output. `Opener::open(&self, aad, record)` returns an owned plaintext value on success and one public `InvalidRecord` error for malformed or unauthentic input. The application supplies the same public associated data on both calls.

Use a fresh, uniformly random 32-byte master secret per format and writer or sending direction. Versions 0x01 and 0x02 use counters. For a persistent key, all sending instances share a counter store tied to that key. Rust atomically reserves counters in durable storage **before** use. A crash can skip reserved numbers. A failed reservation stops sealing. Missing or known-rolled-back state for an existing counter key requires provisioning a fresh sending key. A mutable Rust handle serializes calls through that handle. Format 0x03 binds the usage slot into its sender-derived nonce.

Across all three formats, reserve at most 2²⁰ seal operations per key. The counter formats start at zero. For a persistent 0x03 key, reserve usage slots durably before sealing, optionally in batches, and bind the consumed slot into every nonce. A fresh per-session key can track its budget in memory if its sending lifetime ends with that session. The streaming file profile reserves five framing bytes per payload. A fresh key permits at most 65,531 user bytes per chunk times 1,048,576 chunks, or 64 GiB minus 5 MiB. Padding and smaller chunks reduce capacity. This cap is an engineering choice. Under version 0x01, a rollback that repeats the key, nonce, associated data, and plaintext produces an identifiable duplicate. Versions 0x02 and 0x03 require unique nonces under each key. For replay protection, the application can record accepted counters or authenticated record identifiers after successful opening.

## PSIV record format (0x01)

| Field in wire order | Size and encoding |
| --- | --- |
| Version | One byte, `0x01` |
| Nonce | 12 bytes, unsigned big-endian counter |
| Ciphertext | 0 to 65,536 bytes |
| Inner tag | 16 bytes from ChaCha20-Poly1305-PSIV |
| Outer tag | First 32 bytes of HMAC-SHA-512 |

A record is **61 to 65,597 bytes**. The enclosing application supplies the record boundary. Associated data is external and may be empty or up to 4,096 bytes. Empty plaintext produces a valid 61-byte record.

Let `F(x, y, ...)` concatenate each field in order, prefixing each one with its four-byte unsigned big-endian byte length. Labels are ASCII bytes without a terminating NUL. Use SHA-512 for both HKDF stages. [HKDF specification](https://www.rfc-editor.org/rfc/rfc5869.html)

```text
prk          = HKDF-Extract(zero_bytes(64), master_secret)
psiv_key     = HKDF-Expand(prk, "psiv-hmac-sha512/v1/encryption", 32)
outer_key    = HKDF-Expand(prk, "psiv-hmac-sha512/v1/outer-mac", 64)
header       = F(version, nonce, associated_data)
cipher, tag  = PSIV.Seal(psiv_key, nonce, header, plaintext)
outer        = first_32_bytes(HMAC-SHA-512(outer_key, F(header, cipher, tag)))
record       = version || nonce || cipher || tag || outer
```

The PSIV provider must match the authors’ algorithm. The Rust reference and C implementation serve as interoperability references. [Reference implementations](https://rdr.kuleuven.be/dataset.xhtml?persistentId=doi:10.48804/PHGTNN)

## Opening a record

1. Check the record and associated-data lengths before reading the version or calculating field offsets. Validate the version and the output capacity before processing the ciphertext.
2. Rebuild the header and verify the entire outer tag with a constant-time comparison.
3. After that check succeeds, call the configured provider’s authenticated decryption into a private workspace. Copy plaintext into the caller’s destination only after the provider reports successful inner-tag verification.
4. On success, copy exactly the authenticated plaintext length and publish that length. On failure, report zero bytes written and preserve the destination’s original contents. Clean sensitive workspace on all exits with an erasure routine reviewed for the target.

Rust provides initialized output storage and keeps the input, private workspace, and destination disjoint and live throughout the call. The adapter borrows them for one call. The ABI carries byte pointers, explicit capacities and lengths, a written count, and an integer status. Each language handles its own exceptions or panics on its side. The adapter represents zero-length buffers as empty arrays without dereferencing their pointers. [Rust FFI guide](https://doc.rust-lang.org/nomicon/ffi.html)

## Verification targets

| Property | Evidence to produce |
| --- | --- |
| Every accepted record has the configured format’s exact layout. | Prove that the parsed fields cover the record exactly once and in order, including its 12- or 24-byte nonce. Use GNATprove to discharge bounds, initialization, and checked-length arithmetic obligations. Cipher arithmetic uses its specified modular types. |
| Caller-visible plaintext requires both tags. | Define a SPARK contract against a separate functional model of the two checks. Prove success returns the model’s plaintext. Prove failure reports zero length and preserves the initialized output buffer. |
| Each provider call uses the intended parameters and byte order. | For version 1, compare PSIV results with the authors’ reference and check the HKDF labels. For 0x02, check RFC 8439 vectors. For 0x03, check the published XChaCha AEAD vector and the complete record fixture above. Check both BLAKE2b subkey IDs and distinct contexts for the libsodium formats. Test HMAC against RFC 4231 with the specified truncation and supplement with independent complete-record vectors. |
| Crash recovery and concurrency preserve counter ownership. | In Rust, exercise simultaneous reservations and a crash between reservation and use. Restore an existing key with missing counter state and verify that sealing fails. |
| Compiled tag checks avoid secret-dependent early exits. | Inspect target code for secret-dependent branches or memory accesses and run timing-leakage tests on release builds. Functional SPARK proofs and timing evidence answer different questions. |

The highest-value negative test uses a deliberately inconsistent record. Give it a **valid outer HMAC and an incorrect inner tag**, prefill the destination with a known byte pattern, and call the public Rust API and the private ABI in separate tests. The API must return `InvalidRecord`. At the ABI, the count must be zero and every destination byte must retain its original value. Also test changed associated data, truncated tags, empty payloads, and the exact size limits.

GNATprove can establish the stated contracts for SPARK bodies under their preconditions. Imported implementations are trusted wherever only their contracts are available. Record those assumptions explicitly alongside the proofs. The first implementation milestone for a selected format is a provider-backed seal/open pair that passes the reference comparisons and proves the output-release contract. [SPARK proof levels](https://docs.adacore.com/spark2014-docs/html/ug/en/usage_scenarios.html) · [SPARK contracts](https://docs.adacore.com/live/wave/spark2014/html/spark2014_ug/en/source/how_to_write_subprogram_contracts.html) · [HMAC test vectors](https://www.rfc-editor.org/rfc/rfc4231.html) · [Compiled-code timing analysis](https://doi.org/10.1145/3563037)

## First Codex task

Place this document in the project folder as `rust-spark-aead-design.md` and use this prompt:

> Read `rust-spark-aead-design.md` and implement a standalone prototype of format `0x03`. Use libsodium for every cryptographic primitive, Rust for the safe API, and SPARK Ada for record validation and authenticated plaintext release. Reproduce the public test record byte for byte and test both tag failures. Run the available tests and GNATprove, and report which checks actually passed and any remaining assumptions.
