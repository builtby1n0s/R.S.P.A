# R.S.P.A. file and recovery formats, version 2

This specification describes the Windows implementation in this repository. MUST and MUST NOT identify interoperability requirements. The file container, stream profile, record and recovery envelope have independent version identifiers. All sizes below are in bytes unless stated otherwise. A key file is a separate input from the encrypted file.

## 1. Encoding and domains

Juxtaposition means concatenation. ASCII labels have no terminator. BE32 and BE64 are unsigned fixed-width big-endian integers. Define `F(a, b, ...)` as the concatenation of `BE32(len(x)) || x` for each field in order. Empty fields retain their four-byte prefix. `KDF(K,ctx,id,n)` is libsodium's BLAKE2b KDF with 32-byte master, eight-byte context, numeric subkey ID and output length n. Equivalently use keyed BLAKE2b of the empty input, salt `LE64(id) || zero[8]`, personalization `ctx || zero[8]`, and digest length n. BLAKE2b digest length is a parameter of the computation.

| Bytes or value | Purpose |
| --- | --- |
| 03 (hex) | Single-record version, transmitted and bound into AEAD AAD and MAC input |
| `RSPKAE03` | Record KDF IDs 1, 2 and 3 derive 32-byte encryption, outer MAC and sender nonce keys from the master |
| `RSPKID03` | Library usage-store identifier, ID 0, output 16 bytes. Outside the file wire encoding |
| `RSPNON04` | First length-prefixed field of the current sender's keyed nonce transcript |
| `RSPNON03` | Historical sender nonce domain used by the compatibility fixtures |
| `RSPSTR01` | Directional subkey KDF context and prefix of stream AAD |
| 01 and 02 (hex) | Initiator-to-responder and responder-to-initiator respectively. Files use 01 |
| `rspa/file/v1` | External AAD for a legacy single-record file |
| `RSPAFS01` and `rspa/file/v2` | File-container magic and corresponding authenticated stream context |
| `rspa/file/v2/aad` | User-selected ordinary-file context followed by `0x01 || BE32(n) || n UTF-8 bytes` |
| `rspa/dir/v1` and `RSPDIR01` | Directory stream context followed by presence byte, BE32 length and UTF-8 bytes. Its decrypted payload begins with the directory magic. |
| `RSPKEY01` | Legacy DPAPI recovery-file magic with empty optional entropy |
| `RSPKEY03` | Current DPAPI file-key magic and exact eight-byte optional entropy |
| `RSPKEY02` and `rspa/keywrap/v2` | Portable recovery magic and record AAD prefix for the entire portable header |

## 2. Format 0x03 record

For plaintext length N in 0..65,536 and external AAD length 0..4,096, the record is `03 || nonce[24] || ciphertext[N] || inner_tag[16] || outer_tag[32]`. Its total length is N + 73. The nonce starts at offset 1, ciphertext at 25, inner tag at 25 + N and outer tag at 41 + N.

1. Derive the three base keys in section 1. Raw records use the base encryption and MAC keys. Stream records substitute the directional keys in section 3.
2. The sender reserves a slot before sealing. Let H(n,x) be BLAKE2b over x, keyed by the base nonce key, with output length n. With a fresh 24-byte random draw R, compute `nonce = H(24, F("RSPNON04", BE64(slot), R, AAD, plaintext))`. The historical sender computed `H(24, "RSPNON03" || BE64(slot) || R || H(32,AAD) || H(32,plaintext))`. Receivers use the transmitted 24 bytes directly. Both sender algorithms produce Format 0x03 records.
3. Set `header = F(03, nonce, AAD)`, where 03 is one binary byte. Encrypt using IETF XChaCha20-Poly1305, the record encryption key, nonce and header as AEAD associated data. Split out its 16-byte tag.
4. Set `outer_tag = HMAC-SHA-512(mac_key, F(header,ciphertext,inner_tag))[0..32]` (first 32 bytes). A reader MUST validate lengths, version and outer MAC, then authenticate/decrypt into private storage before releasing plaintext. Wrong keys and modified records fail authentication. The SPARK invocation-local witness gates inner decryption on successful verification of these inputs. The conditional CMT-4 reduction and its chosen-key collision assumptions are documented in the [formal assurance results](formal-assurance.md).

## 3. RSPSTR01 stream

The stream ID is 24 random bytes, public on the wire. For direction d, derive `KDF(base_enc,"RSPSTR01",d,32)` and `KDF(base_mac,"RSPSTR01",d,32)`. Use these keys in section 2. Its nonce derivation still uses the base nonce key. Raw and stream seals from the same sealer spend the same budget.

Each stream record's external AAD is `"RSPSTR01" || d[1] || stream_id[24] || BE64(index) || previous_outer_tag[32] || context`. At index zero the previous tag is all zeros. The context limit is 4,023 bytes. Each authenticated plaintext is `final[1] || BE32(used) || user_data[used] || padding`. The final flag MUST be 0 or 1, used MUST fit the remaining payload, and all padding bytes MUST be zero. The unpadded maximum is 65,531 user bytes in one record.

| Receiver state | Event | Result |
| --- | --- | --- |
| Reading | Authentic chunk with valid inner framing and index below 2²⁰ | Deliver its used bytes, increment index, remember its outer tag. Final=1 enters Complete |
| Reading | Invalid record, padding, order, context or exhausted budget | Enter Rejected |
| Reading | Local guarded-memory failure | Return resource error without advancing. The file command abandons its pending output |
| Complete or Rejected | Another chunk | Return InvalidRecord and enter or remain in Rejected |
| Any | Consume receiver with finish() | Succeeds only from Complete |

The upper bound for a fresh, dedicated file key is **1,048,576 × 65,531 = 68,714,233,856 bytes (64 GiB minus 5 MiB)**. Each valid chunk including the final one spends a slot. Padding or underfilled chunks reduce capacity. For a nonempty file the final full chunk may itself carry the final flag. An empty file uses one final chunk with zero user bytes.

## 4. RSPAFS01 container and legacy dispatch

| Offset | Bytes |
| --- | --- |
| 0 | 8 ASCII bytes `RSPAFS01` |
| 8 | Stream ID, 24 bytes |
| 32 onward | One or more frames, each `BE32(record_len) || record[record_len]` |

A stream reader MUST reject frame lengths outside 78..65,609 before allocation and read exactly the advertised count. The five-byte chunk header raises the minimum above the 73-byte overhead of a standalone empty record. The ordinary file profile uses direction 1 and context `rspa/file/v2` when custom AAD is omitted. The header supplies the stream ID authenticated in every chunk. The caller selects the expected context, including any custom AAD and the file or directory domain. Writers emit unpadded chunks, filling each non-final chunk to capacity. Readers accept authenticated shorter or padded chunks within the stream limits. [Context encoding, pipe release rules and directory format](cli-workflows.md)

A leading byte 03 selects a legacy file consisting of exactly one section 2 record, with external AAD `rspa/file/v1`. A v2 stream must have the full eight-byte file magic. Readers MUST reject partial headers, partial frames, missing final chunks and any bytes after the final frame. Successful stream finish and a zero-byte physical EOF read are separate requirements. A complete valid file can be replayed. The format contains no external freshness counter.

## 5. Recovery envelopes

**Legacy raw.** The CLI accepts a raw master only with `--legacy-raw-key`. The library exposes this selection as `file::Unlock::LegacyRaw`. In that mode the reader requires exactly 32 bytes and checks EOF. Default recovery requires an envelope. New encryption creates an envelope.

**RSPKEY01.** Eight ASCII magic bytes followed by one nonempty opaque DPAPI blob extending to EOF, at most 16,384 bytes including magic. Historical writers protected exactly 32 bytes with current-user Windows DPAPI and UI forbidden, with no optional entropy. Unwrapping MUST produce exactly 32 bytes. The blob's internal encoding belongs to Windows.

**RSPKEY03.** New standalone DPAPI writers use the same size bounds, with the eight magic bytes also supplied verbatim as optional entropy. Legacy file keys can still recover files. Exporting one requires authenticating an associated backup and migrating to a typed key first.

**RSPKEY02.** Exactly 146 bytes. Offsets count from zero.

| Offset | Width | Field |
| --- | --- | --- |
| 0 | 8 | ASCII `RSPKEY02` |
| 8 | 1 | Algorithm 2, Argon2id v1.3 |
| 9 | 8 | BE64 opslimit. Accept 2..4, write 3 |
| 17 | 8 | BE64 memlimit in bytes. Accept whole KiB from 67,108,864 through 268,435,456. New writers use 268,435,456. Earlier writers used 67,108,864. |
| 25 | 16 | Fresh random salt |
| 41 | 105 | One format 0x03 record wrapping exactly the 32-byte file master |

The reader MUST validate envelope length, record version, magic, algorithm and both cost bounds before invoking the password KDF. Derive 32 bytes with libsodium `crypto_pwhash`, algorithm `ARGON2ID13`, the supplied passphrase octets and salt, the recorded operations and memory costs. For independent Argon2id implementations use version 19, parallelism 1, iterations=opslimit, memory in KiB=memlimit/1024, and no secret or associated-data input to Argon2. Use the result as the wrapping record master. External record AAD is `"rspa/keywrap/v2" || envelope[0..41]` (end exclusive). Reject a memory cost with a nonzero remainder modulo 1,024 before invoking Argon2id. Writers start the wrapping sealer at slot zero. The verified record plaintext becomes the file master.

The CLI's portable mode reads a pipe or redirected file directly into guarded memory. It accepts 1..1,024 passphrase bytes after removing one optional terminal LF or CRLF, rejects embedded CR/LF, and applies no Unicode conversion or normalization. New passphrases require UTF-8 and reject BOMs, NUL, a trailing space or a trailing tab. Recovery accepts historical passphrase bytes. Supply the same octets at recovery. For `rotate-passphrase OLD_KEY NEW_KEY --passphrases-stdin`, send the old and new passphrases on consecutive lines and close the pipe. The CLI unlocks the old master, wraps it with a fresh salt, unwraps the result and compares all 32 bytes before writing and publishing a new owner-only key file. The old envelope and passphrase retain access to the same ciphertext. [Recovery commands and custody assumptions](key-custody.md)

## 6. Output state and evidence

1. **Pending.** Open a fresh local NTFS plaintext output with exclusive sharing, user-only protected DACL and delete-on-close armed at creation. Write one authenticated chunk to that handle at a time and immediately drop the chunk. Verification uses a discard sink and opens no output. The pending name can be visible in the directory.
2. **Verified completion.** The private Rust reader returns an owning token for the exact sink only after stream authentication, finish and EOF, or after authenticating an entire legacy record and checking EOF. A token for a discard sink cannot authorize a plaintext handle. A pending handle has no publication operation.
3. **Synced.** Consume the completion token and call `sync_all()` on its staged handle. Only success yields a `SyncedPlaintext` token for that handle. A flush error drops the handle with deletion still armed. On Windows the flush requests that the device write its buffered file data. [Windows file flush semantics](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers)
4. **Published.** Consume `SyncedPlaintext` and clear delete-on-close. This is the last fallible operation in whole-file restore. Windows closes the handle when the function returns. Publishing the separate key and ciphertext during encryption is a distinct operation involving two filenames.

**Threat model.** Someone holding only the backup may learn its length and replay or destroy it. Someone holding a portable envelope can try passphrase guesses offline. Compromise of the passphrase and envelope, Windows DPAPI unlock material and corresponding envelope, or the file master exposes all chunks under that master and permits forgery. Other files retain protection only if their independent masters and unlock material stay secret. The per-key ceiling limits the number of AEAD operations. A retained recovery master also permits recomputation of any keys derived deterministically from it. Static recovery and deterministic derivation therefore provide no forward secrecy against later compromise of that master.

Delete-on-close prevents a successful application publication on truncation or ordinary process termination before commit, subject to Windows and NTFS semantics. Plaintext has already been written to private staging. The user, administrators, kernel, privileged backup software or a compromised process are outside any claim of staging secrecy. Deletion does not establish physical erasure or behavior after arbitrary power loss. Guarded storage and WER exclusions apply to designated allocations, not every register, provider workspace, upstream pipe or system dump.

| Evidence | Scope |
| --- | --- |
| GNATprove on SPARK | Format and record contracts, including unchanged caller output on failed open, under pointer, aliasing, return-code and foreign-provider assumptions. The report includes flow analysis and the RSPSTR01 state and framing routines. |
| Rust type checking | Whole-file restore moves its exact output handle through verified completion and successful sync. The publication function accepts only a synced handle. A discard sink has no such transition. |
| Automated tests | Byte-exact independent fixtures, full backup round trips, every truncated prefix of a two-frame fixture, authentication failures, KDF bounds and peak registered allocations. A child exits with an open NTFS handle after syncing its first authenticated chunk. The parent checks that Windows removed the staging file. |
| CryptoVerif on raw records | Conditional IND-CCA, INT-CTXT and CMT-4 reductions for the current sender and record reader. See the [games, bounds and assumptions](formal-assurance.md#computational-reductions). |
| Outside this evidence | Formal correctness of Rust file parsing, OS durability, concrete primitive security, file-level computational composition and independent security review of the release. |

See the [public known answers](test-vectors-v2.md), [reader](../src/file/reader.rs), [publication code](../src/ffi.rs) and [verification script](../tools/verify.ps1).
