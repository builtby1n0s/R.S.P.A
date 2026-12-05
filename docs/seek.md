# Seekable encrypted files · RSPASK01

An authenticated index lets a reader open any 65,536-byte block without decrypting the blocks before it. An optional Ed25519 signature allows someone with a trusted sender public key to verify the encrypted file before obtaining a recovery key.

## Layout

Use the existing Format 0x03 record encoding. The file header `H` has 41 bytes. Labels are exact ASCII, without a terminating NUL. All offsets start at zero. [Format 0x03](spec-v2.md)

| Offset | Width | Contents |
| --- | ---: | --- |
| 0 | 8 | `RSPASK01` |
| 8 | 24 | Fresh random public file ID |
| 32 | 1 | 0 for unsigned, 1 for signed |
| 33 | 8 | Unsigned big-endian plaintext length `L`, in bytes |

Let `n = ceil(L / 65536)`, which is zero for an empty file. Require `L ≤ (2²⁰ − 1) × 65536 = 68,719,411,200`. Data blocks contain up to 65,536 user bytes, and the index seal consumes one additional record under the same fresh file key. The sequential `RSPAFS01` container spends five bytes per chunk on its encrypted stream frame and has a 64 GiB minus 5 MiB ceiling.

| File region in order | Wire encoding |
| --- | --- |
| Data | One Format 0x03 record per block in ascending order. The record for block `i` starts at `41 + i × (65536 + 73)`. Its plaintext is the corresponding file bytes. The last block can be shorter. The external AAD is `"rspa/seek/block/v1" || H || BE64(i)`. |
| Digest table `T` | Starting at `41 + L + 73 × n`, concatenate `SHA256(whole_wire_record_i)` for each block in ascending order. Its length is exactly `32 × n`, up to 33,554,400 bytes. |
| Index seal `S` | One 73-byte Format 0x03 record with empty plaintext. Its external AAD is `"rspa/seek/index/v1" || H || SHA256(T)`. This also authenticates an empty archive, where `T` is empty. |
| Optional signature | If the header flag is 1, append a 64-byte detached Ed25519 signature over `"rspa/seek/ed25519/v1" || H || SHA256(T) || S`. |

Writers seal the data blocks using reserved slots 0 through `n−1`, then seal the index at slot `n`. The root is recomputed from the table. Reject unknown flags, lengths exceeding the bound, any mismatch with the exact calculated file size, and trailing bytes after the index seal or signature.

## Reading, signing and verification

| Operation | Evidence required |
| --- | --- |
| Open a seek reader | Read and hash the complete bounded table, validate file size and EOF, and authenticate the index seal with the recovered file key. A signed file additionally requires a caller-supplied signing public key and a valid signature. Providing a signer for an unsigned file fails. |
| Read a block or extract a range | Seek to each requested record, check its digest against the authenticated table, and decrypt with the file ID, header and block number in AAD. A range extraction enforces `offset + length ≤ L` with checked arithmetic and publishes only after the entire requested range authenticates and the output is synced. Corruption outside the selected range can still exist. |
| Verify the whole file with recovery | Authenticate the index and every block, including each complete Format 0x03 AEAD and MAC check. |
| Verify the signature using the public key | Verify the detached Ed25519 signature, then check the hash of every ciphertext record. This attests to the signed encrypted bytes. Testing recoverability additionally requires a valid recovery credential. |

Opening the reader reads the index once, in time and memory proportional to the block count. After that, each requested block uses a direct seek and one bounded record read. Holding the same open input handle keeps the checked index and block reads tied to the same opened file.

Key generation publishes `"RSPSPK01" || Ed25519_public[32]`. Readers also accept historical raw public keys. New private identity files contain `"RSPSIG02" || DPAPI(signing_root, entropy="RSPSIG02")`. Historical nested `RSPSIG01` files remain readable. Both `verify-seek` and `extract` require an explicit policy. Supply `--signer PUBLIC` for a signed archive or `--allow-unsigned` for an unsigned one. Derive the Ed25519 seed with `KDF(signing_root, "RSPSIG01", 1)`. Sign with libsodium's single-message detached Ed25519 function. Obtain the expected public key independently of the archive to authenticate the intended sender. [libsodium signature API](https://doc.libsodium.org/public-key_cryptography/public-key_signatures)

## Compromise and verification

The public header discloses the exact plaintext length, file ID and signature flag. Compromise of the file master exposes every block under that key and permits forged unsigned archives. A verifier who requires the original sender's public key also requires its signature on changed bytes. Compromise of the signing key permits new signatures under that identity, including signatures on arbitrary ciphertext. Existing encrypted content stays confidential while its file master and recovery credentials remain secret. Independently generated masters limit file-key compromise to archives for which that key or an unlock credential is accessible. Static recovery provides no forward secrecy. Anyone can replay a previously valid complete archive.

The library's seek tests cover empty, partial and multiblock files, nonsequential reads, cross-block extraction, wrong signing and recovery keys, modified data or index, reordered blocks, signature stripping, truncation and trailing bytes. An independent Python generator produces a 288-byte signed archive with plaintext `hello` using historical sender nonces. Cargo verifies its signature and recovers its plaintext. Regenerate the expected bytes in memory with `python -B tests/reference_slots.py --check`. A separate provider test matches the RFC 8032 empty-message signature. The existing SPARK contracts apply to individual record operations. Seek layout, signature policy and range publication have Rust implementation and test evidence. [Seek tests](../tests/seek.rs) · [Reference generator](../tests/reference_slots.py) · [Ed25519 fixture](../src/ffi/sign.rs)
