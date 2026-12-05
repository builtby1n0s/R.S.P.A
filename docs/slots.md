# Recipient envelopes · RSPSLT01

A recipient envelope lets any one of up to 16 credentials recover the same 32-byte file master. Send the encrypted file and its envelope to a recipient. For an X-Wing recipient, obtain their public key through an authenticated channel before encrypting. Anyone able to substitute a public key at enrollment could receive a slot. [libsodium key encapsulation](https://doc.libsodium.org/doc/public-key_cryptography/key_encapsulation)

## Wire encoding

Offsets start at zero. Integers are unsigned. Labels are literal ASCII without a terminating NUL. `KDF` is the 32-byte-output libsodium BLAKE2b KDF described in the file specification. `B2` denotes BLAKE2b with its digest size set to 32 bytes. [Record and KDF specification](spec-v2.md)

| Offset | Size in bytes | Contents |
| --- | ---: | --- |
| 0 | 8 | `RSPSLT01` |
| 8 | 24 | Fresh random public envelope ID |
| 32 | 1 | Slot count, 1 through 16 |
| 33 | Variable | Exactly that many slots in recipient order |
| After the last slot | 32 | Keyed BLAKE2b tag over all preceding bytes |

Each slot is `kind[1] || BE32(capsule_length) || capsule || wrap_record[105]`. Its zero-based ordinal is implicit in the order. The outer envelope, including its final tag, must fit in 262,144 bytes and must end at physical EOF.

| Kind | Capsule | Secret used to unwrap |
| --- | --- | --- |
| 1 · X-Wing | The 1,120-byte ciphertext produced by libsodium 1.0.22 X-Wing encapsulation | Its 32-byte encapsulated shared secret. The recipient decapsulates with their private key. X-Wing combines ML-KEM-768 and X25519. |
| 2 · Legacy passphrase | Complete 146-byte `RSPKEY02` envelope | A fresh 32-byte slot secret wrapped with Argon2id passphrase recovery. The selected capsule's parser enforces its KDF limits before calling Argon2id. |
| 3 · Legacy DPAPI | Complete `RSPKEY01` envelope, 9 through 16,384 bytes inclusive | Read compatibility with the originating Windows user's context-free DPAPI wrap. |
| 4 · Context-bound DPAPI | An opaque DPAPI blob, 1 through 16,384 bytes | A fresh 32-byte slot secret protected for the originating Windows user and this slot. This is the current `--dpapi-slot` encoding. |
| 5 · Legacy TPM | Exactly 256 bytes of RSA-2048 OAEP-SHA256 ciphertext | A fresh 32-byte slot secret protected by a named key in the Windows Platform Crypto Provider. The local key alias is supplied separately. [TPM specification](tpm.md) |
| 6 · DPAPI with user secret | A fresh 16-byte salt followed by a DPAPI blob of 1 through 16,384 bytes | Opening requires both the Windows DPAPI credentials and the supplied user secret. |
| 7 · Bound passphrase | 146-byte `RSPSPW02` portable capsule | The inner record binds the portable header and slot context C in AAD. |
| 8 · Bound TPM | 256-byte RSA-2048 OAEP-SHA256 ciphertext | The 64-byte message contains the fresh slot secret followed by B2(C). |

For kind 7 the exact record AAD is `"rspa/keywrap/v2" || portable_header || C`. For both new kinds, `C = "rspa/slot/capsule/v2" || H || byte(i) || byte(kind)`. The protected secret is released only after checking the context. Kinds 2, 3 and 5 remain readable. Credential failures return one rejection message across capsule, slot record and table authentication stages.

For kinds 4 and 6, Windows receives `pOptionalEntropy` with the exact prefix `"rspa/slots/dpapi/v2" || H || byte(i) || byte(kind)`, where H is the 33-byte envelope header and i is the zero-based slot index. Kind 4 uses exactly that prefix. Kind 6 appends a 32-byte Argon2id v1.3 result derived from the secret input and the capsule's salt using libsodium `crypto_pwhash`, opslimit 3 and memlimit 268,435,456 bytes. This cost is fixed for kind 6. The reader must supply the same entropy bytes on unwrap. Standalone `RSPKEY01` key files retain their original encoding. An older implementation that encounters an unknown slot kind rejects the table. [Windows DPAPI entropy](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)

Set `H` to the complete first 33 bytes. For a slot at ordinal `i`, derive its wrapping master with `KDF(slot_secret, "RSPSWR01", 0)`. Use that master to seal the file master as a Format 0x03 record. The exact external AAD is `"rspa/slot/v1" || H || byte(i) || byte(kind) || B2(capsule)`. Writers use a fresh wrapping sealer for this one record.

If `T` is the header and all serialized slots, the final tag is `B2(T, key=KDF(file_master, "RSPSMAC1", 0))`. The reader validates the layout of every slot, unlocks only the explicitly selected slot and verifies its wrap record. It checks the complete table tag in constant time before returning the recovered file master. A change to another recipient's entry invalidates the tag.

## X-Wing identity files

The public file is exactly `"RSPXPK01" || public_key[1216]`. New private identities contain `"RSPXID02" || DPAPI(identity_root, entropy="RSPXID02")`. Historical readers used the nested `RSPXID01` format. Current readers support both. Derive `seed = KDF(identity_root, "RSPXSK01", 0)` and call the pinned provider's `crypto_kem_xwing_seed_keypair` to reproduce the recipient keys. The receiver needs access to the corresponding Windows DPAPI material to use this identity.

## Compromise and verification

Compromise of a file master exposes and permits forgery of all records sealed with that master. A holder can also issue a new recipient envelope. With the envelope in hand, the corresponding X-Wing private identity, portable passphrase, ordinary DPAPI unlock capability, or authorization to use its TPM key can recover the master through the matching slot. Kind 6 requires both DPAPI access and the additional secret. Envelopes disclose recipient count and kinds. A portable slot permits offline passphrase guessing. Independently keyed files remain protected while their own recovery methods stay secret. Static identities and rewrapping provide no forward secrecy. Issuing a replacement envelope leaves earlier envelopes usable.

Recipient slots grant access. Where the sender's identity matters, use a signed file and a trusted signing public key. [Seekable signatures](seek.md)

Run `python -B tests/reference_slots.py --check` to regenerate the independent public slot fixture in memory. Cargo opens its 321 bytes with the fixture passphrase and checks all 32 recovered master bytes. The mixed-recipient tests recover the same master through X-Wing, passphrase and DPAPI slots, then exercise wrong credentials, malformed frames and changes to an unselected slot. The provider test checks the first published X-Wing shared-secret vector for the pinned release. Windows tests also exercise PIN failure, legacy DPAPI recovery, DPAPI context substitution and persisted TPM keys. These integrations have empirical test evidence. The SPARK proof covers the existing record contracts under the documented provider assumptions. [Independent generator](../tests/reference_slots.py) · [Envelope tests](../src/file/slots.rs) · [TPM evidence](tpm.md) · [Pinned provider vectors](https://github.com/jedisct1/libsodium/blob/1.0.22-RELEASE/test/default/kem_xwing.c)
