# Epoch files and fixed-size buckets

The opt-in `RSPSTR02` file writer reuses format 0x03 for each record. It takes a fresh random file master dedicated to this file and uses 1,024 records per epoch. At the largest chunk size that is 64 MiB minus 5 KiB of user data per epoch. A multi-terabyte transfer can span multiple epochs. The original `RSPAFS01` profile has its own limit of 64 GiB minus 5 MiB with a fresh key and full chunks. [Original record and stream formats](spec-v2.md)

## Bytes on disk

All integer fields below use unsigned big-endian encoding. ASCII labels have no terminator.

1. The 36-byte header H is `"RSPSTR02" || random_file_id[24] || BE32(bucket)`. A bucket value of zero selects unpadded frames. A positive value must be a power of two from 256 through 65,536 and selects the exact encrypted payload size.
2. The file contains one or more `BE32(record_len) || record` frames, with exactly one final frame and physical EOF immediately after it. The public length includes the complete 73-byte record overhead. In padded mode it must equal 73 + bucket.
3. Each encrypted payload is `final[1] || BE32(used) || user_bytes[used] || zero_padding`. The flag is either 0 or 1. Capacity is bucket minus five or, for unpadded files, 65,531. Every non-final frame is full. A zero-byte final chunk is valid only for an empty file. A nonempty exact multiple ends with a full final frame. Unpadded payloads have no padding. Padded payloads extend to the exact selected bucket and the receiver checks every padding byte after decryption.
4. Start with epoch 0, slot 0 and a 32-byte all-zero predecessor tag. For each frame use `H || BE32(epoch) || BE16(slot) || previous_outer_tag[32]` as the record AAD. After an authenticated non-final frame, advance the predecessor to its actual outer tag. After slot 1,023, increment the epoch with overflow checking and reset the slot to zero. The predecessor carries across the boundary. The receiver reconstructs the epoch and slot from validated frames.
5. Derive the three base subkeys with the existing 0x03 KDF. For each corresponding subkey K, the epoch key is the 32-byte libsodium KDF output using master K, context `RSPEPC02` and numeric subkey ID equal to the epoch. Encryption, MAC and sender nonce derivation use the corresponding epoch keys. Each epoch's local seal counter starts at zero. The receiver needs the encryption and MAC keys. Old epoch keys drop out of scope and their guarded storage is wiped.
6. A single stream admits at most 2³² epochs of 1,024 frames, so its upper bound is 2⁴² × capacity user bytes. The writer checks the size calculation before processing. The receiver rejects a non-final frame in the last slot of the last epoch. Filesystem, disk-space and process limits can be lower.

## Recovery and visible metadata

The file master can derive all epochs. An attacker who obtains it, or unlocks a recovery envelope to obtain it, can decrypt and forge all records for that file. Earlier epochs have no forward secrecy against this compromise. Exposure of one epoch's encryption and MAC subkeys compromises that epoch. Assuming the KDF is a pseudorandom function and the base keys remain secret, other epoch subkeys remain protected. The state retained during a running file operation includes the base keys. Files sealed with independent masters remain separate. The KDF hierarchy is a usage-limit mechanism. Its security has no independent reduction or third-party audit here.

Fixed-size buckets hide the exact final user length within a frame. The public bucket and frame count still bound the total user length. For n frames with capacity C, a nonempty file contains between (n−1) × C + 1 and n × C user bytes. A one-frame file may also be empty. An unpadded file exposes its exact length.

The file reader stages authenticated chunks to the existing private delete-on-close destination. Publication requires an authenticated final frame, physical EOF and a successful flush to disk. The SPARK contracts cover individual records under their documented assumptions. The Rust reader checks ordering, rollover, padding and completion and issues the token required to publish. Automated tests exercise these file-level rules. [Reader and tests](../src/file/epoch.rs)

## Public known answers

Master bytes count from 00 through 1f. The file ID counts from 00 through 17. The documented file has bucket zero, a single final frame containing ASCII `example`, and a fixed record nonce counting from a0 through b7. These decoder vectors were calculated independently using Python hashlib, HMAC, HChaCha20 and IETF ChaCha20-Poly1305. Normal writers generate fresh nonce material.

```text
epoch1_enc=0681bd3d49cf75373a3b3ac67f9eac403154f113dbe948c07b065c48003fdee0
last_epoch_mac=01383c1cc1087d71f23f9436dbd6bb1c3dea9140e48497d76dbe736094dc0b21
wire=5253505354523032000102030405060708090a0b0c0d0e0f1011121314151617000000000000005503a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7964ac8ea30232753ec49dcfe0fe943b2abd437fc0e20fa9f582f3637e7200eb8ee432947efb8b08bf4c9f6a27d4a3e438d396bb6238be9851cba9f57
```

Run `python -B tests/reference_epoch.py` to reproduce the complete decoder fixture, the epoch 1 encryption key and the MAC key for the last representable epoch.
