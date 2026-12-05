# Paper keys and threshold recovery

Use `paper-export` to keep one complete offline copy of a file master. Use `split-key` to distribute recovery authority. With a 3-of-5 set, any three distinct shares from that set restore the key. Losing two shares still permits recovery. The original key file remains usable.

## Back up and restore

The commands below run on local NTFS, use new output names and assume `rspa-file.exe` is on the command path. The example backs up the same DPAPI key in two ways. Keeping a complete paper copy gives its holder a separate way around the threshold.

```powershell
rspa-file paper-export notes.key notes-paper.txt
rspa-file paper-import notes-paper.txt recovered.key
rspa-file verify notes.rspa --key recovered.key

rspa-file split-key notes.key 3 a.txt b.txt c.txt d.txt e.txt
rspa-file recover-key recovered-from-shares.key a.txt c.txt e.txt
rspa-file verify notes.rspa --key recovered-from-shares.key
```

Export and split accept the same `UNLOCK` flags as the other file commands. For example, append `--slot 0 --identity alice.private` for an X-Wing slot, or `--passphrase-stdin` for a portable source. Import and recover write current-user DPAPI envelopes by default. Append `--passphrase-stdin` to write a portable envelope, or supply recipient options for a slot envelope. Supply passphrases through a redirected pipe or file; paper text and share values go in files. The CLI does not print them. [File profile credentials](pillar-cli.md)

Each complete paper key occupies one checksummed ASCII line. A share occupies two lines which stay together and in order. Copy each line exactly, in all lower or all upper case. At restoration, save the transcription in a plain ASCII or UTF-8 file without a BOM. LF and CRLF are accepted, and the final newline is optional. Check recovery against the intended ciphertext before relying on a paper backup.

Move shares to independently controlled locations. The example initially creates all files on this computer, so someone who can read them there can recover the key. A complete paper key and printer or spooler copies provide the same power as a raw master. Disclosure of the master permits decryption and forgery of records under that master. A signed archive additionally requires the signing key to produce a replacement signed index. Independently keyed backups remain protected while their own masters and recovery credentials remain secret.

## Wire encoding

All strings use the six-character Bech32m checksum with constant `0x2bc830a3`. The human-readable prefixes below are part of the checksum. Convert the specified octets to five-bit groups most-significant-bit first, with zero final padding. The decoder enforces exact lengths, casing, zero padding and the Bech32m residue. Checksums detect transcription mistakes. Anyone can create a different valid code. [BIP 350](https://bips.dev/350/)

| Prefix | Payload in order | Length in characters including checksum |
| --- | --- | --- |
| `rspk` | Version 1 (one byte), file master (32 bytes) | 64 |
| `rsph` | Header H (19 bytes), x (one byte), y[32..48] (16 bytes) | 69 |
| `rsps` | Set ID (16 bytes), x (one byte), y[0..32] (32 bytes) | 90 |

H is `0x01 || threshold || count || random_set_id[16]`. Threshold and count are one byte each and must satisfy `2 ≤ threshold ≤ count ≤ 16`. The byte x is the share index, from 1 through count. The two lines of an individual share must agree on the set ID and x. All input shares must have the same H and distinct indices.

For file master K, derive `check_key = KDF(K, "RSPSHR01", 0, 32)` using the existing record-format KDF. The shared secret S is the 48-byte concatenation of K and keyed BLAKE2b over H with key check_key and digest length 16. The check itself is secret-shared. [KDF definition](spec-v2.md)

For each byte of S generate an independent polynomial in GF(256) with that byte as its constant term. Draw all other threshold−1 coefficients uniformly, allowing zero, using libsodium's CSPRNG. Represent field elements in the polynomial basis modulo x⁸+x⁴+x³+x+1 (0x11b). Evaluate each polynomial at the share index to obtain the corresponding byte of y. Restoration interpolates the first threshold distinct shares at zero, checks the reconstructed tag and checks any additional shares against that same polynomial at their indices. [Shamir's construction](https://doi.org/10.1145/359168.359176)

With independent uniformly random coefficients, fewer than the threshold of distinct shares reveal no information about S. This implementation uses a CSPRNG to supply those coefficients. The shared consistency check rejects accidental or uncoordinated changes that survive the line checksums. An attacker controlling all supplied paper material can substitute a coherent set for another master. Recovery of the intended master is confirmed by authenticating a trusted copy of the backup. The scheme supplies no identification or repair of a malicious share.

The implementation allocates master, check, coefficient, encoded and decoded secret buffers in the existing guarded allocator. Register contents, compiler temporaries, upper-layer printing, disk remnants, and the OS are outside that guarantee. Outputs are private, create-new, and armed for delete-on-close during writing. The writer prepares and flushes every share before publishing the first. Publishing several separate files is not atomic; a process crash during publication can leave only a prefix. The original recovery file survives. Verify the complete set before distributing shares.

## Evidence

`python -B tests/reference_paper.py --check` reproduces the public master line, all five share pairs and an altered but individually checksummed share with independent GF arithmetic. The CLI tests recover the identical master for all ten 3-of-5 combinations, reject mixed sets, duplicate indices, typos, modified and inconsistent surplus shares, and restore an actual encrypted backup. Rust tests check the published Bech32m value `A1LQFN3A`, all 255 nonzero field inverses, and canonical padding. These Rust routines have empirical evidence. The SPARK proof covers the existing individual-record contracts. [Public fixture](../tests/vectors/paper.txt) · [CLI recovery tests](../tests/paper_cli.rs)
