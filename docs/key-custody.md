# Key custody and recovery

Choose a recovery method according to who should be able to open the backup. Each authorized method recovers the same 32-byte file master. Giving someone the master, a complete paper key, or enough shares enables them to decrypt and forge files under that master. Independently generated file masters stay protected while their own recovery methods remain secret.

| Method | What recovery requires |
| --- | --- |
| Portable passphrase | The `RSPKEY02` envelope and the passphrase bytes. Anyone with a copy of the envelope can try guesses offline. |
| Current-user DPAPI slot | The slot file and the originating Windows user's DPAPI unlock material. New slots bind the envelope and ordinal to DPAPI. |
| DPAPI slot with a PIN or passphrase | The slot file, the Windows unlock material and the additional secret. A public context label alone provides no extra secret. |
| TPM slot | The slot file and access to the named nonexportable TPM key. Replacing or losing the TPM can make this slot unusable. A second recovery slot can cover device loss. [TPM commands and evidence](tpm.md) |
| Paper key or threshold shares | One complete Bech32m paper key, or the chosen threshold of distinct shares from one set. A 3-of-5 split tolerates the loss of any two shares. [Paper backup and restore](recovery-paper.md) |

## Rotate a portable passphrase

```text
rspa-file rotate-passphrase old.key new.key --passphrases-stdin
```

Pipe two lines from a trusted secret source to this command, the old passphrase first and the new passphrase second. Close stdin after the second line. Each secret may contain 1–1,024 bytes. LF and CRLF line endings are supported. The program reads into locked buffers and accepts no passphrase argument. The upstream secret source controls its own memory and encoding.

The writer unwraps the replacement envelope and verifies the recovered master before publishing it at a new path. Test the new credential with `rspa-file verify backup.rspa --key new.key --passphrase-stdin`. Rotation leaves the ciphertext and old envelope intact. An attacker holding the old envelope and its passphrase keeps access. Revoking a compromised file master requires encrypting under a new master.

For a historical `RSPKEY01` key, run `rspa-file migrate-file-key old.key backup.rspa typed.key` first. Use the original `--aad` when present. Add `--directory` for directory backups, or select `--signer PUBLIC` or `--allow-unsigned` for seek archives. Migration authenticates the backup before publishing a new key. To convert a typed DPAPI key, run `rspa-file rewrap-key typed.key new.key --passphrase-stdin`. For a raw 32-byte source, run `rspa-file rewrap-key old.raw new.key --legacy-raw-key --passphrase-stdin`. Both commands read only the new passphrase.

## A Windows slot with an additional secret

```text
rspa-file encrypt-slots notes.txt notes.rspa --key notes.slots --dpapi-pin-slot-stdin
rspa-file verify-slot notes.rspa --key notes.slots --slot 0 --pin-stdin
rspa-file decrypt-slot notes.rspa restored.txt --key notes.slots --slot 0 --pin-stdin
```

Supply the same secret on redirected stdin for each operation. The writer combines a domain label, the envelope header and the slot ordinal and kind with a salted Argon2id-derived secret. Windows DPAPI must receive the exact same bytes to unwrap that slot. A separate ordinary `--dpapi-slot` in the same envelope grants an alternative recovery path without the PIN. [Slot encoding](slots.md)

Someone with the user's DPAPI capability and a copy of the slot can try guesses. This design supplies no PIN attempt counter or hardware user-presence requirement. A longer passphrase raises the cost of guessing. Malware with access to the process can capture the secret or the recovered master. TPM protection likewise allows an authorized process to request decryption. None of these methods provides forward secrecy against later compromise of the file master.

## Argon2id cost

New portable envelopes use Argon2id v1.3 with opslimit 3 and a 256 MiB memory limit. The reader still accepts earlier 64 MiB envelopes and rejects out-of-range costs before calling the provider. On this Windows host, four alternating measurements against the pinned libsodium archive took 61.2–62.7 ms at 64 MiB and 274.8–303.3 ms at 256 MiB. These are individual derivations using public inputs. Concurrent recoveries each consume their own memory budget. A resource failure returns an error without reducing the configured cost. [Portable format and bounds](spec-v2.md) · [libsodium password-hashing API](https://doc.libsodium.org/password_hashing/default_phf)

## Persistent sending keys

Applications that retain a record master across processes can register its key ID with `DurableUsageStore`. A reservation becomes available only after two persistent writes under an exclusive lock. On restart the store skips an uncertain in-flight slot. Detecting restoration of both pages to an older valid snapshot across restarts requires an independently trusted minimum counter. [API, example and crash semantics](usage-store.md)

## Verification on Windows

| Gate | Result on December 4, 2026 |
| --- | --- |
| Built | A fresh Cargo target directory compiled and linked the release CLI offline with the pinned provider, with zero warnings. The CLI restored a backup in a separate process using a real TPM key. |
| Tested | Cargo passed 82 tests in debug and 82 in release, with zero failures or ignored tests. The independent record, envelope, paper-share, epoch and signed-archive fixtures matched. Six processes reserved 144 distinct slots, and a forced exit tested recovery between flushes. |
| Formally proved | GNATprove discharged the existing Format `0x03` record contracts under the documented caller and provider assumptions. It reported 558 checks, 30 by flow analysis and 528 by provers, with zero justified, zero unproved and zero `pragma Assume` statements. |
| Independent review | The new Windows custody paths, Shamir implementation, counter durability and recovery workflows have implementation and test evidence. The release still awaits independent cryptographic and systems review. |

To repeat the full gate on a Windows host with a provisioned toolchain and TPM 2.0, set `$env:RSPA_REQUIRE_TPM = '1'` and run `.\tools\verify.ps1` from the project directory. The script writes its report and receipt into a new subdirectory of `target/proof`. The tested executable had SHA-256 `2497104166175DA89CEEDDAD06329CC82103BB6CA02EB47BE98FE388E280088B`. The local receipt ID was `293c497911e046b098f78e56ac058d2b`.

### Files changed for Pillar 2

| Area | Modified | Added |
| --- | --- | --- |
| Library, CLI and Windows integration | `src/lib.rs`, `src/file.rs`, `src/file/slots.rs`, `src/ffi.rs`, `src/ffi/dpapi.rs`, `src/ffi/portable.rs`, `src/bin/rspa-file.rs`, `src/bin/rspa-file/profiles.rs`, `native/windows_output.c` | `src/usage_store.rs`, `src/file/paper.rs`, `src/ffi/tpm.rs`, `src/bin/rspa-file/paper.rs` |
| Verification and fixtures | `src/ffi/tests.rs`, `tests/pillar_cli.rs`, `tests/reference_v2.py`, `tools/verify.ps1` | `tests/durable_usage.rs`, `tests/paper_cli.rs`, `tests/reference_paper.py`, `tests/tpm-cli.ps1`, `tests/vectors/paper.txt` |
| Documentation | `README.md`, `docs/spec-v2.md`, `docs/slots.md`, `docs/pillar-cli.md`, `docs/test-vectors-v2.md` | `docs/key-custody.md`, `docs/tpm.md`, `docs/recovery-paper.md`, `docs/usage-store.md` |

## Back up a signing or recipient identity

Use `rspa-file backup-identity local.id portable.id --public trusted.public --passphrase-stdin`, then `rspa-file restore-identity portable.id restored.id --public trusted.public --passphrase-stdin` on the destination Windows account. Use an independently trusted public key. The backup command requires it for legacy untyped identities. Each portable identity uses the 146-byte Argon2id envelope layout with purpose-specific magic (`RSPXPW01` for X-Wing, `RSPSPW01` for signing). Record AAD appends the corresponding local identity magic to the portable header and domain. Anyone with the portable identity and its passphrase can use the recovered identity. Rewrapping provides no forward secrecy.
