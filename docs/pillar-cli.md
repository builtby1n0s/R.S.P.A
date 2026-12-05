# Encrypting files with the opt-in profiles

Build the Windows executable from the project directory. Run the examples in a local NTFS directory. Replace `notes.txt` with your input file and choose new names for outputs.

```powershell
. .\tools\env.ps1
cargo build --release --offline --locked --bin rspa-file
$rspa = (Resolve-Path .\target\release\rspa-file.exe).Path
& $rspa --help
```

## Encrypt for two recipients

On the recipient's machine, generate their X-Wing key pair. Give the encrypting party `alice.public` through a channel that authenticates Alice. The private identity uses the recipient's current-user Windows DPAPI credentials.

```powershell
& $rspa keygen-xwing alice.public alice.private
```

On the encrypting machine, create a backup that Alice or the encrypting Windows user can open. Send Alice both `notes.rspa` and `notes.slots`. Slot numbers follow the order of the options, starting at zero.

```powershell
& $rspa encrypt-slots notes.txt notes.rspa --key notes.slots --recipient alice.public --dpapi-slot
```

Alice can verify the whole file or restore it using slot 0. The encrypting user can verify the backup using slot 1.

```powershell
& $rspa verify-slot notes.rspa --key notes.slots --slot 0 --identity alice.private
& $rspa decrypt-slot notes.rspa notes.restored.txt --key notes.slots --slot 0 --identity alice.private
& $rspa verify-slot notes.rspa --key notes.slots --slot 1
```

A slot file accepts one to sixteen entries. Repeat `--recipient PUBLIC` for additional X-Wing recipients. Add `--passphrase-slot-stdin` to create an Argon2id recovery slot. Supply its passphrase through a redirected pipe or file, then close the input. To use this slot, specify `--slot N --passphrase-stdin`. One command can read at most one passphrase. All slot holders can recover the same master and decrypt the whole backup.

Use `--tpm-slot NAME` to add a provisioned local TPM key, or `--dpapi-pin-slot-stdin` to require a Windows credential and an additional secret. For these slots, select `--slot N --tpm NAME` or `--slot N --pin-stdin` when verifying or restoring. [Key custody guide](key-custody.md)

To grant recovery for an existing DPAPI key, run `rewrap-slots OLD_KEY NEW_SLOTS --recipient alice.public`. For a raw key, put `--legacy-raw-key` immediately after `NEW_SLOTS`. For a portable key, use `--source-passphrase-stdin` there. Previously issued key files continue to work.

## Encrypt a padded epoch stream

```powershell
& $rspa encrypt-epoch video.bin video.rspa --key video.key --bucket 65536
& $rspa verify video.rspa --key video.key
& $rspa decrypt video.rspa video.restored.bin --key video.key
```

The default recovery key here uses DPAPI. The same writer accepts the recipient options above or `--passphrase-stdin` for a standalone portable key. With slots, read the stream using `verify-slot` or `decrypt-slot`.

The bucket is the encrypted payload size, including five bytes for the final flag and original chunk length. Choose a power of two from 256 to 65,536. Omit the option or use 0 for unpadded chunks. A padded file reveals its public bucket and number of chunks. With the 65,536-byte bucket, each full chunk carries 65,531 user bytes. The writer derives a new epoch every 1,024 chunks. Compromise of the file master permits recovery of past and future epochs for this file. [Epoch format and bounds](epoch-stream.md)

## Read part of a signed archive

```powershell
& $rspa keygen-signing sender.public sender.private
& $rspa encrypt-seek archive.bin archive.rspa --key archive.key --sign sender.private
& $rspa verify-signature archive.rspa --signer sender.public
& $rspa verify-seek archive.rspa --key archive.key --signer sender.public
& $rspa extract archive.rspa excerpt.bin 1048576 4096 --key archive.key --signer sender.public
```

The example reads 4,096 bytes beginning at byte offset 1,048,576. Both values are unsigned decimal byte counts, and the range must fit the original input. The archive contains independently authenticated 65,536-byte blocks and exposes the original byte count. Extraction authenticates the index and touched blocks before publishing the range. `verify-seek` checks every block with the recovery key. `verify-signature` needs only a trusted signing public key and checks every ciphertext digest against the signed index. Obtain the sender's public key independently of the archive.

Omit `--sign` when creating an unsigned archive and omit `--signer` when reading one. For a signed archive supply `--signer PUBLIC` on every read. The signer secret uses current-user DPAPI. Compromise of the signing secret permits new signatures. Compromise of a file's recovery master exposes plaintext for that file. Signed archives still require the signing secret to issue a replacement signed index.

The CLI accepts the options in the order printed by `--help`. Commands return zero on success. Use `--key-stdin` in place of `--key PATH` when a redirected UTF-8 line supplies the key filename and no passphrase needs stdin.
