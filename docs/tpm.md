# TPM-backed recovery on Windows

A TPM recovery slot lets the current Windows user restore a backup on a device holding the named TPM key. Provision the key once. The alias uses 1–64 ASCII letters, digits, hyphens or underscores. Windows stores the key in the current user's Microsoft Platform Crypto Provider under `rspa-k2-` followed by the alias. Reusing an existing alias during provisioning fails.

```powershell
$rspa = (Resolve-Path .\target\release\rspa-file.exe).Path
& $rspa keygen-tpm HomeBackup
& $rspa encrypt-slots notes.txt notes.rspa --key notes.slots --tpm-slot HomeBackup
& $rspa verify-slot notes.rspa --key notes.slots --slot 0 --tpm HomeBackup
& $rspa decrypt-slot notes.rspa notes.restored.txt --key notes.slots --slot 0 --tpm HomeBackup
```

If a backup must survive device loss, create a second, independently usable slot when sealing it. For example, append `--passphrase-slot-stdin` to the encryption command and supply the passphrase over a redirected pipe. That passphrase slot will have index 1. Keep the ciphertext and slots file. Restoring from slot 1 requires the passphrase.

## What Windows protects

Provisioning checks for TPM 2.0 through TBS and opens the named Platform Crypto Provider. The provider must report hardware implementation. A newly created RSA-2048 key uses the platform encryption-key policy. Each open checks its algorithm, length, decrypt-only key usage and zero export policy. A provider or policy failure aborts the operation. This profile requires local access to the named key for both encrypt and decrypt. [Windows key storage properties](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers) · [TPM device information](https://learn.microsoft.com/en-us/windows/win32/api/tbs/nf-tbs-tbsi_getdeviceinfo)

Current writers use kind 8, a 256-byte OAEP ciphertext of a fresh 32-byte slot secret and the 32-byte BLAKE2b digest of its envelope, ordinal and kind context. The reader checks the digest before using the secret. This keeps the CNG OAEP label empty for platform-provider compatibility. Legacy slot kind 5 carries exactly 256 public ciphertext bytes. CNG encrypts a fresh 32-byte slot secret under RSA-OAEP with SHA-256 and an empty OAEP label. On recovery, OAEP must return exactly 32 bytes. The guarded slot secret then unwraps the file master using the existing authenticated slot record. The slot table binds the capsule bytes, slot kind and ordinal. The alias is supplied by the operator each time. [Recipient slot format](slots.md) · [CNG encryption](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptencrypt)

The TPM protects the private RSA key against ordinary private-key export. Code running with the user's access can still ask Windows to decrypt. The process receives the slot secret, file master and plaintext during use. A compromised file master exposes every record it protects. Compromise of this user's TPM operations plus access to recovery files can expose earlier backups for that alias. There is no forward secrecy, user-presence requirement, PCR policy or remote attestation in this profile. Clearing or replacing the TPM can make the slot unusable. A separate working recovery slot preserves access under its own credentials.

## Device evidence

On December 4, 2026, the Windows test host reported an initialized AMD TPM 2.0 ready for storage. Two Rust tests passed with hardware required. They checked alias and capsule bounds, fresh persisted-key reopening, duplicate alias rejection, public export success, private export rejection (`0x8009000A`), correct recovery, and rejection using a second genuine key or altered ciphertext. The release CLI created a 431-byte single-slot envelope, verified it in another process and recovered the 256-byte public test input byte for byte. Both a missing alias and a changed capsule failed without a published destination. The tests deleted only their own newly created aliases.

```powershell
. .\tools\env.ps1
$env:RSPA_REQUIRE_TPM = '1'
cargo test --offline --locked --lib ffi::tpm::tests -- --nocapture
cargo build --release --offline --locked --bin rspa-file
.\tests\tpm-cli.ps1
```

Setting `RSPA_REQUIRE_TPM` makes a missing or unavailable TPM fail the hardware unit test. The CLI script always requires the actual platform provider. The SPARK proof covers the Format 0x03 record rules under their documented assumptions. Device custody and recovery have Windows integration-test evidence. [TPM implementation](../src/ffi/tpm.rs) · [Release CLI test](../tests/tpm-cli.ps1)
