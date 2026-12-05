//! Authenticated multi-recipient recovery envelopes for one file master.
#[cfg(any(feature = "dpapi", feature = "password"))]
use super::Passphrase;
#[cfg(feature = "kem")]
use super::publish_after_key;
use super::{Unlock, bounded_input, check_eof};
#[cfg(feature = "dpapi")]
use crate::ffi::dpapi;
#[cfg(feature = "password")]
use crate::ffi::portable;
#[cfg(feature = "kem")]
use crate::ffi::xwing;
use crate::ffi::{Locked, RecoveryOrCiphertext, tpm};
use crate::{Opener, Sealer, Secret, ffi};
use std::{
    io::{self, Error, ErrorKind, Read, Write},
    path::Path,
};

#[cfg(feature = "kem")]
use std::path::PathBuf;

const MAGIC: &[u8; 8] = b"RSPSLT01";
#[cfg(feature = "kem")]
const PUB_MAGIC: &[u8; 8] = b"RSPXPK01";
#[cfg(feature = "kem")]
const ID_MAGIC: &[u8; 8] = b"RSPXID01";
const HEADER: usize = 8 + 24 + 1;
const WRAP: usize = crate::OVERHEAD + 32;
pub const MAX_SLOTS: usize = 16;
pub const MAX_ENVELOPE: usize = 256 * 1024;
const XWING: u8 = 1;
const PASSPHRASE: u8 = 2;
const LEGACY_DPAPI: u8 = 3;
const DPAPI: u8 = 4;
const TPM: u8 = 5;
const DPAPI_PIN: u8 = 6;
const BOUND_PASSPHRASE: u8 = 7;
const BOUND_TPM: u8 = 8;

fn capsule_context(header: &[u8], ordinal: u8, kind: u8) -> Vec<u8> {
    [b"rspa/slot/capsule/v2".as_slice(), header, &[ordinal, kind]].concat()
}
#[cfg(feature = "dpapi")]
const DPAPI_DOMAIN: &[u8] = b"rspa/slots/dpapi/v2";

/// Each supplied recipient can independently unlock the same 32-byte master.
pub enum Recipient {
    #[cfg(feature = "kem")]
    XWing(PathBuf),
    #[cfg(feature = "password")]
    Passphrase(Passphrase),
    #[cfg(feature = "dpapi")]
    Dpapi,
    #[cfg(all(feature = "dpapi", feature = "password"))]
    DpapiPin(Passphrase),
    Tpm(String),
}

/// Select one slot by its zero-based index. XWing takes a private identity file.
pub enum Credential {
    #[cfg(feature = "kem")]
    XWing(PathBuf),
    #[cfg(feature = "password")]
    Passphrase(Passphrase),
    #[cfg(feature = "dpapi")]
    Dpapi,
    #[cfg(all(feature = "dpapi", feature = "password"))]
    DpapiPin(Passphrase),
    Tpm(String),
}

/// Provision a nonexportable local RSA key in the current user's TPM provider.
pub fn generate_tpm_key(alias: &str) -> io::Result<()> {
    tpm::provision(alias)
}

fn invalid() -> Error {
    Error::new(
        ErrorKind::InvalidData,
        "invalid recipient envelope or credential",
    )
}

fn read_bounded(path: &Path, maximum: usize) -> io::Result<Vec<u8>> {
    let (mut file, len) = bounded_input(path, maximum)?;
    let mut bytes = vec![0; len];
    file.read_exact(&mut bytes)?;
    check_eof(&mut file)?;
    Ok(bytes)
}

fn key(bytes: &Locked) -> io::Result<&[u8; 32]> {
    bytes.as_slice().try_into().map_err(|_| invalid())
}

#[cfg(feature = "kem")]
pub(super) fn identity_keys(root: &[u8; 32]) -> io::Result<([u8; xwing::PK], Secret)> {
    let seed = ffi::derive_key(root, b"RSPXSK01", 0).map_err(Error::other)?;
    xwing::keypair(seed.as_key())
}

/// Create an X-Wing public key and a private identity protected by current-user DPAPI.
/// Both paths must be new. Share the public file through an authenticated channel.
#[cfg(feature = "kem")]
#[deprecated(note = "use generate_recipient_pair with named KeyPairPaths")]
pub fn generate_identity(public: &Path, private: &Path) -> io::Result<()> {
    generate_recipient_pair(super::KeyPairPaths { public, private })
}

#[cfg(feature = "kem")]
pub fn generate_recipient_pair(paths: super::KeyPairPaths<'_>) -> io::Result<()> {
    let (private, public) = (paths.private, paths.public);
    let root = ffi::generate_master().map_err(Error::other)?;
    let (pk, _) = identity_keys(root.as_key())?;
    let sealed = dpapi::wrap_for(root.as_key(), b"RSPXID02")?;
    drop(root);
    let mut identity = RecoveryOrCiphertext::create(private, true)?;
    let mut public = RecoveryOrCiphertext::create(public, false)?;
    public.write_all(PUB_MAGIC)?;
    public.write_all(&pk)?;
    public.sync_all()?;
    identity.write_all(&sealed)?;
    identity.sync_all()?;
    publish_after_key(&identity, || public.publish())?;
    public.sync_all()
}

#[cfg(feature = "dpapi")]
fn dpapi_entropy(
    header: &[u8],
    ordinal: u8,
    kind: u8,
    pin: Option<(&Passphrase, &[u8; 16])>,
) -> io::Result<Locked> {
    let context = [DPAPI_DOMAIN, header, &[ordinal, kind]].concat();
    let mut entropy =
        Locked::zeroed(context.len() + if pin.is_some() { 32 } else { 0 }).map_err(Error::other)?;
    entropy[..context.len()].copy_from_slice(&context);
    #[cfg(feature = "password")]
    if let Some((pass, salt)) = pin {
        let key = portable::dpapi_secret(pass, salt)?;
        entropy[context.len()..].copy_from_slice(key.as_key());
    }
    Ok(entropy)
}

fn make_capsule(
    recipient: &Recipient,
    header: &[u8],
    ordinal: u8,
) -> io::Result<(u8, Vec<u8>, Secret)> {
    #[cfg(not(feature = "dpapi"))]
    let _ = (header, ordinal);
    match recipient {
        #[cfg(feature = "kem")]
        Recipient::XWing(path) => {
            let bytes = read_bounded(path, PUB_MAGIC.len() + xwing::PK)?;
            let pk = bytes
                .strip_prefix(PUB_MAGIC)
                .ok_or_else(invalid)?
                .try_into()
                .map_err(|_| invalid())?;
            let (ct, ss) = xwing::encapsulate(pk)?;
            Ok((XWING, ct.to_vec(), ss))
        }
        #[cfg(feature = "password")]
        Recipient::Passphrase(pass) => {
            let secret = ffi::generate_master().map_err(Error::other)?;
            let context = capsule_context(header, ordinal, BOUND_PASSPHRASE);
            Ok((
                BOUND_PASSPHRASE,
                portable::wrap_bound(secret.as_key(), pass, b"RSPSPW02", &context)?,
                secret,
            ))
        }
        #[cfg(feature = "dpapi")]
        Recipient::Dpapi => {
            let secret = ffi::generate_master().map_err(Error::other)?;
            let entropy = dpapi_entropy(header, ordinal, DPAPI, None)?;
            Ok((
                DPAPI,
                dpapi::protect(secret.as_key(), Some(&entropy))?,
                secret,
            ))
        }
        #[cfg(all(feature = "password", feature = "dpapi"))]
        Recipient::DpapiPin(pass) => {
            pass.validate_new()?;
            let secret = ffi::generate_master().map_err(Error::other)?;
            let mut salt = [0; 16];
            ffi::random_fill(&mut salt);
            let entropy = dpapi_entropy(header, ordinal, DPAPI_PIN, Some((pass, &salt)))?;
            let blob = dpapi::protect(secret.as_key(), Some(&entropy))?;
            Ok((DPAPI_PIN, [salt.as_slice(), &blob].concat(), secret))
        }
        Recipient::Tpm(alias) => {
            let label = capsule_context(header, ordinal, BOUND_TPM);
            let (capsule, secret) = tpm::encapsulate(alias, &label)?;
            Ok((BOUND_TPM, capsule, secret))
        }
    }
}

fn slot_aad(header: &[u8], ordinal: u8, kind: u8, capsule: &[u8]) -> io::Result<Vec<u8>> {
    Ok([
        b"rspa/slot/v1".as_slice(),
        header,
        &[ordinal, kind],
        &ffi::envelope_hash::digest(capsule, None)?,
    ]
    .concat())
}

fn table_tag(master: &[u8; 32], table: &[u8]) -> io::Result<[u8; 32]> {
    let key = ffi::derive_key(master, b"RSPSMAC1", 0).map_err(Error::other)?;
    ffi::envelope_hash::digest(table, Some(&key))
}

pub(crate) fn wrap(master: &[u8; 32], recipients: &[Recipient]) -> io::Result<Vec<u8>> {
    if !(1..=MAX_SLOTS).contains(&recipients.len()) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "expected one to sixteen recipients",
        ));
    }
    ffi::initialize().map_err(Error::other)?;
    let header = [
        MAGIC.as_slice(),
        &ffi::random_nonce(),
        &[recipients.len() as u8],
    ]
    .concat();
    let mut out = header.clone();
    for (ordinal, recipient) in recipients.iter().enumerate() {
        let (kind, capsule, ss) = make_capsule(recipient, &header, ordinal as u8)?;
        let wrap_key = ffi::derive_key(ss.as_key(), b"RSPSWR01", 0).map_err(Error::other)?;
        drop(ss);
        let aad = slot_aad(&header, ordinal as u8, kind, &capsule)?;
        let mut sealer = Sealer::from_fresh_master(&wrap_key).map_err(Error::other)?;
        drop(wrap_key);
        let record = sealer.seal(&aad, master).map_err(Error::other)?;
        out.push(kind);
        out.extend_from_slice(&(capsule.len() as u32).to_be_bytes());
        out.extend_from_slice(&capsule);
        out.extend_from_slice(record.as_bytes());
        if out.len() + 32 > MAX_ENVELOPE {
            return Err(invalid());
        }
    }
    let tag = table_tag(master, &out)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Issue a slot envelope for an existing legacy, DPAPI or portable key.
/// Retain the old key file and ciphertext. The new envelope must have a new name.
pub fn rewrap(
    old: &Path,
    credential: impl Into<Unlock>,
    new: &Path,
    recipients: &[Recipient],
) -> io::Result<()> {
    let master = credential.into().exportable_master(old)?;
    let wrapped = wrap(key(&master)?, recipients)?;
    drop(master);
    let mut file = RecoveryOrCiphertext::create(new, true)?;
    file.write_all(&wrapped)?;
    file.sync_all()?;
    file.publish()?;
    file.sync_all()
}

struct Slot<'a> {
    kind: u8,
    capsule: &'a [u8],
    record: &'a [u8],
}

fn take<'a>(remaining: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    let (part, rest) = remaining.split_at_checked(n).ok_or_else(invalid)?;
    *remaining = rest;
    Ok(part)
}

fn parse<'a>(table: &'a [u8], index: usize) -> io::Result<Slot<'a>> {
    let mut rest = table;
    let header = take(&mut rest, HEADER)?;
    let count = usize::from(header[HEADER - 1]);
    if !header.starts_with(MAGIC) || !(1..=MAX_SLOTS).contains(&count) || index >= count {
        return Err(invalid());
    }
    let mut selected = None;
    for i in 0..count {
        let kind = take(&mut rest, 1)?[0];
        let length = u32::from_be_bytes(take(&mut rest, 4)?.try_into().unwrap()) as usize;
        let capsule = take(&mut rest, length)?;
        let valid = match kind {
            XWING => length == 1120, // Fixed capsule size, also recognized without the KEM.
            PASSPHRASE => length == 146 && capsule.starts_with(b"RSPKEY02"),
            BOUND_PASSPHRASE => length == 146 && capsule.starts_with(b"RSPSPW02"),
            LEGACY_DPAPI => {
                (9..=super::MAX_KEY_ENVELOPE).contains(&length) && capsule.starts_with(b"RSPKEY01")
            }
            DPAPI => (1..=super::MAX_KEY_ENVELOPE).contains(&length),
            TPM | BOUND_TPM => length == tpm::CAPSULE_SIZE,
            DPAPI_PIN => (17..=16 + super::MAX_KEY_ENVELOPE).contains(&length),
            _ => false,
        };
        let record = take(&mut rest, WRAP)?;
        if !valid || record[0] != 3 {
            return Err(invalid());
        }
        if i == index {
            selected = Some(Slot {
                kind,
                capsule,
                record,
            });
        }
    }
    if !rest.is_empty() {
        return Err(invalid());
    }
    selected.ok_or_else(invalid)
}

#[cfg(any(feature = "password", feature = "dpapi"))]
fn freeze(secret: Locked) -> io::Result<Secret> {
    secret.freeze().map(Secret).map_err(Error::other)
}

fn open_capsule(
    slot: &Slot<'_>,
    credential: &Credential,
    header: &[u8],
    ordinal: u8,
) -> io::Result<Secret> {
    #[cfg(not(feature = "dpapi"))]
    let _ = (header, ordinal);
    match (slot.kind, credential) {
        #[cfg(feature = "kem")]
        (XWING, Credential::XWing(path)) => {
            let bytes = read_bounded(path, ID_MAGIC.len() + super::MAX_KEY_ENVELOPE)?;
            let root = dpapi::identity(&bytes, b"RSPXID02", ID_MAGIC)?;
            let (_, sk) = identity_keys(key(&root)?)?;
            xwing::decapsulate(slot.capsule.try_into().map_err(|_| invalid())?, &sk)
        }
        #[cfg(feature = "password")]
        (PASSPHRASE, Credential::Passphrase(pass)) => {
            portable::unwrap(slot.capsule, pass).and_then(freeze)
        }
        #[cfg(feature = "dpapi")]
        (LEGACY_DPAPI, Credential::Dpapi) => dpapi::unwrap_legacy(slot.capsule).and_then(freeze),
        #[cfg(feature = "dpapi")]
        (DPAPI, Credential::Dpapi) => {
            let entropy = dpapi_entropy(header, ordinal, DPAPI, None)?;
            dpapi::unprotect(slot.capsule, Some(&entropy)).and_then(freeze)
        }
        #[cfg(all(feature = "password", feature = "dpapi"))]
        (DPAPI_PIN, Credential::DpapiPin(pass)) => {
            let (salt, blob) = slot.capsule.split_first_chunk::<16>().ok_or_else(invalid)?;
            let entropy = dpapi_entropy(header, ordinal, DPAPI_PIN, Some((pass, salt)))?;
            dpapi::unprotect(blob, Some(&entropy)).and_then(freeze)
        }
        #[cfg(feature = "password")]
        (BOUND_PASSPHRASE, Credential::Passphrase(pass)) => {
            let context = capsule_context(header, ordinal, BOUND_PASSPHRASE);
            portable::unwrap_bound(slot.capsule, pass, b"RSPSPW02", &context).and_then(freeze)
        }
        (TPM, Credential::Tpm(alias)) => tpm::decapsulate(alias, slot.capsule, &[]),
        (BOUND_TPM, Credential::Tpm(alias)) => tpm::decapsulate(
            alias,
            slot.capsule,
            &capsule_context(header, ordinal, BOUND_TPM),
        ),
        _ => Err(invalid()),
    }
}

fn unwrap(bytes: &[u8], index: usize, credential: &Credential) -> io::Result<Locked> {
    if bytes.len() > MAX_ENVELOPE {
        return Err(invalid());
    }
    let (table, tag) = bytes.split_last_chunk::<32>().ok_or_else(invalid)?;
    let slot = parse(table, index)?;
    let ss =
        open_capsule(&slot, credential, &table[..HEADER], index as u8).map_err(|_| invalid())?;
    let wrap_key = ffi::derive_key(ss.as_key(), b"RSPSWR01", 0).map_err(Error::other)?;
    drop(ss);
    let aad = slot_aad(&table[..HEADER], index as u8, slot.kind, slot.capsule)?;
    let opener = Opener::from_key(wrap_key.as_key()).map_err(Error::other)?;
    drop(wrap_key);
    let mut master = Locked::zeroed(32).map_err(Error::other)?;
    opener
        .open_record(&aad, slot.record, &mut master)
        .map_err(|e| match e {
            crate::OpenError::ResourcesUnavailable => Error::other(e),
            _ => invalid(),
        })?;
    let mut expected = table_tag(key(&master)?, table)?;
    let authenticated = ffi::envelope_hash::same_tag(&expected, tag);
    ffi::erase(&mut expected);
    if !authenticated {
        return Err(invalid());
    }
    Ok(master)
}

pub(crate) fn unlock(path: &Path, index: usize, credential: &Credential) -> io::Result<Locked> {
    unwrap(&read_bounded(path, MAX_ENVELOPE)?, index, credential)
}

#[cfg(all(test, any(feature = "dpapi", feature = "password")))]
mod tests {
    use super::*;
    #[cfg(feature = "kem")]
    use std::fs;

    #[cfg(feature = "kem")]
    struct TestDir(PathBuf);

    #[cfg(feature = "kem")]
    impl TestDir {
        fn new() -> Self {
            ffi::initialize().unwrap();
            let id: String = ffi::random_nonce()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let path = std::env::temp_dir().join(format!("rspa-slot-test-{id}"));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn name(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    #[cfg(feature = "kem")]
    impl Drop for TestDir {
        fn drop(&mut self) {
            for entry in fs::read_dir(&self.0).unwrap() {
                fs::remove_file(entry.unwrap().path()).unwrap();
            }
            fs::remove_dir(&self.0).unwrap();
        }
    }

    #[cfg(feature = "cli")]
    #[test]
    fn role_bound_dpapi_and_confirmed_legacy_backup_migration() {
        use crate::file::{self, MigrationBackup};
        let dir = TestDir::new();
        let (old, migrated, wire) = (dir.name("old"), dir.name("new"), dir.name("wire"));
        let fresh = ffi::generate_master().unwrap();
        let root = fresh.as_key();
        let legacy = [b"RSPKEY01".as_slice(), &dpapi::protect(root, None).unwrap()].concat();
        fs::write(&old, legacy).unwrap();
        assert!(Unlock::Key(None).exportable_master(&old).is_err());
        let mut sealer = Sealer::from_fresh_master(&fresh).unwrap();
        let backup = sealer
            .seal(file::FILE_AAD, b"legacy public fixture")
            .unwrap();
        fs::write(&wire, backup.as_bytes()).unwrap();
        file::migrate_file_key(&old, &wire, &migrated, MigrationBackup::File(None)).unwrap();
        let typed = fs::read(&migrated).unwrap();
        assert!(typed.starts_with(b"RSPKEY03"));
        assert_eq!(dpapi::unwrap(&typed).unwrap().as_slice(), root);
        let other = dpapi::wrap_for(root, b"RSPSIG02").unwrap();
        assert!(dpapi::unwrap_for(&other, b"RSPKEY03").is_err());
        let wrong = dir.name("wrong");
        fs::write(&wrong, b"unrelated backup").unwrap();
        let absent = dir.name("absent");
        assert!(
            file::migrate_file_key(&old, &wrong, &absent, MigrationBackup::File(None)).is_err()
        );
        assert!(!absent.exists());
    }

    #[cfg(feature = "password")]
    #[test]
    fn bound_passphrase_slot_requires_its_position_and_one_rejection_message() {
        let pass = || Passphrase::read(b"public fixture".as_slice()).unwrap();
        let envelope = wrap(&[42; 32], &[Recipient::Passphrase(pass())]).unwrap();
        let table = &envelope[..envelope.len() - 32];
        let slot = parse(table, 0).unwrap();
        assert_eq!(slot.kind, BOUND_PASSPHRASE);
        assert!(open_capsule(&slot, &Credential::Passphrase(pass()), &table[..HEADER], 1).is_err());
        let expected = invalid().to_string();
        let wrong = Passphrase::read(b"different fixture".as_slice()).unwrap();
        assert_eq!(
            unwrap(&envelope, 0, &Credential::Passphrase(wrong))
                .err()
                .unwrap()
                .to_string(),
            expected
        );
        for offset in [table.len() - 1, envelope.len() - 1] {
            let mut changed = envelope.clone();
            changed[offset] ^= 1;
            assert_eq!(
                unwrap(&changed, 0, &Credential::Passphrase(pass()))
                    .err()
                    .unwrap()
                    .to_string(),
                expected
            );
        }
    }

    #[cfg(feature = "password")]
    #[test]
    fn independent_portable_slot_vector() {
        let envelope = include_bytes!("../../tests/vectors/passphrase-slot.bin");
        let pass = Passphrase::read(b"public test passphrase".as_slice()).unwrap();
        let recovered = unwrap(envelope, 0, &Credential::Passphrase(pass)).unwrap();
        let expected: [u8; 32] = std::array::from_fn(|i| 32 + i as u8);
        assert_eq!(recovered.as_slice(), expected);
    }

    #[cfg(feature = "dpapi")]
    #[test]
    fn windows_requires_the_exact_context_to_unwrap_new_dpapi_slots() {
        let master = [0x3e; 32];
        let envelope = wrap(&master, &[Recipient::Dpapi]).unwrap();
        let table = &envelope[..envelope.len() - 32];
        let selected = parse(table, 0).unwrap();
        assert_eq!(selected.kind, DPAPI);
        let header = &table[..HEADER];
        assert!(dpapi::unprotect(selected.capsule, None).is_err());
        assert!(open_capsule(&selected, &Credential::Dpapi, header, 1).is_err());
        let mut other = header.to_vec();
        other[8] ^= 1;
        assert!(open_capsule(&selected, &Credential::Dpapi, &other, 0).is_err());
        assert_eq!(
            unwrap(&envelope, 0, &Credential::Dpapi).unwrap().as_slice(),
            master
        );
    }

    #[cfg(feature = "dpapi")]
    #[test]
    fn legacy_type_three_dpapi_slot_still_recovers_the_master() {
        let master = [0x82; 32];
        let secret = ffi::generate_master().unwrap();
        let capsule = [
            b"RSPKEY01".as_slice(),
            &dpapi::protect(secret.as_key(), None).unwrap(),
        ]
        .concat();
        let header = [MAGIC.as_slice(), &[0x19; 24], &[1]].concat();
        let wrap_key = ffi::derive_key(secret.as_key(), b"RSPSWR01", 0).unwrap();
        let record = Sealer::from_fresh_master(&wrap_key)
            .unwrap()
            .seal(
                &slot_aad(&header, 0, LEGACY_DPAPI, &capsule).unwrap(),
                &master,
            )
            .unwrap();
        let mut envelope = [
            header.as_slice(),
            &[LEGACY_DPAPI],
            &(capsule.len() as u32).to_be_bytes(),
            &capsule,
            record.as_bytes(),
        ]
        .concat();
        let tag = table_tag(&master, &envelope).unwrap();
        envelope.extend_from_slice(&tag);
        assert_eq!(
            unwrap(&envelope, 0, &Credential::Dpapi).unwrap().as_slice(),
            master
        );
    }

    #[cfg(all(feature = "kem", feature = "password"))]
    #[test]
    fn mixed_slot_types_open_the_same_master() {
        let dir = TestDir::new();
        let (public, private) = (dir.name("public"), dir.name("identity"));
        generate_recipient_pair(crate::file::KeyPairPaths {
            public: &public,
            private: &private,
        })
        .unwrap();
        assert!(fs::read(&private).unwrap().starts_with(b"RSPXID02"));
        let pk = fs::read(&public).unwrap();
        assert!(pk.starts_with(PUB_MAGIC));
        assert_eq!(pk.len(), PUB_MAGIC.len() + xwing::PK);
        let pass = || Passphrase::read(b"example test passphrase".as_slice()).unwrap();
        let master = [0x79; 32];
        let recipients = [
            Recipient::XWing(public),
            Recipient::Passphrase(pass()),
            Recipient::Dpapi,
        ];
        let envelope = wrap(&master, &recipients).unwrap();
        let (other_pk, other_sk) = (dir.name("other-pk"), dir.name("other-sk"));
        generate_recipient_pair(crate::file::KeyPairPaths {
            public: &other_pk,
            private: &other_sk,
        })
        .unwrap();
        assert!(unwrap(&envelope, 0, &Credential::XWing(other_sk)).is_err());
        let wrong = Passphrase::read(b"other example phrase".as_slice()).unwrap();
        assert!(unwrap(&envelope, 1, &Credential::Passphrase(wrong)).is_err());
        assert!(unwrap(&envelope, 0, &Credential::Dpapi).is_err());
        assert!(unwrap(&envelope, 3, &Credential::Dpapi).is_err());
        for (i, cred) in [
            Credential::XWing(private),
            Credential::Passphrase(pass()),
            Credential::Dpapi,
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(unwrap(&envelope, i, cred).unwrap().as_slice(), master);
        }
    }

    #[cfg(feature = "dpapi")]
    #[test]
    fn credential_authenticates_entire_table_and_rejects_noncanonical_frames() {
        let envelope = wrap(&[4; 32], &[Recipient::Dpapi, Recipient::Dpapi]).unwrap();
        let len = u32::from_be_bytes(envelope[HEADER + 1..HEADER + 5].try_into().unwrap()) as usize;
        let second = HEADER + 5 + len + WRAP;
        for at in [
            0,
            8,
            HEADER - 1,
            HEADER,
            HEADER + 1,
            HEADER + 5,
            second - 1,
            second,
            second + 1,
            second + 13,
            envelope.len() - 33,
            envelope.len() - 1,
        ] {
            let mut edited = envelope.clone();
            edited[at] ^= 0x80;
            assert!(
                unwrap(&edited, 0, &Credential::Dpapi).is_err(),
                "changed offset {at}"
            );
        }
        for n in [
            0,
            HEADER - 1,
            HEADER,
            HEADER + 3,
            second,
            envelope.len() - 1,
        ] {
            assert!(unwrap(&envelope[..n], 0, &Credential::Dpapi).is_err());
        }
        let mut extra = envelope;
        extra.push(0);
        assert!(unwrap(&extra, 0, &Credential::Dpapi).is_err());
        assert!(unwrap(&vec![0; MAX_ENVELOPE + 1], 0, &Credential::Dpapi).is_err());
        assert!(wrap(&[0; 32], &[]).is_err());
        let too_many: Vec<_> = (0..=MAX_SLOTS).map(|_| Recipient::Dpapi).collect();
        assert!(wrap(&[0; 32], &too_many).is_err());
    }

    #[cfg(feature = "kem")]
    #[test]
    fn rewrap_existing_key_without_changing_source_and_preserve_existing_destinations() {
        let dir = TestDir::new();
        let master = [0xc5; 32];
        let (old, new) = (dir.name("old"), dir.name("new"));
        fs::write(&old, dpapi::wrap(&master).unwrap()).unwrap();
        let before = fs::read(&old).unwrap();
        rewrap(&old, None, &new, &[Recipient::Dpapi]).unwrap();
        let first = fs::read(&new).unwrap();
        assert_eq!(
            unlock(&new, 0, &Credential::Dpapi).unwrap().as_slice(),
            master
        );
        assert!(rewrap(&old, None, &new, &[Recipient::Dpapi]).is_err());
        assert_eq!(fs::read(&new).unwrap(), first);
        assert_eq!(fs::read(&old).unwrap(), before);
        let private = dir.name("private");
        assert!(
            generate_recipient_pair(crate::file::KeyPairPaths {
                public: &new,
                private: &private
            })
            .is_err()
        );
        assert!(!private.exists());
        assert_eq!(fs::read(&new).unwrap(), first);
    }
}
