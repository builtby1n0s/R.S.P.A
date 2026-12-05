//! Streaming file encryption with a fresh, separate key per file.
use super::stream::{Direction, MAX_CHUNK, Padding, StreamSender};
use super::{OpenError, Opener, Record, SEALS_PER_KEY, Sealer, ffi};
#[cfg(feature = "password")]
pub use crate::ffi::portable::Passphrase;
/// No passphrase values can be constructed without the password feature.
#[cfg(not(feature = "password"))]
pub type Passphrase = std::convert::Infallible;

pub(crate) const MAX_KEY_ENVELOPE: usize = 16 * 1024;
#[cfg(not(feature = "dpapi"))]
fn dpapi_disabled() -> Error {
    Error::new(
        ErrorKind::Unsupported,
        "enable the dpapi feature for current-user recovery",
    )
}
use std::fs::File;
use std::io::{self, Error, ErrorKind, Read, Write};
use std::path::{Component, Path, Prefix};

#[cfg(feature = "cli")]
pub mod archive;
pub mod epoch;
pub mod paper;
mod reader;
pub mod seek;
pub mod slots;
#[cfg(feature = "cli")]
mod spool;
#[cfg(feature = "cli")]
pub mod workflows;
pub(crate) use reader::SyncedPlaintext;

const FILE_AAD: &[u8] = b"rspa/file/v1";
pub(crate) fn invalid_path() -> Error {
    Error::new(
        ErrorKind::InvalidInput,
        "expected an ordinary disk file path",
    )
}

pub(crate) fn ordinary_name(name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy();
    if name.contains([':', '/', '\\', '\0'])
        || name.ends_with([' ', '.'])
        || name.chars().any(char::is_control)
    {
        return false;
    }
    let base = name.split('.').next().unwrap_or("").trim_end();
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        .iter()
        .any(|reserved| base.eq_ignore_ascii_case(reserved))
    {
        return false;
    }
    if let Some((prefix, suffix)) = base.split_at_checked(3)
        && (prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT"))
    {
        return !matches!(
            suffix,
            "0" | "1"
                | "2"
                | "3"
                | "4"
                | "5"
                | "6"
                | "7"
                | "8"
                | "9"
                | "\u{b9}"
                | "\u{b2}"
                | "\u{b3}"
        );
    }
    true
}

/// Quote a path for terminal output, escaping every non-ASCII or nonprinting character.
pub fn terminal_path(path: &Path) -> String {
    let mut rendered = String::from("\"");
    for character in path.to_string_lossy().chars() {
        rendered.extend(character.escape_default());
    }
    rendered.push('"');
    rendered
}

// NtCreateFile resolves the validated name in one no-reparse operation.
pub(crate) fn validate_components(path: &Path) -> io::Result<()> {
    for component in path.components() {
        match component {
            Component::Prefix(p)
                if !matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) =>
            {
                return Err(invalid_path());
            }
            Component::Normal(name) if !ordinary_name(name) => return Err(invalid_path()),
            Component::ParentDir => return Err(invalid_path()),
            _ => {}
        }
    }
    Ok(())
}

pub(crate) fn disk_file(path: &Path, mode: ffi::FileMode) -> io::Result<File> {
    validate_components(path)?;
    let full = std::path::absolute(path)?;
    validate_components(&full)?;
    if full.file_name().is_none() && !mode.allows_root() {
        return Err(invalid_path());
    }
    let mut components = full.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(invalid_path());
    };
    let (Prefix::Disk(drive) | Prefix::VerbatimDisk(drive)) = prefix.kind() else {
        return Err(invalid_path());
    };
    if components.next() != Some(Component::RootDir) {
        return Err(invalid_path());
    }
    ffi::open_disk_file(drive, components.as_path(), mode)
}

fn open_input(path: &Path) -> io::Result<(File, u64)> {
    let file = disk_file(path, ffi::FileMode::Input)?;
    let len = file.metadata()?.len();
    Ok((file, len))
}

fn check_eof(file: &mut impl Read) -> io::Result<()> {
    let mut extra = [0u8; 1];
    let result = file.read(&mut extra);
    ffi::erase(&mut extra);
    if result? == 0 {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::InvalidData,
            "input size changed while reading",
        ))
    }
}

fn bounded_input(path: &Path, limit: usize) -> io::Result<(File, usize)> {
    let (file, size) = open_input(path)?;
    if size > limit as u64 {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("{} exceeds {limit} bytes", terminal_path(path)),
        ));
    }
    Ok((file, size as usize))
}

pub(crate) fn new_output(path: &Path, private: bool) -> io::Result<File> {
    disk_file(
        path,
        if private {
            ffi::FileMode::Private
        } else {
            ffi::FileMode::Ciphertext
        },
    )
    .map_err(|e| {
        Error::new(
            e.kind(),
            format!("cannot create {} ({e})", terminal_path(path)),
        )
    })
}

const FILE_MAGIC: &[u8; 8] = b"RSPAFS01";
const STREAM_CONTEXT: &[u8] = b"rspa/file/v2";
const FILE_DIRECTION: Direction = Direction::InitiatorToResponder;
/// Capacity with a fresh key and full chunks. Padding or short chunks consume slots sooner.
pub const MAX_FILE_PLAINTEXT: u64 = SEALS_PER_KEY * MAX_CHUNK as u64;

fn check_file_capacity(size: u64) -> io::Result<()> {
    if size > MAX_FILE_PLAINTEXT {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "file exceeds the per-key stream limit",
        ));
    }
    Ok(())
}

fn write_frame(file: &mut impl Write, record: Record) -> io::Result<()> {
    let bytes = record.as_bytes();
    file.write_all(&(bytes.len() as u32).to_be_bytes())?;
    file.write_all(bytes)
}

fn write_stream(
    mut source: File,
    mut remaining: u64,
    sealer: &mut Sealer,
    output: &mut impl Write,
) -> io::Result<()> {
    let mut sender =
        StreamSender::new(sealer, FILE_DIRECTION, STREAM_CONTEXT).map_err(Error::other)?;
    output.write_all(FILE_MAGIC)?;
    output.write_all(&sender.id())?;
    let mut buffer =
        ffi::Locked::zeroed(remaining.min(MAX_CHUNK as u64) as usize).map_err(Error::other)?;
    while remaining > MAX_CHUNK as u64 {
        source.read_exact(&mut buffer)?;
        write_frame(
            output,
            sender.chunk(&buffer, Padding::None).map_err(Error::other)?,
        )?;
        remaining -= MAX_CHUNK as u64;
    }
    let final_bytes = &mut buffer[..remaining as usize];
    source.read_exact(final_bytes)?;
    check_eof(&mut source)?;
    write_frame(
        output,
        sender
            .finish(final_bytes, Padding::None)
            .map_err(Error::other)?,
    )
}

/// Select a whole-file streaming format. Each file gets a fresh independent master.
pub enum FileProfile {
    /// RSPAFS01, at most 64 GiB minus 5 MiB with full unpadded chunks.
    Stream,
    /// RSPSTR02, with keys derived for each 1,024 frames. Zero selects unpadded
    /// frames. A power of two in 256..=65,536 fixes the encrypted payload size.
    Epoch { bucket: u32 },
}

/// How to wrap the freshly generated file master for recovery.
pub enum Recovery {
    /// None selects current-user DPAPI. A passphrase selects a portable RSPKEY02 envelope.
    Key(Option<Passphrase>),
    /// Each listed recipient can unlock the same file master independently.
    Slots(Vec<slots::Recipient>),
}

impl From<Option<Passphrase>> for Recovery {
    fn from(pass: Option<Passphrase>) -> Self {
        Self::Key(pass)
    }
}

/// Named destinations avoid swapping a shareable key with a private identity.
pub struct KeyPairPaths<'a> {
    pub public: &'a Path,
    pub private: &'a Path,
}

impl Recovery {
    fn wrap(self, master: &[u8; 32]) -> io::Result<Vec<u8>> {
        match self {
            #[cfg(feature = "password")]
            Self::Key(Some(pass)) => ffi::portable::wrap(master, &pass),
            #[cfg(not(feature = "password"))]
            Self::Key(Some(pass)) => match pass {},
            #[cfg(feature = "dpapi")]
            Self::Key(None) => ffi::dpapi::wrap(master),
            #[cfg(not(feature = "dpapi"))]
            Self::Key(None) => Err(dpapi_disabled()),
            Self::Slots(recipients) => slots::wrap(master, &recipients),
        }
    }
}

/// Credential for a recovery file. Slot indices follow the writer's recipient order.
pub enum Unlock {
    Key(Option<Passphrase>),
    /// Read exactly 32 raw bytes. This explicitly selects legacy recovery.
    LegacyRaw,
    Slot {
        index: usize,
        credential: slots::Credential,
    },
}

impl From<Option<Passphrase>> for Unlock {
    fn from(pass: Option<Passphrase>) -> Self {
        Self::Key(pass)
    }
}

impl Unlock {
    fn master(self, path: &Path) -> io::Result<ffi::Locked> {
        self.read_for(path, true)
    }

    // Historical untyped DPAPI blobs can be used for recovery, but must first
    // demonstrate their role by authenticating a backup before exporting them.
    fn exportable_master(self, path: &Path) -> io::Result<ffi::Locked> {
        self.read_for(path, false)
    }

    fn read_for(self, path: &Path, allow_untyped: bool) -> io::Result<ffi::Locked> {
        match self {
            Self::Key(pass) => load_master(path, pass, false, allow_untyped),
            Self::LegacyRaw => load_master(path, None, true, allow_untyped),
            Self::Slot { index, credential } => slots::unlock(path, index, &credential),
        }
    }
}

/// Encrypt a streaming file with a fresh DPAPI-wrapped key. Both outputs must be new.
pub fn encrypt(input: &Path, output: &Path, key_path: &Path) -> io::Result<()> {
    encrypt_with_recovery(input, output, key_path, None)
}

/// A passphrase selects portable RSPKEY02 recovery. None selects current-user DPAPI.
pub fn encrypt_with_recovery(
    input: &Path,
    output: &Path,
    key_path: &Path,
    pass: Option<Passphrase>,
) -> io::Result<()> {
    encrypt_profile(
        input,
        output,
        key_path,
        FileProfile::Stream,
        Recovery::Key(pass),
    )
}

/// Write a streaming ciphertext and a separate recovery envelope to two new paths.
pub fn encrypt_profile(
    input: &Path,
    output: &Path,
    key_path: &Path,
    profile: FileProfile,
    recovery: Recovery,
) -> io::Result<()> {
    let (source, size) = open_input(input)?;
    if matches!(profile, FileProfile::Stream) {
        check_file_capacity(size)?;
    }
    let master = ffi::generate_master().map_err(Error::other)?;
    let mut sealer = Sealer::from_fresh_master(&master).map_err(Error::other)?;
    let recovery = recovery.wrap(master.as_key())?;
    drop(master);

    let mut encrypted = ffi::RecoveryOrCiphertext::create(output, false)?;
    let mut key = ffi::RecoveryOrCiphertext::create(key_path, true)?;
    match profile {
        FileProfile::Stream => write_stream(source, size, &mut sealer, &mut encrypted)?,
        FileProfile::Epoch { bucket } => {
            epoch::write(source, size, &sealer, &mut encrypted, bucket)?
        }
    }
    drop(sealer);
    encrypted.sync_all()?;
    key.write_all(&recovery)?;
    key.sync_all()?;
    publish_after_key(&key, || encrypted.publish())?;
    encrypted.sync_all().map_err(|error| {
        Error::other(format!(
            "both outputs were published, but the final ciphertext flush failed ({error})"
        ))
    })
}

fn publish_after_key(
    key: &ffi::RecoveryOrCiphertext,
    publish_ciphertext: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    // Publish an independently usable key first. Both files already contain
    // synced, complete data. Re-arm key deletion if ciphertext stays unpublished.
    key.publish()?;
    if let Err(error) = key.sync_all().and_then(|_| publish_ciphertext()) {
        key.discard().map_err(|rollback| {
            Error::other(format!(
                "output publication failed ({error}) and key cleanup failed ({rollback})"
            ))
        })?;
        return Err(error);
    }
    Ok(())
}

impl From<OpenError> for io::Error {
    fn from(e: OpenError) -> Self {
        map_open_error(e)
    }
}

fn map_open_error(e: OpenError) -> Error {
    match e {
        OpenError::ResourcesUnavailable => Error::other(e),
        OpenError::InvalidRecord => Error::new(ErrorKind::InvalidData, e),
    }
}

fn load_master(
    key_path: &Path,
    pass: Option<Passphrase>,
    legacy: bool,
    allow_untyped: bool,
) -> io::Result<ffi::Locked> {
    #[cfg(not(feature = "dpapi"))]
    let _ = allow_untyped;
    let (mut key, key_size) = bounded_input(key_path, MAX_KEY_ENVELOPE)?;
    if legacy != (key_size == 32) {
        return Err(Error::new(
            ErrorKind::InvalidData,
            if legacy {
                "legacy raw keys must contain exactly 32 bytes"
            } else {
                "raw 32-byte keys require explicit legacy recovery (--legacy-raw-key)"
            },
        ));
    }
    let master = if legacy {
        let mut old = ffi::Locked::zeroed(32).map_err(Error::other)?;
        key.read_exact(&mut old)?;
        check_eof(&mut key)?;
        old
    } else {
        let mut envelope = vec![0; key_size];
        key.read_exact(&mut envelope)?;
        check_eof(&mut key)?;
        if envelope.starts_with(b"RSPSLT01") {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "recipient envelope requires a slot index and credential",
            ));
        }
        if envelope.starts_with(b"RSPKEY02") && pass.is_none() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "portable file key requires a passphrase",
            ));
        }
        if pass.is_some()
            && (envelope.starts_with(b"RSPKEY01") || envelope.starts_with(b"RSPKEY03"))
        {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "current-user file key uses Windows DPAPI",
            ));
        }
        match pass {
            #[cfg(feature = "password")]
            Some(pass) => ffi::portable::unwrap(&envelope, &pass)?,
            #[cfg(not(feature = "password"))]
            Some(pass) => match pass {},
            #[cfg(feature = "dpapi")]
            None if allow_untyped => ffi::dpapi::unwrap(&envelope)?,
            #[cfg(feature = "dpapi")]
            None if envelope.starts_with(b"RSPKEY01") => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "migrate the legacy DPAPI key with its authenticated backup before exporting",
                ));
            }
            #[cfg(feature = "dpapi")]
            None => ffi::dpapi::unwrap_for(&envelope, ffi::dpapi::MAGIC)?,

            #[cfg(not(feature = "dpapi"))]
            None => return Err(dpapi_disabled()),
        }
    };
    Ok(master)
}

fn load_opener(key_path: &Path, credential: impl Into<Unlock>) -> io::Result<Opener> {
    let master = credential.into().master(key_path)?;
    Opener::from_key(master.as_slice().try_into().expect("32-byte recovery key"))
        .map_err(Error::other)
}

/// Evidence required to migrate an untyped historical file key.
#[cfg(feature = "cli")]
pub enum MigrationBackup<'a> {
    File(Option<&'a str>),
    Directory(Option<&'a str>),
    Seek { trusted_signer: Option<&'a Path> },
}

/// Migrate an old untyped DPAPI file key only after authenticating its backup.
#[cfg(feature = "cli")]
pub fn migrate_file_key(
    old: &Path,
    backup: &Path,
    new: &Path,
    evidence: MigrationBackup<'_>,
) -> io::Result<()> {
    let (mut file, n) = bounded_input(old, MAX_KEY_ENVELOPE)?;
    let mut bytes = vec![0; n];
    file.read_exact(&mut bytes)?;
    check_eof(&mut file)?;
    let master = ffi::dpapi::unwrap_legacy(&bytes)?;
    let key: &[u8; 32] = master.as_slice().try_into().expect("DPAPI key width");
    // The source key handle remains open with write/delete sharing denied.
    match evidence {
        MigrationBackup::File(aad) => {
            let opener = Opener::from_key(key).map_err(Error::other)?;
            reader::authenticate_reader(
                &mut open_input(backup)?.0,
                &opener,
                &workflows::context(aad, false)?,
                io::sink(),
            )?;
        }
        MigrationBackup::Directory(aad) => {
            archive::verify(Some(backup), old, Unlock::Key(None), aad)?
        }
        MigrationBackup::Seek { trusted_signer } => {
            seek::verify(backup, old, Unlock::Key(None), trusted_signer)?
        }
    }
    write_private(new, &ffi::dpapi::wrap(key)?)
}

#[cfg(feature = "cli")]
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = ffi::RecoveryOrCiphertext::create(path, true)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    file.publish()
}

/// Transfer a signing or X-Wing root between current-user and portable protection.
/// The identity purpose is authenticated under both protections.
#[cfg(feature = "cli")]
pub fn transfer_identity(
    old: &Path,
    new: &Path,
    pass: Passphrase,
    restore: bool,
    trusted_public: Option<&Path>,
) -> io::Result<()> {
    let (mut source, size) = bounded_input(old, MAX_KEY_ENVELOPE + 8)?;
    let mut bytes = vec![0; size];
    source.read_exact(&mut bytes)?;
    check_eof(&mut source)?;
    let magic = bytes.first_chunk::<8>().ok_or(ErrorKind::InvalidData)?;
    let (local, legacy, portable) = match (restore, magic) {
        (true, b"RSPXPW01") | (false, b"RSPXID01" | b"RSPXID02") => {
            (b"RSPXID02", b"RSPXID01", b"RSPXPW01")
        }
        (true, b"RSPSPW01") | (false, b"RSPSIG01" | b"RSPSIG02") => {
            (b"RSPSIG02", b"RSPSIG01", b"RSPSPW01")
        }
        _ => {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "unexpected identity file or protection mode",
            ));
        }
    };
    let root = if restore {
        ffi::portable::unwrap_bound(&bytes, &pass, portable, local)?
    } else {
        ffi::dpapi::identity(&bytes, local, legacy)?
    };
    let key = root.as_slice().try_into().expect("identity root width");
    if magic == legacy || trusted_public.is_some() {
        let path = trusted_public.ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidInput,
                "backing up a legacy identity requires its independently trusted --public key",
            )
        })?;
        let (mut file, n) = bounded_input(path, 8 + ffi::xwing::PK)?;
        let mut expected = vec![0; n];
        file.read_exact(&mut expected)?;
        check_eof(&mut file)?;
        let matches = if local == b"RSPXID02" {
            expected.strip_prefix(b"RSPXPK01") == Some(slots::identity_keys(key)?.0.as_slice())
        } else {
            let public = if n == 32 {
                Some(expected.as_slice())
            } else {
                expected.strip_prefix(b"RSPSPK01")
            };
            public == Some(seek::signing_key(key)?.public.as_slice())
        };
        if !matches {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "identity does not match the trusted public key",
            ));
        }
    }
    let wrapped = if restore {
        ffi::dpapi::wrap_for(key, local)?
    } else {
        ffi::portable::wrap_bound(key, &pass, portable, local)?
    };
    write_private(new, &wrapped)
}

/// Rewrap a DPAPI master into a new portable key file.
#[cfg(feature = "password")]
pub fn rewrap_key(old: &Path, new: &Path, pass: Passphrase) -> io::Result<()> {
    rewrap_key_with(old, Unlock::Key(None), new, pass)
}

/// Rewrap the same master under a new passphrase in a fresh file. Copies of the
/// earlier envelope can still unlock the backup with the earlier passphrase.
#[cfg(feature = "password")]
pub fn rotate_passphrase(
    old: &Path,
    previous: Passphrase,
    new: &Path,
    next: Passphrase,
) -> io::Result<()> {
    rewrap_key_with(old, Unlock::Key(Some(previous)), new, next)
}

/// Verify the source credential and the replacement envelope before publishing.
#[cfg(feature = "password")]
pub fn rewrap_key_with(
    old: &Path,
    previous: Unlock,
    new: &Path,
    pass: Passphrase,
) -> io::Result<()> {
    let original = previous.exportable_master(old)?;
    let master = original.as_slice().try_into().expect("32-byte master");
    let envelope = ffi::portable::wrap(master, &pass)?;
    let recovered = ffi::portable::unwrap(&envelope, &pass)?;
    if !ffi::envelope_hash::same_tag(
        master,
        recovered.as_slice().try_into().expect("32-byte master"),
    ) {
        return Err(Error::other("rewrapped key failed verification"));
    }
    drop(recovered);
    drop(original);
    drop(pass);
    let mut output = ffi::RecoveryOrCiphertext::create(new, true)?;
    output.write_all(&envelope)?;
    output.sync_all()?;
    output.publish()
}

/// Authenticate all records and physical EOF without creating a plaintext file.
pub fn verify(input: &Path, key_path: &Path) -> io::Result<()> {
    verify_with_recovery(input, key_path, None)
}

/// Verify with the selected recovery method.
pub fn verify_with_recovery(
    input: &Path,
    key_path: &Path,
    pass: impl Into<Unlock>,
) -> io::Result<()> {
    reader::verify(input, &load_opener(key_path, pass)?)
}

/// Stage plaintext with delete-on-close until authentication, EOF and sync succeed.
pub fn decrypt(input: &Path, output: &Path, key_path: &Path) -> io::Result<()> {
    decrypt_with_recovery(input, output, key_path, None)
}

/// Decrypt with the selected recovery method.
pub fn decrypt_with_recovery(
    input: &Path,
    output: &Path,
    key_path: &Path,
    pass: impl Into<Unlock>,
) -> io::Result<()> {
    let opener = load_opener(key_path, pass)?;
    let verified = reader::restore(input, &opener, output)?;
    ffi::publish(verified.sync()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{OsStr, OsString};
    use std::os::windows::ffi::OsStringExt;

    #[test]
    fn ordinary_names_reject_controls_without_rejecting_unicode() {
        assert!(ordinary_name(OsStr::new("r\u{e9}sum\u{e9} 2026.txt")));
        for name in [
            "line\rreturn",
            "line\nfeed",
            "escape\u{1b}sequence",
            "bell\u{7}name",
            "delete\u{7f}name",
            "next\u{85}line",
        ] {
            assert!(!ordinary_name(OsStr::new(name)), "accepted {name:?}");
        }
    }

    #[test]
    fn terminal_paths_are_quoted_and_ascii_escaped() {
        assert_eq!(
            terminal_path(Path::new("safe name\r\n\u{1b}\u{7}\u{7f}\u{85}r\u{e9}sum\u{e9}.txt")),
            "\"safe name\\r\\n\\u{1b}\\u{7}\\u{7f}\\u{85}r\\u{e9}sum\\u{e9}.txt\""
        );
        assert_eq!(
            terminal_path(Path::new(r#"C:\safe "file".txt"#)),
            r#""C:\\safe \"file\".txt""#
        );
    }

    #[test]
    fn terminal_paths_escape_non_unicode_names() {
        let name = OsString::from_wide(&[b'x' as u16, 0xd800]);
        assert_eq!(terminal_path(Path::new(&name)), r#""x\u{fffd}""#);
    }

    #[cfg(not(feature = "dpapi"))]
    #[test]
    fn unavailable_default_recovery_returns_an_error() {
        let error = Recovery::Key(None).wrap(&[42; 32]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Unsupported);
    }

    #[test]
    fn fresh_key_file_capacity_is_exact() {
        let limit = (64u64 << 30) - (5u64 << 20);
        assert_eq!(MAX_FILE_PLAINTEXT, limit);
        assert!(check_file_capacity(limit).is_ok());
        assert!(check_file_capacity(limit + 1).is_err());
    }

    #[test]
    fn failed_second_publication_discards_the_new_key() {
        let token = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rspa-pair-{}-{token}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let key_path = dir.join("key");
        {
            let key = ffi::RecoveryOrCiphertext::create(&key_path, true).unwrap();
            let error = publish_after_key(&key, || {
                Err(Error::other("simulated second publication failure"))
            })
            .unwrap_err();
            assert_eq!(error.to_string(), "simulated second publication failure");
        }
        assert!(!key_path.exists());
        std::fs::remove_dir(dir).unwrap();
    }
}
