//! Single-file format 0x03 encryption with a fresh, separate key per file.
use super::{MAX_PLAINTEXT, MAX_RECORD, Opener, Sealer, ffi};
use std::fs::File;
use std::io::{self, Error, ErrorKind, Read, Write};
use std::path::{Component, Path, Prefix};

const FILE_AAD: &[u8] = b"rspa/file/v1";
fn invalid_path() -> Error {
    Error::new(
        ErrorKind::InvalidInput,
        "expected an ordinary disk file path",
    )
}

fn ordinary_name(name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy();
    if name.contains([':', '/', '\\', '\0']) || name.ends_with([' ', '.']) {
        return false;
    }
    let base = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    if matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return false;
    }
    !matches!(
        base.strip_prefix("COM")
            .or_else(|| base.strip_prefix("LPT")),
        Some("0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
    )
}

// NtCreateFile resolves the validated name in one no-reparse operation.
fn validate_components(path: &Path) -> io::Result<()> {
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

fn disk_file(path: &Path, mode: ffi::FileMode) -> io::Result<File> {
    validate_components(path)?;
    let full = std::path::absolute(path)?;
    validate_components(&full)?;
    if full.file_name().is_none() {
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

fn check_eof(file: &mut File) -> io::Result<()> {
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
            format!("{} exceeds {limit} bytes", path.display()),
        ));
    }
    Ok((file, size as usize))
}

fn new_output(path: &Path, private: bool) -> io::Result<File> {
    disk_file(
        path,
        if private {
            ffi::FileMode::Private
        } else {
            ffi::FileMode::Ciphertext
        },
    )
    .map_err(|e| Error::new(e.kind(), format!("cannot create {} ({e})", path.display())))
}

/// Encrypt one file of up to 65,536 bytes. Both output paths must be new.
/// The recovery key is wrapped by Windows DPAPI for the current user.
pub fn encrypt(input: &Path, output: &Path, key_path: &Path) -> io::Result<()> {
    let (mut source, size) = bounded_input(input, MAX_PLAINTEXT)?;
    let mut message = ffi::Locked::zeroed(size).map_err(Error::other)?;
    source.read_exact(&mut message)?;
    check_eof(&mut source)?;
    let master = ffi::generate_master().map_err(Error::other)?;
    let mut sealer = Sealer::from_fresh_master(&master).map_err(Error::other)?;
    let record = sealer.seal(FILE_AAD, &message).map_err(Error::other)?;
    drop(message);
    drop(sealer);
    let recovery = ffi::dpapi::wrap(master.as_key())?;
    drop(master);

    let mut encrypted = new_output(output, false)?;
    let mut key = new_output(key_path, true)?;
    encrypted.write_all(record.as_bytes())?;
    encrypted.sync_all()?;
    key.write_all(&recovery)?;
    key.sync_all()?;
    publish_after_key(&key, || ffi::publish(&encrypted))?;
    encrypted.sync_all().map_err(|error| {
        Error::other(format!(
            "both outputs were published, but the final ciphertext flush failed ({error})"
        ))
    })
}

fn publish_after_key(
    key: &File,
    publish_ciphertext: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    // Publish an independently usable key first. Both files already contain
    // synced, complete data. Re-arm key deletion if ciphertext stays unpublished.
    ffi::publish(key)?;
    if let Err(error) = key.sync_all().and_then(|_| publish_ciphertext()) {
        ffi::discard(key).map_err(|rollback| {
            Error::other(format!(
                "output publication failed ({error}) and key cleanup failed ({rollback})"
            ))
        })?;
        return Err(error);
    }
    Ok(())
}

/// Authenticate one complete record before creating its private plaintext output.
pub fn decrypt(input: &Path, output: &Path, key_path: &Path) -> io::Result<()> {
    let (mut source, size) = bounded_input(input, MAX_RECORD)?;
    let mut record = vec![0; size];
    source.read_exact(&mut record)?;
    check_eof(&mut source)?;
    let opener = {
        let (mut key, key_size) = bounded_input(key_path, ffi::dpapi::MAX_FILE)?;
        let master = if key_size == 32 {
            // Earlier releases wrote raw keys. Keep legacy reads off the ordinary heap.
            let mut old = ffi::Locked::zeroed(32).map_err(Error::other)?;
            key.read_exact(&mut old)?;
            check_eof(&mut key)?;
            old
        } else {
            let mut envelope = vec![0; key_size];
            key.read_exact(&mut envelope)?;
            check_eof(&mut key)?;
            ffi::dpapi::unwrap(&envelope)?
        };
        Opener::from_key(master.as_slice().try_into().expect("32-byte recovery key"))
            .map_err(Error::other)?
    };
    let plaintext = opener.open(FILE_AAD, &record).map_err(|e| match e {
        super::OpenError::ResourcesUnavailable => Error::other(e),
        _ => Error::new(ErrorKind::InvalidData, e),
    })?;
    drop(opener);
    let mut clear = new_output(output, true)?;
    clear.write_all(plaintext.as_bytes())?;
    drop(plaintext);
    clear.sync_all()?;
    ffi::publish(&clear)?;
    clear.sync_all()
}
