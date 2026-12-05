//! Portable Argon2id recovery envelopes. Only public framing uses ordinary memory.
use super::{Locked, c_char, c_int, c_void, random_array};
use crate::{OVERHEAD, Opener, Sealer, Secret};
use std::{
    fs::File,
    io::{self, Error, ErrorKind, Read},
    os::windows::io::{AsHandle, AsRawHandle},
};

const MAGIC: &[u8; 8] = b"RSPKEY02";
const DOMAIN: &[u8] = b"rspa/keywrap/v2";
const HEADER: usize = 41;
const SALT: usize = 16;
const ARGON2ID13: u8 = 2;
const MIN_OPS: u64 = 2;
const MAX_OPS: u64 = 4;
const MIN_MEM: u64 = 64 << 20;
const MAX_MEM: u64 = 256 << 20;
const WRITE_MEM: u64 = 256 << 20;
const WRITE_OPS: u64 = 3;
const MAX_PASS: usize = 1024;

unsafe extern "C" {
    fn crypto_pwhash(
        out: *mut u8,
        outlen: u64,
        passwd: *const c_char,
        passwdlen: u64,
        salt: *const u8,
        opslimit: u64,
        memlimit: usize,
        alg: c_int,
    ) -> c_int;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetFileType(handle: *mut c_void) -> u32;
}

/// A bounded passphrase, backed by a locked allocation wiped on drop.
pub struct Passphrase {
    bytes: Locked,
    len: usize,
}
impl Passphrase {
    /// Read a single passphrase from redirected stdin, directly into locked memory.
    /// Accept 1..=1024 raw bytes and an optional final LF or CRLF.
    pub fn from_stdin() -> io::Result<Self> {
        Self::read(Self::redirected_stdin()?)
    }

    /// Reject shell encoding artifacts when creating new recovery material.
    /// Historical passphrases remain readable byte for byte.
    pub(crate) fn validate_new(&self) -> io::Result<()> {
        let bytes = &self.bytes[..self.len];
        if bytes.starts_with(&[0xef, 0xbb, 0xbf])
            || bytes.starts_with(&[0xff, 0xfe])
            || bytes.starts_with(&[0xfe, 0xff])
            || bytes.contains(&0)
            || std::str::from_utf8(bytes).is_err()
            || bytes.last().is_some_and(|b| matches!(b, b' ' | b'\t'))
        {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "supply a UTF-8 passphrase without a BOM, NUL, trailing space or trailing tab",
            ));
        }
        Ok(())
    }

    /// Read the old and new passphrases on consecutive lines from redirected stdin.
    pub fn pair_from_stdin() -> io::Result<(Self, Self)> {
        let mut input = Locked::zeroed(2 * (MAX_PASS + 2) + 1).map_err(Error::other)?;
        let n = fill(Self::redirected_stdin()?, &mut input)?;
        let (a, b) = input[..n]
            .iter()
            .position(|&byte| byte == b'\n')
            .map(|i| input[..n].split_at(i + 1))
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidInput,
                    "expected old and new passphrase lines",
                )
            })?;
        Ok((Self::read(a)?, Self::read(b)?))
    }

    fn redirected_stdin() -> io::Result<File> {
        let stdin = io::stdin();
        let handle = stdin.as_handle().try_clone_to_owned()?;
        // SAFETY: the duplicate stays open through this call. Only disks and pipes qualify.
        if !matches!(unsafe { GetFileType(handle.as_raw_handle()) }, 1 | 3) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "passphrase requires redirected stdin",
            ));
        }
        Ok(File::from(handle))
    }

    pub(crate) fn read(source: impl Read) -> io::Result<Self> {
        // One excess byte distinguishes a maximum-size terminated input from overflow.
        let mut bytes = Locked::zeroed(MAX_PASS + 3).map_err(Error::other)?;
        let mut len = fill(source, &mut bytes)?;
        if bytes[..len].ends_with(b"\n") {
            len -= 1;
            if bytes[..len].ends_with(b"\r") {
                len -= 1;
            }
        }
        if !(1..=MAX_PASS).contains(&len) || bytes[..len].iter().any(|b| matches!(b, b'\r' | b'\n'))
        {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "invalid passphrase input length or line ending",
            ));
        }
        Ok(Self { bytes, len })
    }
}

fn fill(mut source: impl Read, bytes: &mut [u8]) -> io::Result<usize> {
    let mut used = 0;
    while used < bytes.len() {
        match source.read(&mut bytes[used..]) {
            Ok(0) => break,
            Ok(n) => used += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(used)
}

fn invalid() -> Error {
    Error::new(ErrorKind::InvalidData, "invalid portable key or passphrase")
}

#[cfg(test)]
thread_local! { static KDF_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

fn wrapping_key(pass: &Passphrase, header: &[u8; HEADER], purpose: &[u8; 8]) -> io::Result<Secret> {
    let ops = u64::from_be_bytes(header[9..17].try_into().unwrap());
    let mem = u64::from_be_bytes(header[17..25].try_into().unwrap());
    if &header[..8] != purpose || header[8] != ARGON2ID13 {
        return Err(invalid());
    }
    derive(pass, header[25..].try_into().unwrap(), ops, mem)
}

#[cfg(feature = "dpapi")]
pub(crate) fn dpapi_secret(pass: &Passphrase, salt: &[u8; SALT]) -> io::Result<Secret> {
    // Wire constants for RSPSLT01 kind 6, independent of new envelope defaults.
    derive(pass, salt, 3, 256 << 20)
}

fn derive(pass: &Passphrase, salt: &[u8; SALT], ops: u64, mem: u64) -> io::Result<Secret> {
    if !(MIN_OPS..=MAX_OPS).contains(&ops)
        || !(MIN_MEM..=MAX_MEM).contains(&mem)
        || !mem.is_multiple_of(1024)
    {
        return Err(invalid());
    }
    let mut key = Locked::zeroed(32).map_err(Error::other)?;
    #[cfg(test)]
    KDF_CALLS.set(KDF_CALLS.get() + 1);
    // SAFETY: all lengths match their live buffers. The previous checks bound KDF costs.
    let rc = unsafe {
        crypto_pwhash(
            key.as_mut_ptr(),
            32,
            pass.bytes.as_ptr().cast(),
            pass.len as u64,
            salt.as_ptr(),
            ops,
            mem as usize,
            ARGON2ID13.into(),
        )
    };
    if rc != 0 {
        return Err(Error::other("Argon2id memory or provider unavailable"));
    }
    key.freeze().map(Secret).map_err(Error::other)
}

pub(crate) fn wrap(master: &[u8; 32], pass: &Passphrase) -> io::Result<Vec<u8>> {
    wrap_bound(master, pass, MAGIC, &[])
}

pub(crate) fn wrap_bound(
    master: &[u8; 32],
    pass: &Passphrase,
    purpose: &[u8; 8],
    context: &[u8],
) -> io::Result<Vec<u8>> {
    pass.validate_new()?;
    let mut header = [0; HEADER];
    header[..8].copy_from_slice(purpose);
    header[8] = ARGON2ID13;
    header[9..17].copy_from_slice(&WRITE_OPS.to_be_bytes());
    header[17..25].copy_from_slice(&WRITE_MEM.to_be_bytes());
    header[25..].copy_from_slice(&random_array::<SALT>());
    let key = wrapping_key(pass, &header, purpose)?;
    // A freshly drawn salt creates a fresh wrapping key for this single seal.
    let mut sealer = Sealer::from_fresh_master(&key).map_err(Error::other)?;
    let record = sealer
        .seal(&[DOMAIN, &header, context].concat(), master)
        .map_err(Error::other)?;
    Ok([header.as_slice(), record.as_bytes()].concat())
}

pub(crate) fn unwrap(envelope: &[u8], pass: &Passphrase) -> io::Result<Locked> {
    unwrap_bound(envelope, pass, MAGIC, &[])
}

pub(crate) fn unwrap_bound(
    envelope: &[u8],
    pass: &Passphrase,
    purpose: &[u8; 8],
    context: &[u8],
) -> io::Result<Locked> {
    if envelope.len() != HEADER + OVERHEAD + 32 || envelope[HEADER] != 3 {
        return Err(invalid());
    }
    let header: &[u8; HEADER] = envelope[..HEADER].try_into().unwrap();
    let key = wrapping_key(pass, header, purpose)?;
    let opener = Opener::from_key(key.as_key()).map_err(Error::other)?;
    let mut master = Locked::zeroed(32).map_err(Error::other)?;
    opener
        .open_record(
            &[DOMAIN, header, context].concat(),
            &envelope[HEADER..],
            &mut master,
        )
        .map_err(|e| match e {
            crate::OpenError::InvalidRecord => invalid(),
            crate::OpenError::ResourcesUnavailable => Error::other(e),
        })?;
    Ok(master)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejected_costs_never_enter_argon2id() {
        let pass = Passphrase::read(b"fixture".as_slice()).unwrap();
        let mut envelope = vec![0; HEADER + OVERHEAD + 32];
        envelope[..8].copy_from_slice(MAGIC);
        envelope[8] = ARGON2ID13;
        envelope[HEADER] = 3;
        for (ops, mem) in [
            (MIN_OPS - 1, MIN_MEM),
            (MAX_OPS + 1, MIN_MEM),
            (3, MIN_MEM - 1),
            (3, MIN_MEM + 1),
            (3, MAX_MEM + 1),
            (u64::MAX, u64::MAX),
        ] {
            envelope[9..17].copy_from_slice(&ops.to_be_bytes());
            envelope[17..25].copy_from_slice(&mem.to_be_bytes());
            assert!(unwrap(&envelope, &pass).is_err());
        }
        assert_eq!(KDF_CALLS.get(), 0);
    }

    #[test]
    fn new_passphrase_policy_preserves_legacy_read_semantics() {
        for bytes in [
            b"trailing ".as_slice(),
            b"tab\t",
            b"\xef\xbb\xbftext",
            b"\xff\xfeX",
            b"x\0y",
            b"\xff",
        ] {
            let pass = Passphrase::read(bytes).unwrap();
            assert!(pass.validate_new().is_err());
            assert_eq!(&pass.bytes[..pass.len], bytes);
        }
    }

    #[test]
    fn stdin_bound_and_terminator() {
        for suffix in [b"".as_slice(), b"\n", b"\r\n"] {
            let input = [vec![42; MAX_PASS].as_slice(), suffix].concat();
            let pass = Passphrase::read(&input[..]).unwrap();
            assert_eq!(pass.len, MAX_PASS);
        }
        for input in [&vec![42; MAX_PASS + 1][..], b"\n", b"one\ntwo", b"x\r"] {
            assert!(Passphrase::read(input).is_err());
        }
    }
}
