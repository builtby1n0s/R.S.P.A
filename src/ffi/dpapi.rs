//! Current-user Windows DPAPI envelopes for recovery key files.
use super::{Locked, c_void, sodium_memzero};
use std::{io, ptr, slice};

pub(crate) const MAGIC: &[u8; 8] = b"RSPKEY03";
const LEGACY: &[u8; 8] = b"RSPKEY01";
pub(crate) use crate::file::MAX_KEY_ENVELOPE as MAX_FILE;
const NO_UI: u32 = 1;

#[repr(C)]
struct Blob {
    size: u32,
    data: *mut u8,
}

#[link(name = "crypt32")]
unsafe extern "system" {
    fn CryptProtectData(
        input: *const Blob,
        description: *const u16,
        entropy: *const Blob,
        reserved: *mut c_void,
        prompt: *const c_void,
        flags: u32,
        output: *mut Blob,
    ) -> i32;
    fn CryptUnprotectData(
        input: *const Blob,
        description: *mut *mut u16,
        entropy: *const Blob,
        reserved: *mut c_void,
        prompt: *const c_void,
        flags: u32,
        output: *mut Blob,
    ) -> i32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(address: *mut c_void) -> *mut c_void;
}

struct OwnedBlob(Blob);
impl OwnedBlob {
    fn bytes(&self) -> &[u8] {
        // SAFETY: only constructed from successful DPAPI output with a live pointer.
        unsafe { slice::from_raw_parts(self.0.data, self.0.size as usize) }
    }
}
impl Drop for OwnedBlob {
    fn drop(&mut self) {
        // SAFETY: DPAPI transfers a writable LocalAlloc allocation to the caller.
        unsafe {
            sodium_memzero(self.0.data.cast(), self.0.size as usize);
            LocalFree(self.0.data.cast());
        }
    }
}

fn transform(bytes: &[u8], protect: bool, entropy: Option<&[u8]>) -> io::Result<OwnedBlob> {
    let input = Blob {
        size: bytes.len().try_into().map_err(io::Error::other)?,
        data: bytes.as_ptr().cast_mut(),
    };
    let mut output = Blob {
        size: 0,
        data: ptr::null_mut(),
    };
    let additional = entropy.map(|data| Blob {
        size: data.len().try_into().expect("bounded DPAPI context"),
        data: data.as_ptr().cast_mut(),
    });
    let entropy_ptr = additional.as_ref().map_or(ptr::null(), ptr::from_ref);
    // SAFETY: DPAPI reads the input and writes into a separate output blob.
    // No machine-scope flag is set. Windows uses the current user's credentials.
    let rc = unsafe {
        if protect {
            CryptProtectData(
                &input,
                ptr::null(),
                entropy_ptr,
                ptr::null_mut(),
                ptr::null(),
                NO_UI,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                entropy_ptr,
                ptr::null_mut(),
                ptr::null(),
                NO_UI,
                &mut output,
            )
        }
    };
    if rc == 0 {
        return Err(io::Error::last_os_error());
    }
    if output.data.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(OwnedBlob(output))
}

pub(crate) fn protect(master: &[u8; 32], entropy: Option<&[u8]>) -> io::Result<Vec<u8>> {
    let blob = transform(master, true, entropy)?;
    if blob.bytes().is_empty() || blob.bytes().len() > MAX_FILE - MAGIC.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(blob.bytes().to_vec())
}

pub(crate) fn wrap(master: &[u8; 32]) -> io::Result<Vec<u8>> {
    wrap_for(master, MAGIC)
}

pub(crate) fn wrap_for(master: &[u8; 32], purpose: &[u8; 8]) -> io::Result<Vec<u8>> {
    Ok([purpose.as_slice(), &protect(master, Some(purpose))?].concat())
}

pub(crate) fn unwrap_for(envelope: &[u8], purpose: &[u8; 8]) -> io::Result<Locked> {
    let blob = envelope
        .strip_prefix(purpose.as_slice())
        .filter(|b| !b.is_empty() && envelope.len() <= MAX_FILE)
        .ok_or(io::ErrorKind::InvalidData)?;
    unprotect(blob, Some(purpose))
}

pub(crate) fn unwrap_legacy(envelope: &[u8]) -> io::Result<Locked> {
    let blob = envelope
        .strip_prefix(LEGACY.as_slice())
        .filter(|b| !b.is_empty() && envelope.len() <= MAX_FILE)
        .ok_or(io::ErrorKind::InvalidData)?;
    unprotect(blob, None)
}

pub(crate) fn unwrap(envelope: &[u8]) -> io::Result<Locked> {
    if envelope.starts_with(LEGACY) {
        unwrap_legacy(envelope)
    } else {
        unwrap_for(envelope, MAGIC)
    }
}

pub(crate) fn identity(envelope: &[u8], current: &[u8; 8], old: &[u8; 8]) -> io::Result<Locked> {
    if let Some(blob) = envelope.strip_prefix(old.as_slice()) {
        unwrap_legacy(blob)
    } else {
        unwrap_for(envelope, current)
    }
}

pub(crate) fn unprotect(blob: &[u8], entropy: Option<&[u8]>) -> io::Result<Locked> {
    let mut key = Locked::zeroed(32).map_err(io::Error::other)?;
    let clear = transform(blob, false, entropy)?;
    if clear.bytes().len() != key.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    key.copy_from_slice(clear.bytes());
    Ok(key)
}
