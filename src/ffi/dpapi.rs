//! Current-user Windows DPAPI envelopes for recovery key files.
use super::{Locked, c_void, sodium_memzero};
use std::{io, ptr, slice};

pub(crate) const MAGIC: &[u8; 8] = b"RSPKEY01";
pub(crate) const MAX_FILE: usize = 16 * 1024;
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

fn transform(bytes: &[u8], protect: bool) -> io::Result<OwnedBlob> {
    let input = Blob {
        size: bytes.len().try_into().map_err(io::Error::other)?,
        data: bytes.as_ptr().cast_mut(),
    };
    let mut output = Blob {
        size: 0,
        data: ptr::null_mut(),
    };
    // SAFETY: DPAPI reads the input and writes into a separate output blob.
    // No machine-scope flag is set. Windows uses the current user's credentials.
    let rc = unsafe {
        if protect {
            CryptProtectData(
                &input,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                NO_UI,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                ptr::null(),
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

pub(crate) fn wrap(master: &[u8; 32]) -> io::Result<Vec<u8>> {
    let blob = transform(master, true)?;
    if blob.bytes().is_empty() || blob.bytes().len() > MAX_FILE - MAGIC.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut envelope = Vec::with_capacity(MAGIC.len() + blob.bytes().len());
    envelope.extend_from_slice(MAGIC);
    envelope.extend_from_slice(blob.bytes());
    Ok(envelope)
}

pub(crate) fn unwrap(envelope: &[u8]) -> io::Result<Locked> {
    let blob = envelope
        .strip_prefix(MAGIC)
        .filter(|b| !b.is_empty() && envelope.len() <= MAX_FILE)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid recovery key envelope")
        })?;
    let mut key = Locked::zeroed(32).map_err(io::Error::other)?;
    let clear = transform(blob, false)?;
    if clear.bytes().len() != key.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    key.copy_from_slice(clear.bytes());
    Ok(key)
}
