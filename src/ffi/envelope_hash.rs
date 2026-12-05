//! BLAKE2b and fixed-length tag comparison for file recovery envelopes.
use super::crypto_generichash;
use crate::Secret;
use std::{io, ptr};

unsafe extern "C" {
    fn crypto_verify_32(a: *const u8, b: *const u8) -> i32;
}

pub(crate) fn digest(bytes: &[u8], key: Option<&Secret>) -> io::Result<[u8; 32]> {
    super::initialize().map_err(io::Error::other)?;
    let mut result = [0; 32];
    let (k, len) = key
        .map(|s| (s.as_key().as_ptr(), 32))
        .unwrap_or((ptr::null(), 0));
    // SAFETY: input is nonempty on all envelope paths. Empty inputs get a live sentinel.
    let data = if bytes.is_empty() {
        b"\0".as_ptr()
    } else {
        bytes.as_ptr()
    };
    let rc = unsafe {
        crypto_generichash(
            result.as_mut_ptr(),
            result.len(),
            data,
            bytes.len() as u64,
            k,
            len,
        )
    };
    if rc == 0 {
        Ok(result)
    } else {
        Err(io::Error::other("envelope hash failed"))
    }
}

pub(crate) fn same_tag(a: &[u8; 32], b: &[u8; 32]) -> bool {
    // SAFETY: both arrays hold exactly 32 readable bytes.
    unsafe { crypto_verify_32(a.as_ptr(), b.as_ptr()) == 0 }
}
