//! Narrow wrappers for SHA-256 and detached Ed25519 in the pinned provider.
#[cfg(any(test, feature = "dpapi"))]
use super::Locked;
use super::{ReadOnly, initialize};
use std::ffi::c_int;
use std::io::{self, Error, ErrorKind};

unsafe extern "C" {
    fn crypto_hash_sha256(out: *mut u8, input: *const u8, len: u64) -> c_int;
    #[cfg(any(test, feature = "dpapi"))]
    fn crypto_sign_seed_keypair(pk: *mut u8, sk: *mut u8, seed: *const u8) -> c_int;
    fn crypto_sign_detached(
        sig: *mut u8,
        written: *mut u64,
        msg: *const u8,
        len: u64,
        sk: *const u8,
    ) -> c_int;
    fn crypto_sign_verify_detached(
        sig: *const u8,
        msg: *const u8,
        len: u64,
        pk: *const u8,
    ) -> c_int;
}

fn input(bytes: &[u8]) -> *const u8 {
    if bytes.is_empty() {
        b"\0".as_ptr()
    } else {
        bytes.as_ptr()
    }
}

pub(crate) fn digest(bytes: &[u8]) -> io::Result<[u8; 32]> {
    initialize().map_err(Error::other)?;
    let mut out = [0; 32];
    // SAFETY: SHA-256 writes its fixed 32-byte output, disjoint from the input.
    if unsafe { crypto_hash_sha256(out.as_mut_ptr(), input(bytes), bytes.len() as u64) } != 0 {
        return Err(Error::other("SHA-256 failed"));
    }
    Ok(out)
}

pub(crate) struct SigningKey {
    secret: ReadOnly,
    #[cfg(any(test, feature = "dpapi"))]
    pub(crate) public: [u8; 32],
}

impl SigningKey {
    #[cfg(any(test, feature = "dpapi"))]
    pub(crate) fn from_seed(seed: &[u8; 32]) -> io::Result<Self> {
        let mut secret = Locked::zeroed(64).map_err(Error::other)?;
        let mut public = [0; 32];
        // SAFETY: exact disjoint 64/32-byte outputs and 32-byte input.
        if unsafe {
            crypto_sign_seed_keypair(public.as_mut_ptr(), secret.as_mut_ptr(), seed.as_ptr())
        } != 0
        {
            return Err(Error::other("Ed25519 key generation failed"));
        }
        Ok(Self {
            secret: secret.freeze().map_err(Error::other)?,
            public,
        })
    }

    pub(crate) fn sign(&self, msg: &[u8]) -> io::Result<[u8; 64]> {
        let mut sig = [0; 64];
        let mut written = 0;
        // SAFETY: exact signature and count outputs; read-only expanded secret and live message.
        let rc = unsafe {
            crypto_sign_detached(
                sig.as_mut_ptr(),
                &mut written,
                input(msg),
                msg.len() as u64,
                self.secret.as_slice().as_ptr(),
            )
        };
        if rc != 0 || written != 64 {
            return Err(Error::other("Ed25519 signing failed"));
        }
        Ok(sig)
    }
}

pub(crate) fn verify(public: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> io::Result<()> {
    initialize().map_err(Error::other)?;
    // SAFETY: fixed-size signature/key arrays and exact message extent.
    if unsafe {
        crypto_sign_verify_detached(sig.as_ptr(), input(msg), msg.len() as u64, public.as_ptr())
    } != 0
    {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "sender signature rejected",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), 2 * N);
        std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
    }
    #[test]
    fn rfc8032_empty_message() {
        let seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let public = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let expected = hex(concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ));
        let key = SigningKey::from_seed(&seed).unwrap();
        assert_eq!(key.public, public);
        assert_eq!(key.sign(b"").unwrap(), expected);
        verify(&public, b"", &expected).unwrap();
        assert!(verify(&public, b"x", &expected).is_err());
    }
}
