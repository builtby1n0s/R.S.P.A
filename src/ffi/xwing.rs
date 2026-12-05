//! Pinned libsodium X-Wing and envelope authentication primitives.
use super::Locked;
use crate::Secret;
use std::io;

pub(crate) const PK: usize = 1216;
pub(crate) const CT: usize = 1120;

unsafe extern "C" {
    fn crypto_kem_xwing_seed_keypair(pk: *mut u8, sk: *mut u8, seed: *const u8) -> i32;
    fn crypto_kem_xwing_enc(ct: *mut u8, ss: *mut u8, pk: *const u8) -> i32;
    fn crypto_kem_xwing_dec(ss: *mut u8, ct: *const u8, sk: *const u8) -> i32;
}

fn checked(code: i32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::other("X-Wing provider rejected operation"))
    }
}

pub(crate) fn keypair(seed: &[u8; 32]) -> io::Result<([u8; PK], Secret)> {
    let mut pk = [0; PK];
    let mut sk = Locked::zeroed(32).map_err(io::Error::other)?;
    // SAFETY: sk allocation initializes sodium; all three fixed buffers are disjoint.
    checked(unsafe {
        crypto_kem_xwing_seed_keypair(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr())
    })?;
    Ok((pk, Secret(sk.freeze().map_err(io::Error::other)?)))
}

pub(crate) fn encapsulate(pk: &[u8; PK]) -> io::Result<([u8; CT], Secret)> {
    let mut ct = [0; CT];
    let mut ss = Locked::zeroed(32).map_err(io::Error::other)?;
    // SAFETY: initialized provider, and the arrays match its required extents.
    checked(unsafe { crypto_kem_xwing_enc(ct.as_mut_ptr(), ss.as_mut_ptr(), pk.as_ptr()) })?;
    Ok((ct, Secret(ss.freeze().map_err(io::Error::other)?)))
}

pub(crate) fn decapsulate(ct: &[u8; CT], sk: &Secret) -> io::Result<Secret> {
    let mut ss = Locked::zeroed(32).map_err(io::Error::other)?;
    // SAFETY: output is exclusive and both fixed-size inputs are live.
    checked(unsafe { crypto_kem_xwing_dec(ss.as_mut_ptr(), ct.as_ptr(), sk.as_key().as_ptr()) })?;
    Ok(Secret(ss.freeze().map_err(io::Error::other)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    unsafe extern "C" {
        fn crypto_kem_xwing_enc_deterministic(
            ct: *mut u8,
            ss: *mut u8,
            pk: *const u8,
            randomness: *const u8,
        ) -> i32;
    }

    #[test]
    fn pinned_provider_xwing_known_answer() {
        // Public vector 0 from libsodium 1.0.22 test/default/kem_xwing.c.
        let (pk, sk) = keypair(&[0; 32]).unwrap();
        let mut ct = [0; CT];
        let mut ss = [0; 32];
        let coins = [0x64; 64];
        // SAFETY: these fixed-size public test-vector buffers match the pinned ABI.
        checked(unsafe {
            crypto_kem_xwing_enc_deterministic(
                ct.as_mut_ptr(),
                ss.as_mut_ptr(),
                pk.as_ptr(),
                coins.as_ptr(),
            )
        })
        .unwrap();
        let expected = "e5ba94031ea6efd69c09c254f6d9783136ba6037e2d4c43bcccf19d6f3f4343a";
        let actual: String = ss.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(actual, expected);
        assert_eq!(decapsulate(&ct, &sk).unwrap().as_key(), &ss);
    }
}
