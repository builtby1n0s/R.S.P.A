//! Device-local recovery through the Windows TPM 2.0 Platform Crypto Provider.
use super::{Locked, generate_master};
use crate::Secret;
#[cfg(test)]
use std::ffi::c_void;
use std::{io, ptr};

pub(crate) const CAPSULE_SIZE: usize = 256;
const PROVIDER: &str = "Microsoft Platform Crypto Provider";
const SILENT: u32 = 0x40;
const OAEP: u32 = 4;

#[repr(C)]
struct OaepInfo {
    algorithm: *const u16,
    label: *const u8,
    label_size: u32,
}

#[link(name = "tbs", kind = "raw-dylib")]
unsafe extern "system" {
    fn Tbsi_GetDeviceInfo(size: u32, info: *mut u32) -> u32;
}

#[link(name = "ncrypt", kind = "raw-dylib")]
unsafe extern "system" {
    fn NCryptOpenStorageProvider(handle: *mut usize, provider: *const u16, flags: u32) -> i32;
    fn NCryptCreatePersistedKey(
        provider: usize,
        key: *mut usize,
        alg: *const u16,
        name: *const u16,
        spec: u32,
        flags: u32,
    ) -> i32;
    fn NCryptOpenKey(
        provider: usize,
        key: *mut usize,
        name: *const u16,
        spec: u32,
        flags: u32,
    ) -> i32;
    fn NCryptSetProperty(
        handle: usize,
        name: *const u16,
        bytes: *const u8,
        len: u32,
        flags: u32,
    ) -> i32;
    fn NCryptGetProperty(
        handle: usize,
        name: *const u16,
        bytes: *mut u8,
        len: u32,
        used: *mut u32,
        flags: u32,
    ) -> i32;
    fn NCryptFinalizeKey(key: usize, flags: u32) -> i32;
    fn NCryptDeleteKey(key: usize, flags: u32) -> i32;
    fn NCryptFreeObject(handle: usize) -> i32;
    fn NCryptEncrypt(
        key: usize,
        input: *const u8,
        len: u32,
        padding: *const OaepInfo,
        out: *mut u8,
        cap: u32,
        used: *mut u32,
        flags: u32,
    ) -> i32;
    fn NCryptDecrypt(
        key: usize,
        input: *const u8,
        len: u32,
        padding: *const OaepInfo,
        out: *mut u8,
        cap: u32,
        used: *mut u32,
        flags: u32,
    ) -> i32;
    #[cfg(test)]
    fn NCryptExportKey(
        key: usize,
        wrapping: usize,
        kind: *const u16,
        params: *const c_void,
        out: *mut u8,
        cap: u32,
        used: *mut u32,
        flags: u32,
    ) -> i32;
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

fn name(alias: &str) -> io::Result<Vec<u16>> {
    if !(1..=64).contains(&alias.len())
        || !alias
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a 1 to 64 character TPM alias using ASCII letters, digits, '-' or '_'",
        ));
    }
    Ok(wide(&format!("rspa-k2-{alias}")))
}

fn checked(op: &str, status: i32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{op} failed (0x{:08x})",
            status as u32
        )))
    }
}

fn device() -> io::Result<()> {
    // TPM_DEVICE_INFO is four UINT32s; TBS supplies the device version in field 1.
    let mut info = [2, 0, 0, 0];
    let rc = unsafe { Tbsi_GetDeviceInfo(16, info.as_mut_ptr()) };
    if rc != 0 || info[1] != 2 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("TPM 2.0 unavailable (TBS 0x{rc:08x}, version {})", info[1]),
        ));
    }
    Ok(())
}

struct Handle(usize);
impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                NCryptFreeObject(self.0);
            }
        }
    }
}

impl Handle {
    fn property(&self, property: &str, buf: &mut [u8]) -> io::Result<usize> {
        let mut used = 0;
        // All properties queried here have fixed small bounds.
        checked(property, unsafe {
            NCryptGetProperty(
                self.0,
                wide(property).as_ptr(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut used,
                0,
            )
        })?;
        Ok(used as usize)
    }

    fn number(&self, property: &str) -> io::Result<u32> {
        let mut bytes = [0; 4];
        if self.property(property, &mut bytes)? != 4 {
            return Err(io::Error::other("invalid CNG property length"));
        }
        Ok(u32::from_ne_bytes(bytes))
    }

    fn set(&self, property: &str, value: u32) -> io::Result<()> {
        checked(property, unsafe {
            NCryptSetProperty(
                self.0,
                wide(property).as_ptr(),
                value.to_ne_bytes().as_ptr(),
                4,
                0,
            )
        })
    }

    fn check_key(&self) -> io::Result<()> {
        let mut algorithm = [0; 32];
        let len = self.property("Algorithm Name", &mut algorithm)?;
        let length = self.number("Length")?;
        let export = self.number("Export Policy")?;
        let usage = self.number("Key Usage")?;
        if algorithm.get(..len) != Some(b"R\0S\0A\0\0\0")
            || length != 2048
            || export != 0
            || usage != 1
        {
            return Err(io::Error::other(format!(
                "TPM key policy mismatch (size {length}, export {export:#x}, usage {usage:#x})"
            )));
        }
        Ok(())
    }

    // Called only on a handle to a key this invocation created without overwrite.
    fn delete_created(&mut self) -> io::Result<()> {
        checked("delete newly created TPM key", unsafe {
            NCryptDeleteKey(self.0, 0)
        })?;
        self.0 = 0; // NCryptDeleteKey closed the handle.
        Ok(())
    }
}

fn provider() -> io::Result<Handle> {
    device()?;
    let mut handle = Handle(0);
    checked("open TPM provider", unsafe {
        NCryptOpenStorageProvider(&mut handle.0, wide(PROVIDER).as_ptr(), 0)
    })?;
    if handle.number("Impl Type")? & 1 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "CNG provider did not report a hardware implementation",
        ));
    }
    Ok(handle)
}

fn open(provider: &Handle, name: &[u16]) -> io::Result<Handle> {
    let mut key = Handle(0);
    checked("open TPM key", unsafe {
        NCryptOpenKey(provider.0, &mut key.0, name.as_ptr(), 0, SILENT)
    })?;
    key.check_key()?;
    Ok(key)
}

fn create(provider: &Handle, name: &[u16]) -> io::Result<Handle> {
    let mut key = Handle(0);
    // No overwrite or machine-key flags. NCrypt owns any unfinished generation.
    checked("create new TPM key", unsafe {
        NCryptCreatePersistedKey(
            provider.0,
            &mut key.0,
            wide("RSA").as_ptr(),
            name.as_ptr(),
            0,
            0,
        )
    })?;
    key.set("Length", 2048)?;
    key.set("Key Usage", 1)?;
    key.set("PCP_KEY_USAGE_POLICY", 2)?; // NCRYPT_PCP_ENCRYPTION_KEY
    checked("finalize TPM key", unsafe {
        NCryptFinalizeKey(key.0, SILENT)
    })?;
    if let Err(error) = key.check_key() {
        key.delete_created()?;
        return Err(error);
    }
    Ok(key)
}

/// Provision a new per-user, device-bound RSA decryption key, without replacing an existing alias.
pub fn provision(alias: &str) -> io::Result<()> {
    let id = name(alias)?;
    create(&provider()?, &id).map(drop)
}

// The Windows Platform Crypto Provider does not round-trip a nonempty OAEP
// label on all TPMs. Put the context digest inside the encrypted OAEP message.
fn oaep(hash: &[u16]) -> OaepInfo {
    OaepInfo {
        algorithm: hash.as_ptr(),
        label: ptr::null(),
        label_size: 0,
    }
}

pub(crate) fn encapsulate(alias: &str, label: &[u8]) -> io::Result<(Vec<u8>, Secret)> {
    let id = name(alias)?;
    let provider = provider()?;
    let key = open(&provider, &id)?;
    let secret = generate_master().map_err(io::Error::other)?;
    let mut message = Locked::zeroed(64).map_err(io::Error::other)?;
    message[..32].copy_from_slice(secret.as_key());
    message[32..].copy_from_slice(&super::envelope_hash::digest(label, None)?);
    let mut out = vec![0; CAPSULE_SIZE];
    let mut used = 0;
    let hash = wide("SHA256");
    // The input is one fresh locked slot secret, the output one RSA modulus.
    checked("encrypt TPM capsule", unsafe {
        NCryptEncrypt(
            key.0,
            message.as_ptr(),
            64,
            &oaep(&hash),
            out.as_mut_ptr(),
            CAPSULE_SIZE as u32,
            &mut used,
            OAEP | SILENT,
        )
    })?;
    if used as usize != CAPSULE_SIZE {
        return Err(io::Error::other("unexpected TPM capsule length"));
    }
    Ok((out, secret))
}

pub(crate) fn decapsulate(alias: &str, capsule: &[u8], label: &[u8]) -> io::Result<Secret> {
    let id = name(alias)?;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid TPM recovery capsule");
    if capsule.len() != CAPSULE_SIZE {
        return Err(invalid());
    }
    let provider = provider()?;
    let key = open(&provider, &id)?;
    let mut work = Locked::zeroed(CAPSULE_SIZE).map_err(io::Error::other)?;
    let hash = wide("SHA256");
    let mut used = 0;
    let status = unsafe {
        NCryptDecrypt(
            key.0,
            capsule.as_ptr(),
            CAPSULE_SIZE as u32,
            &oaep(&hash),
            work.as_mut_ptr(),
            CAPSULE_SIZE as u32,
            &mut used,
            OAEP | SILENT,
        )
    };
    let expected = if label.is_empty() { 32 } else { 64 };
    if status != 0 || used != expected {
        return Err(invalid());
    }
    if !label.is_empty()
        && !super::envelope_hash::same_tag(
            work[32..64].try_into().unwrap(),
            &super::envelope_hash::digest(label, None)?,
        )
    {
        return Err(invalid());
    }
    let mut result = Locked::zeroed(32).map_err(io::Error::other)?;
    result.copy_from_slice(&work[..32]);
    Ok(Secret(result.freeze().map_err(io::Error::other)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Ephemeral(Handle);
    impl Drop for Ephemeral {
        fn drop(&mut self) {
            self.0.delete_created().expect("remove owned TPM test key");
        }
    }

    #[test]
    fn alias_and_capsule_bounds_precede_device_access() {
        for bad in ["", "space key", "bad\0name", "../escape", &"a".repeat(65)] {
            assert_eq!(
                provision(bad).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for bad in [&[][..], &[0; 255][..], &[0; 257][..]] {
            assert_eq!(
                decapsulate("valid", bad, &[]).err().unwrap().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn real_platform_key_roundtrip() {
        if let Err(error) = device() {
            assert!(std::env::var_os("RSPA_REQUIRE_TPM").is_none(), "{error}");
            eprintln!("hardware test unavailable: {error}");
            return;
        }
        let provider = provider().unwrap();
        let alias = format!(
            "test-{:x}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let owned = Ephemeral(create(&provider, &name(&alias).unwrap()).unwrap());
        assert!(
            provision(&alias).is_err(),
            "a duplicate must never replace the key"
        );
        let mut export_buffer = Locked::zeroed(2048).unwrap();
        let mut export = |kind: &str| {
            let mut used = 0;
            unsafe {
                NCryptExportKey(
                    owned.0.0,
                    0,
                    wide(kind).as_ptr(),
                    ptr::null(),
                    export_buffer.as_mut_ptr(),
                    export_buffer.len() as u32,
                    &mut used,
                    0,
                )
            }
        };
        assert_eq!(export("RSAPUBLICBLOB"), 0, "positive export control");
        let status = export("RSAPRIVATEBLOB");
        assert_ne!(status, 0, "private key exported");
        eprintln!(
            "TPM 2.0 hardware implementation: RSA-2048, decrypt-only, export policy zero; private export returned 0x{:08x}",
            status as u32
        );
        let (mut capsule, ss) = encapsulate(&alias, b"slot fixture").unwrap();
        assert_eq!(
            ss.as_key(),
            decapsulate(&alias, &capsule, b"slot fixture")
                .unwrap()
                .as_key()
        );
        assert!(decapsulate(&alias, &capsule, b"another slot fixture").is_err());
        let other_alias = format!("{alias}-other");
        let _other = Ephemeral(create(&provider, &name(&other_alias).unwrap()).unwrap());
        assert!(decapsulate(&other_alias, &capsule, b"slot fixture").is_err());
        capsule[0] ^= 1;
        assert!(decapsulate(&alias, &capsule, b"slot fixture").is_err());
    }
}
