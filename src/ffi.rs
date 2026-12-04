use super::{
    InvalidRecord, KeyError, KeyId, Keys, MAX_AAD, MAX_PLAINTEXT, MAX_RECORD, OVERHEAD, OpenError,
    Record, SealError, Secret,
};
use std::{
    ffi::{c_char, c_int, c_void},
    ops::{Deref, DerefMut},
    ptr::NonNull,
};

pub(super) mod dpapi;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn WerRegisterExcludedMemoryBlock(p: *const c_void, size: u32) -> i32;
    fn WerUnregisterExcludedMemoryBlock(p: *const c_void) -> i32;
}

unsafe extern "C" {
    fn rspa_initialize() -> c_int;
    fn sodium_mprotect_readonly(p: *mut c_void) -> c_int;
    fn sodium_mprotect_readwrite(p: *mut c_void) -> c_int;
    fn sodium_memzero(p: *mut c_void, n: usize);
    fn sodium_malloc(n: usize) -> *mut c_void;
    fn sodium_free(p: *mut c_void);
    fn sodium_mlock(p: *mut c_void, n: usize) -> c_int;
    fn randombytes_buf(p: *mut c_void, n: usize);
    fn crypto_kdf_keygen(key: *mut u8);
    fn crypto_generichash(
        out: *mut u8,
        outlen: usize,
        data: *const u8,
        len: u64,
        key: *const u8,
        keylen: usize,
    ) -> c_int;
    fn crypto_kdf_derive_from_key(
        out: *mut u8,
        len: usize,
        id: u64,
        context: *const c_char,
        master: *const u8,
    ) -> c_int;
    fn rspa_check_outer(
        mac: *const u8,
        aad: *const u8,
        aad_len: usize,
        wire: *const u8,
        wire_len: usize,
    ) -> c_int;
    fn rspa_open_private(
        enc: *const u8,
        mac: *const u8,
        aad: *const u8,
        aad_len: usize,
        wire: *const u8,
        wire_len: usize,
        work: *mut u8,
        work_len: usize,
    ) -> c_int;
    fn rspa_open_record(
        enc: *const u8,
        mac: *const u8,
        aad: *const u8,
        aad_len: usize,
        wire: *const u8,
        wire_len: usize,
        scratch: *mut u8,
        scratch_cap: usize,
        output: *mut u8,
        output_cap: usize,
        written: *mut usize,
    ) -> c_int;
    fn rspa_seal_record(
        enc: *const u8,
        mac: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        message: *const u8,
        message_len: usize,
        output: *mut u8,
        output_cap: usize,
        written: *mut usize,
    ) -> c_int;
}

pub(super) fn initialize() -> Result<(), KeyError> {
    // SAFETY: shared native once guard serializes sodium and binder initialization.
    (unsafe { rspa_initialize() } == 0)
        .then_some(())
        .ok_or(KeyError)
}

/// Exclusive ownership of a dedicated guarded allocation. Each allocation
/// has its own pages, so freeing one cannot unlock neighboring secrets.
pub(super) struct Locked {
    ptr: NonNull<u8>,
    len: usize,
    readonly: bool,
}
// SAFETY: ownership can cross threads. Mutation requires an exclusive borrow.
unsafe impl Send for Locked {}
// SAFETY: shared borrows expose only immutable bytes.
unsafe impl Sync for Locked {}
impl Locked {
    pub(super) fn zeroed(len: usize) -> Result<Self, KeyError> {
        initialize()?;
        let size = len.max(1);
        let wer_size = size.try_into().map_err(|_| KeyError)?;
        // SAFETY: sodium is initialized. The allocation remains exclusively
        // owned here. Check the page lock before storing any sensitive data.
        unsafe {
            let p = NonNull::new(sodium_malloc(size).cast::<u8>()).ok_or(KeyError)?;
            if sodium_mlock(p.as_ptr().cast(), size) != 0
                || WerRegisterExcludedMemoryBlock(p.as_ptr().cast(), wer_size) < 0
            {
                sodium_free(p.as_ptr().cast());
                return Err(KeyError);
            }
            sodium_memzero(p.as_ptr().cast(), size);
            Ok(Self {
                ptr: p,
                len,
                readonly: false,
            })
        }
    }
    pub(super) fn freeze(mut self) -> Result<ReadOnly, KeyError> {
        // SAFETY: this is the only owner, with no live references to the pages.
        if unsafe { sodium_mprotect_readonly(self.ptr.as_ptr().cast()) } != 0 {
            return Err(KeyError);
        }
        self.readonly = true;
        Ok(ReadOnly(self))
    }
    pub(super) fn as_slice(&self) -> &[u8] {
        self
    }
}
/// Only an immutable slice is exposed after page protection succeeds.
pub(super) struct ReadOnly(Locked);
impl ReadOnly {
    pub(super) fn as_slice(&self) -> &[u8] {
        &self.0
    }
}
impl Deref for ReadOnly {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}
impl Deref for Locked {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: the initialized allocation remains live for the borrow.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}
impl DerefMut for Locked {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: this borrow has exclusive access through the owner.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}
impl Drop for Locked {
    fn drop(&mut self) {
        // SAFETY: free the same guarded pointer once. sodium_free wipes it.
        unsafe {
            if self.readonly && sodium_mprotect_readwrite(self.ptr.as_ptr().cast()) != 0 {
                std::process::abort();
            }
            sodium_memzero(self.ptr.as_ptr().cast(), self.len.max(1));
            WerUnregisterExcludedMemoryBlock(self.ptr.as_ptr().cast());
            sodium_free(self.ptr.as_ptr().cast());
        }
    }
}

pub(super) fn generate_master() -> Result<Secret, KeyError> {
    let mut key = Locked::zeroed(32)?;
    // SAFETY: the allocation is exactly crypto_kdf_KEYBYTES bytes.
    unsafe { crypto_kdf_keygen(key.as_mut_ptr()) };
    key.freeze().map(Secret)
}

pub(super) fn subkey(master: &[u8; 32], id: u64) -> Result<Secret, KeyError> {
    derive_key(master, b"RSPKAE03", id)
}

pub(super) fn derive_key(
    master: &[u8; 32],
    context: &[u8; 8],
    id: u64,
) -> Result<Secret, KeyError> {
    let mut key = Locked::zeroed(32)?;
    // SAFETY: both keys are 32 bytes. The context is exactly eight bytes.
    let rc = unsafe {
        crypto_kdf_derive_from_key(
            key.as_mut_ptr(),
            32,
            id,
            context.as_ptr().cast(),
            master.as_ptr(),
        )
    };
    if rc == 0 {
        key.freeze().map(Secret)
    } else {
        Err(KeyError)
    }
}

pub(super) fn key_id(master: &[u8; 32]) -> Result<KeyId, KeyError> {
    let mut id = [0; 16];
    // SAFETY: public identifier, separate eight-byte KDF domain and live master.
    let rc = unsafe {
        crypto_kdf_derive_from_key(
            id.as_mut_ptr(),
            id.len(),
            0,
            b"RSPKID03".as_ptr().cast(),
            master.as_ptr(),
        )
    };
    if rc == 0 { Ok(id) } else { Err(KeyError) }
}

pub(super) fn erase(bytes: &mut [u8]) {
    if !bytes.is_empty() {
        // SAFETY: this nonempty exclusive slice owns a live writable range.
        unsafe { sodium_memzero(bytes.as_mut_ptr().cast(), bytes.len()) };
    }
}

pub(super) fn random_nonce() -> [u8; 24] {
    let mut nonce = [0; 24];
    // SAFETY: only initialized key handles seal. The array has 24 writable bytes.
    unsafe { randombytes_buf(nonce.as_mut_ptr().cast(), nonce.len()) };
    nonce
}

// Each field commitment is fixed-width. The final keyed hash also binds the
// byte order of the fields, the reservation and fresh randomness. Its 24-byte
// output is an ordinary XChaCha nonce on the wire.
pub(super) fn seal_nonce(
    key: &Secret,
    slot: u64,
    random: &[u8; 24],
    aad: &[u8],
    message: &[u8],
) -> Result<[u8; 24], SealError> {
    fn hash(key: &Secret, input: &[u8], out: &mut [u8]) -> Result<(), SealError> {
        // SAFETY: output is distinct from the input and the live 32-byte key.
        // Supply a real byte address even when the input has length zero.
        let p = if input.is_empty() {
            b"\0".as_ptr()
        } else {
            input.as_ptr()
        };
        let rc = unsafe {
            crypto_generichash(
                out.as_mut_ptr(),
                out.len(),
                p,
                input.len() as u64,
                key.as_key().as_ptr(),
                32,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(SealError::Provider)
        }
    }
    let mut frame = [0u8; 104];
    frame[..8].copy_from_slice(b"RSPNON03");
    frame[8..16].copy_from_slice(&slot.to_be_bytes());
    frame[16..40].copy_from_slice(random);
    let mut nonce = [0; 24];
    let rc = hash(key, aad, &mut frame[40..72])
        .and_then(|_| hash(key, message, &mut frame[72..104]))
        .and_then(|_| hash(key, &frame, &mut nonce));
    erase(&mut frame);
    rc.map(|()| nonce)
}

pub(super) fn seal(
    keys: &Keys,
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Record, SealError> {
    let mut wire = vec![0; OVERHEAD + plaintext.len()];
    let mut written = 0;
    // SAFETY: the freshly allocated output is disjoint from all inputs. Each
    // pointer is paired with its actual extent or its fixed-size key/nonce type.
    let rc = unsafe {
        rspa_seal_record(
            keys.enc.0.as_ptr(),
            keys.mac.0.as_ptr(),
            nonce.as_ptr(),
            aad.as_ptr(),
            aad.len(),
            plaintext.as_ptr(),
            plaintext.len(),
            wire.as_mut_ptr(),
            wire.len(),
            &mut written,
        )
    };
    if rc == 0 && written == wire.len() {
        Ok(Record(wire))
    } else {
        Err(SealError::Provider)
    }
}

fn disjoint(a: &[u8], b: &[u8]) -> bool {
    let (ar, br) = (a.as_ptr_range(), b.as_ptr_range());
    a.is_empty() || b.is_empty() || ar.end <= br.start || br.end <= ar.start
}

#[repr(i32)]
#[derive(Clone, Copy)]
pub(super) enum FileMode {
    Input,
    Ciphertext,
    Private,
}

pub(super) fn open_disk_file(
    drive: u8,
    relative: &std::path::Path,
    mode: FileMode,
) -> std::io::Result<std::fs::File> {
    use std::os::windows::{ffi::OsStrExt, io::FromRawHandle};
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn QueryDosDeviceW(name: *const u16, target: *mut u16, len: u32) -> u32;
    }
    #[link(name = "ntdll")]
    unsafe extern "C" {
        fn rspa_open_disk_file(
            path: *mut u16,
            bytes: u16,
            mode: c_int,
            out: *mut *mut c_void,
        ) -> u32;
    }
    // Query the DOS mapping locally. Accept only numbered kernel disk volumes.
    let name = [drive as u16, b':' as u16, 0];
    let mut mapping = [0u16; 1024];
    // SAFETY: NUL-terminated drive and separate writable mapping buffer.
    if unsafe { QueryDosDeviceW(name.as_ptr(), mapping.as_mut_ptr(), mapping.len() as u32) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let used = mapping
        .iter()
        .position(|&c| c == 0)
        .ok_or(std::io::ErrorKind::InvalidInput)?;
    let device =
        String::from_utf16(&mapping[..used]).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    let volume = device
        .strip_prefix(r"\Device\HarddiskVolume")
        .ok_or(std::io::ErrorKind::InvalidInput)?;
    if volume.is_empty() || !volume.bytes().all(|b| b.is_ascii_digit()) {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let mut path = mapping[..used].to_vec();
    for part in relative.components() {
        let std::path::Component::Normal(name) = part else {
            return Err(std::io::ErrorKind::InvalidInput.into());
        };
        path.push(b'\\' as u16);
        path.extend(name.encode_wide());
    }
    let bytes: u16 = (path.len() * 2)
        .try_into()
        .map_err(|_| std::io::ErrorKind::InvalidInput)?;
    let mut handle = std::ptr::null_mut();
    // SAFETY: NtCreateFile consumes the counted UTF-16 string synchronously.
    let code = unsafe { rspa_open_disk_file(path.as_mut_ptr(), bytes, mode as i32, &mut handle) };
    if code != 0 {
        return Err(std::io::Error::from_raw_os_error(code as i32));
    }
    // SAFETY: success transfers one open synchronous disk-file handle.
    Ok(unsafe { std::fs::File::from_raw_handle(handle) })
}

fn disposition(file: &std::fs::File, delete: bool) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    unsafe extern "C" {
        fn rspa_set_disposition(handle: *mut c_void, delete: c_int) -> u32;
    }
    // SAFETY: the borrowed file retains its exclusive open handle.
    let code = unsafe { rspa_set_disposition(file.as_raw_handle(), i32::from(delete)) };
    if code == 0 {
        Ok(())
    } else {
        Err(std::io::Error::from_raw_os_error(code as i32))
    }
}

pub(super) fn publish(file: &std::fs::File) -> std::io::Result<()> {
    disposition(file, false)
}
pub(super) fn discard(file: &std::fs::File) -> std::io::Result<()> {
    disposition(file, true)
}

pub(super) fn preflight(
    keys: &Keys,
    aad: &[u8],
    wire: &[u8],
    capacity: usize,
) -> Result<usize, OpenError> {
    if !(OVERHEAD..=MAX_RECORD).contains(&wire.len())
        || wire[0] != 3
        || aad.len() > MAX_AAD
        || wire.len() - OVERHEAD > capacity
    {
        return Err(InvalidRecord);
    }
    // SAFETY: all inputs are immutable and bounded. No plaintext storage is
    // allocated until the outer MAC passes. The proved open checks it again.
    let rc = unsafe {
        rspa_check_outer(
            keys.mac.0.as_ptr(),
            aad.as_ptr(),
            aad.len(),
            wire.as_ptr(),
            wire.len(),
        )
    };
    if rc == 0 {
        Ok(wire.len() - OVERHEAD)
    } else {
        Err(InvalidRecord)
    }
}

pub(super) fn open(
    keys: &Keys,
    aad: &[u8],
    wire: &[u8],
    output: &mut [u8],
) -> Result<usize, OpenError> {
    let expected = wire
        .len()
        .checked_sub(OVERHEAD)
        .filter(|&n| n <= MAX_PLAINTEXT)
        .ok_or(InvalidRecord)?;
    let mut scratch = Locked::zeroed(expected).map_err(|_| OpenError::ResourcesUnavailable)?;
    let capacity = output.len().min(MAX_PLAINTEXT);
    // Check the critical SPARK non-aliasing precondition in release builds too.
    assert!(disjoint(&scratch, output));
    let mut written = 0;
    // SAFETY: fresh scratch, an exclusive destination and shared immutable
    // inputs are live through this synchronous call. Ada borrows only the
    // declared extents. The scalar count has its own stack slot.
    let rc = unsafe {
        rspa_open_record(
            keys.enc.0.as_ptr(),
            keys.mac.0.as_ptr(),
            aad.as_ptr(),
            aad.len(),
            wire.as_ptr(),
            wire.len(),
            scratch.as_mut_ptr(),
            scratch.len(),
            output.as_mut_ptr(),
            capacity,
            &mut written,
        )
    };
    match rc {
        0 => {
            assert!(
                written == expected && written <= capacity,
                "invalid ABI success count"
            );
            Ok(written)
        }
        -1 => {
            assert_eq!(written, 0, "invalid ABI rejection count");
            Err(InvalidRecord)
        }
        _ => panic!("invalid record adapter status {rc}"),
    }
}

pub(super) fn open_owned(
    keys: &Keys,
    aad: &[u8],
    wire: &[u8],
) -> Result<super::Plaintext, OpenError> {
    let size = preflight(keys, aad, wire, MAX_PLAINTEXT)?;
    let mut work = Locked::zeroed(size).map_err(|_| OpenError::ResourcesUnavailable)?;
    // SAFETY: the exact-size guarded allocation is private until both checks
    // succeed. The adapter checks the count before returning status zero.
    let rc = unsafe {
        rspa_open_private(
            keys.enc.0.as_ptr(),
            keys.mac.0.as_ptr(),
            aad.as_ptr(),
            aad.len(),
            wire.as_ptr(),
            wire.len(),
            work.as_mut_ptr(),
            size,
        )
    };
    match rc {
        0 => work
            .freeze()
            .map(super::Plaintext)
            .map_err(|_| OpenError::ResourcesUnavailable),
        -1 => Err(InvalidRecord),
        _ => panic!("invalid private open status {rc}"),
    }
}
