use super::{
    InvalidRecord, KeyError, KeyId, Keys, MAX_AAD, MAX_PLAINTEXT, MAX_RECORD, OVERHEAD, OpenError,
    Record, SealError, Secret,
};
use std::{
    ffi::{c_char, c_int, c_void},
    ops::{Deref, DerefMut},
    ptr::NonNull,
};

#[cfg(feature = "cli")]
pub(crate) mod archive_io;
mod arena;
#[cfg(feature = "c-abi")]
mod c_api;
#[cfg(feature = "dpapi")]
pub(super) mod dpapi;
#[cfg(feature = "file")]
pub(crate) mod envelope_hash;
#[cfg(feature = "password")]
pub(super) mod portable;
#[cfg(feature = "file")]
pub(crate) mod sign;
#[cfg(feature = "stream")]
pub(crate) mod stream;
#[cfg(test)]
mod tests;
#[cfg(feature = "file")]
pub(crate) mod tpm;
#[cfg(feature = "kem")]
pub(crate) mod xwing;

// Tests with substantial guarded allocations need their own Windows working
// set. Keep the normal allocation and WER checks active in the child.
#[cfg(test)]
pub(crate) fn run_in_own_test_process() -> bool {
    const CHILD: &str = "RSPA_LOCKED_MEMORY_TEST";
    let thread = std::thread::current();
    let test = thread.name().expect("named Cargo test thread");
    if std::env::var_os(CHILD).as_deref() == Some(std::ffi::OsStr::new(test)) {
        return true;
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test])
        .env(CHILD, test)
        .status()
        .unwrap();
    assert!(status.success(), "isolated {test} failed: {status}");
    false
}

unsafe extern "C" {
    fn rspa_initialize() -> c_int;
    #[cfg(feature = "file")]
    fn crypto_generichash(
        out: *mut u8,
        outlen: usize,
        data: *const u8,
        len: u64,
        key: *const u8,
        keylen: usize,
    ) -> c_int;
    fn sodium_memzero(p: *mut c_void, n: usize);
    fn randombytes_buf(p: *mut c_void, n: usize);
    fn crypto_kdf_keygen(key: *mut u8);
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

/// An exclusive page run inside a locked, WER-excluded slab.
pub(super) struct Locked {
    lease: arena::Lease,
    len: usize,
}
#[cfg(test)]
thread_local! { static FAIL_NEXT_ALLOCATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; static ALLOCATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
// Enabled only around synchronous file calls on the measuring test thread.
#[cfg(test)]
thread_local! {
    static WER_SLOTS: std::cell::Cell<Option<(usize, usize)>> = const { std::cell::Cell::new(None) };
}
// SAFETY: ownership can cross threads. Mutation requires an exclusive borrow.
unsafe impl Send for Locked {}
// SAFETY: shared borrows expose only immutable bytes.
unsafe impl Sync for Locked {}
impl Locked {
    pub(super) fn zeroed(len: usize) -> Result<Self, KeyError> {
        #[cfg(test)]
        {
            ALLOCATIONS.set(ALLOCATIONS.get() + 1);
            if FAIL_NEXT_ALLOCATION.replace(false) {
                return Err(KeyError);
            }
        }
        initialize()?;
        Ok(Self {
            lease: arena::Lease::allocate(len.max(1))?,
            len,
        })
    }
    pub(super) fn freeze(mut self) -> Result<ReadOnly, KeyError> {
        self.lease.freeze()?;
        Ok(ReadOnly(self))
    }
    #[cfg(feature = "file")]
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
        unsafe { std::slice::from_raw_parts(self.lease.ptr.as_ptr(), self.len) }
    }
}
impl DerefMut for Locked {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: this borrow has exclusive access through the owner.
        unsafe { std::slice::from_raw_parts_mut(self.lease.ptr.as_ptr(), self.len) }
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

#[cfg(feature = "cli")]
pub(crate) fn wipe_text(text: &mut String) {
    // SAFETY: zero is valid UTF-8 and the mutable reference excludes observers.
    erase(unsafe { text.as_mut_vec() });
}

#[cfg(feature = "cli")]
pub(crate) fn wipe_wide(text: &mut [u16]) {
    // SAFETY: the contiguous UTF-16 allocation owns this many writable bytes.
    unsafe {
        sodium_memzero(text.as_mut_ptr().cast(), std::mem::size_of_val(text));
    }
}

pub(crate) fn equal_secret(a: &[u8], b: &[u8]) -> bool {
    unsafe extern "C" {
        fn sodium_memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    }
    // SAFETY: equal public lengths delimit both live slices.
    a.len() == b.len()
        && (a.is_empty() || unsafe { sodium_memcmp(a.as_ptr(), b.as_ptr(), a.len()) == 0 })
}

pub(super) fn erase(bytes: &mut [u8]) {
    if !bytes.is_empty() {
        // SAFETY: this nonempty exclusive slice owns a live writable range.
        unsafe { sodium_memzero(bytes.as_mut_ptr().cast(), bytes.len()) };
    }
}

pub(super) fn random_nonce() -> [u8; 24] {
    random_array()
}

pub(crate) fn random_fill(bytes: &mut [u8]) {
    if !bytes.is_empty() {
        // SAFETY: the mutable slice spans the full writable range.
        unsafe { randombytes_buf(bytes.as_mut_ptr().cast(), bytes.len()) };
    }
}

#[cfg(test)]
thread_local! {
    static FIXTURE_DRAWS: std::cell::RefCell<Option<std::collections::VecDeque<Vec<u8>>>> =
        const { std::cell::RefCell::new(None) };
}

fn random_array<const N: usize>() -> [u8; N] {
    #[cfg(test)]
    if let Some(draw) = FIXTURE_DRAWS.with_borrow_mut(|queue| {
        queue
            .as_mut()
            .map(|q| q.pop_front().expect("missing vector draw"))
    }) {
        return draw.try_into().expect("unexpected vector draw length");
    }
    let mut bytes = [0; N];
    random_fill(&mut bytes);
    bytes
}

#[cfg(feature = "file")]
pub(crate) fn keyed_hash16(key: &Secret, input: &[u8], out: &mut [u8; 16]) -> Result<(), KeyError> {
    let data = if input.is_empty() {
        b"\0".as_ptr()
    } else {
        input.as_ptr()
    };
    // SAFETY: the key owns an initialized provider allocation, the input
    // spans its advertised bytes, and the 16-byte output is disjoint.
    let rc = unsafe {
        crypto_generichash(
            out.as_mut_ptr(),
            out.len(),
            data,
            input.len() as u64,
            key.as_key().as_ptr(),
            32,
        )
    };
    if rc == 0 { Ok(()) } else { Err(KeyError) }
}

// All fields in the single streaming BLAKE2b transcript have a BE32 length.
pub(super) fn seal_nonce(
    key: &Secret,
    slot: u64,
    random: &[u8; 24],
    aad: &[u8],
    message: &[u8],
) -> Result<[u8; 24], SealError> {
    unsafe extern "C" {
        fn rspa_nonce04(
            out: *mut u8,
            key: *const u8,
            slot: *const u8,
            random: *const u8,
            aad: *const u8,
            aad_len: u32,
            message: *const u8,
            message_len: u32,
        ) -> c_int;
    }
    let aad_len = aad.len().try_into().map_err(|_| SealError::InputTooLong)?;
    let msg_len = message
        .len()
        .try_into()
        .map_err(|_| SealError::InputTooLong)?;
    let mut nonce = [0; 24];
    // SAFETY: live input slices span the specified counts, empty fields are not
    // dereferenced, and the output is a separate 24-byte allocation.
    let rc = unsafe {
        rspa_nonce04(
            nonce.as_mut_ptr(),
            key.as_key().as_ptr(),
            slot.to_be_bytes().as_ptr(),
            random.as_ptr(),
            aad.as_ptr(),
            aad_len,
            message.as_ptr(),
            msg_len,
        )
    };
    if rc == 0 {
        Ok(nonce)
    } else {
        Err(SealError::Provider)
    }
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq)]
enum Entry {
    Outer,
    Copy,
    Private,
    Seal,
}
#[cfg(test)]
thread_local! { static UNAVAILABLE_ENTRY: std::cell::Cell<Option<Entry>> = const { std::cell::Cell::new(None) }; }

// A unit test can inject the documented initialization result before crossing
// one particular native boundary. Production always invokes the actual entry.
macro_rules! native_entry {
    ($entry:ident, $call:expr) => {{
        #[cfg(test)]
        let unavailable = UNAVAILABLE_ENTRY.get() == Some(Entry::$entry);
        #[cfg(not(test))]
        let unavailable = false;
        if unavailable { -2 } else { $call }
    }};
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
    let rc = native_entry!(Seal, unsafe {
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
    });
    if rc == -2 {
        Err(SealError::ResourcesUnavailable)
    } else if rc == 0 && written == wire.len() {
        Ok(Record(wire))
    } else {
        Err(SealError::Provider)
    }
}

fn disjoint(a: &[u8], b: &[u8]) -> bool {
    let (ar, br) = (a.as_ptr_range(), b.as_ptr_range());
    a.is_empty() || b.is_empty() || ar.end <= br.start || br.end <= ar.start
}

#[cfg(feature = "file")]
mod disk;
#[cfg(feature = "file")]
pub(crate) use disk::*;

fn open_status(status: c_int) -> Result<(), OpenError> {
    match status {
        0 => Ok(()),
        -1 => Err(InvalidRecord),
        -2 => Err(OpenError::ResourcesUnavailable),
        _ => panic!("invalid record adapter status {status}"),
    }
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
    let rc = native_entry!(Outer, unsafe {
        rspa_check_outer(
            keys.mac.0.as_ptr(),
            aad.as_ptr(),
            aad.len(),
            wire.as_ptr(),
            wire.len(),
        )
    });
    open_status(rc)?;
    Ok(wire.len() - OVERHEAD)
}

pub(super) fn open(
    keys: &Keys,
    aad: &[u8],
    wire: &[u8],
    output: &mut [u8],
    workspace: &mut Locked,
) -> Result<usize, OpenError> {
    let expected = wire
        .len()
        .checked_sub(OVERHEAD)
        .filter(|&n| n <= workspace.len() && n <= output.len())
        .ok_or(InvalidRecord)?;
    if aad.len() > MAX_AAD || wire[0] != 3 {
        return Err(InvalidRecord);
    }
    // Check the critical SPARK non-aliasing precondition in release builds too.
    assert!(disjoint(workspace, output));
    // Only this prefix may hold plaintext. The native open erases it on every
    // return after decryption; early errors and the remaining capacity stay zero.
    let scratch = &mut workspace[..expected];
    let capacity = output.len().min(MAX_PLAINTEXT);
    let mut written = 0;
    // SAFETY: exclusive scratch, an exclusive destination and shared immutable
    // inputs are live through this synchronous call. Ada borrows only the
    // declared extents. The scalar count has its own stack slot.
    let rc = native_entry!(Copy, unsafe {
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
    });
    if rc == -1 {
        assert_eq!(written, 0, "invalid ABI rejection count");
    }
    open_status(rc)?;
    assert!(
        written == expected && written <= capacity,
        "invalid ABI success count"
    );
    Ok(written)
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
    let rc = native_entry!(Private, unsafe {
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
    });
    open_status(rc)?;
    work.freeze()
        .map(super::Plaintext)
        .map_err(|_| OpenError::ResourcesUnavailable)
}
