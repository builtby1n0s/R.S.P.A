//! Public Windows x64 ABI v1. Pointer provenance and handle ownership are
//! caller preconditions in include/rspa.h. No Rust allocation crosses the ABI.
use crate::{MAX_AAD, MAX_PLAINTEXT, MAX_RECORD, OVERHEAD, OpenError, Opener, SealError, Sealer};
use std::{mem, ptr, slice};

const OK: i32 = 0;
const ARGUMENT: i32 = 1;
const INVALID_RECORD: i32 = 2;
const CAPACITY: i32 = 3;
const UNAVAILABLE: i32 = 4;
const BUDGET: i32 = 5;
const PROVIDER: i32 = 6;

// Check numerical extents before creating references. The caller supplies
// actual live storage; numerical checks cannot validate pointer provenance.
#[derive(Clone, Copy)]
struct Range(usize, usize);
impl Range {
    fn bytes(p: *const u8, n: usize) -> Option<Self> {
        if n > isize::MAX as usize || (n > 0 && p.is_null()) {
            return None;
        }
        let start = p.addr();
        Some(Self(start, start.checked_add(n)?))
    }
    fn scalar<T>(p: *const T) -> Option<Self> {
        if !p.is_aligned() {
            return None;
        }
        Self::bytes(p.cast(), mem::size_of::<T>())
    }
    fn overlaps(self, other: Self) -> bool {
        self.0 != self.1 && other.0 != other.1 && self.0 < other.1 && other.0 < self.1
    }
}

#[unsafe(no_mangle)]
extern "C" fn rspa_v1_abi_version() -> u32 {
    1
}

/// Wipe caller-owned live writable memory. A zero length permits a null pointer.
#[unsafe(no_mangle)]
unsafe extern "C" fn rspa_v1_memzero(data: *mut u8, len: usize) -> i32 {
    if Range::bytes(data, len).is_none() {
        return ARGUMENT;
    }
    if len != 0 {
        // SAFETY: the caller provides len writable bytes and the extent was checked above.
        unsafe {
            super::sodium_memzero(data.cast(), len);
        }
    }
    OK
}

#[unsafe(no_mangle)]
extern "C" fn rspa_v1_initialize() -> i32 {
    if super::initialize().is_ok() {
        OK
    } else {
        UNAVAILABLE
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn rspa_v1_sealer_generate(
    out: *mut *mut Sealer,
    master: *mut u8,
    size: usize,
) -> i32 {
    let (Some(handle), Some(key)) = (Range::scalar(out), Range::bytes(master, size)) else {
        return ARGUMENT;
    };
    if size != 32 || handle.overlaps(key) {
        return ARGUMENT;
    }
    let Ok(secret) = super::generate_master() else {
        return UNAVAILABLE;
    };
    let Ok(sender) = Sealer::from_fresh_master(&secret) else {
        return UNAVAILABLE;
    };
    // SAFETY: caller owns both live disjoint destinations. Nothing is
    // published until key derivation and guarded allocations have succeeded.
    let handle = Box::into_raw(Box::new(sender));
    unsafe {
        ptr::copy_nonoverlapping(secret.as_key().as_ptr(), master, size);
        out.write(handle);
    }
    OK
}

#[unsafe(no_mangle)]
unsafe extern "C" fn rspa_v1_opener_import(
    out: *mut *mut Opener,
    master: *const u8,
    size: usize,
) -> i32 {
    let (Some(handle), Some(key)) = (Range::scalar(out), Range::bytes(master, size)) else {
        return ARGUMENT;
    };
    if size != 32 || handle.overlaps(key) {
        return ARGUMENT;
    }
    // SAFETY: the contract supplies 32 readable bytes throughout the call.
    let Ok(receiver) = Opener::from_key(unsafe { &*master.cast::<[u8; 32]>() }) else {
        return UNAVAILABLE;
    };
    unsafe { out.write(Box::into_raw(Box::new(receiver))) };
    OK
}

#[unsafe(no_mangle)]
unsafe extern "C" fn rspa_v1_sealer_free(handle: *mut Sealer) {
    if !handle.is_null() {
        // SAFETY: free takes the unique live generated handle, after all calls.
        drop(unsafe { Box::from_raw(handle) });
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn rspa_v1_opener_free(handle: *mut Opener) {
    if !handle.is_null() {
        // SAFETY: free takes the unique live imported handle, after all calls.
        drop(unsafe { Box::from_raw(handle) });
    }
}

fn valid_buffers<T>(
    handle: *const T,
    aad: *const u8,
    a: usize,
    input: *const u8,
    n: usize,
    output: *mut u8,
    cap: usize,
    written: *mut usize,
) -> bool {
    let (Some(owner), Some(aad), Some(input), Some(output), Some(count)) = (
        Range::scalar(handle),
        Range::bytes(aad, a),
        Range::bytes(input, n),
        Range::bytes(output, cap),
        Range::scalar(written),
    ) else {
        return false;
    };
    !owner.overlaps(aad)
        && !owner.overlaps(input)
        && !owner.overlaps(output)
        && !owner.overlaps(count)
        && !output.overlaps(aad)
        && !output.overlaps(input)
        && !output.overlaps(count)
        && !count.overlaps(aad)
        && !count.overlaps(input)
}

unsafe fn input<'a>(data: *const u8, size: usize) -> &'a [u8] {
    if size == 0 {
        &[]
    } else {
        // SAFETY: call-site checked the extent and the caller supplies storage.
        unsafe { slice::from_raw_parts(data, size) }
    }
}
unsafe fn write_result(data: &[u8], out: *mut u8, written: *mut usize) -> i32 {
    // SAFETY: caller owns the checked writable ranges. Empty data allows NULL out.
    unsafe {
        if !data.is_empty() {
            ptr::copy_nonoverlapping(data.as_ptr(), out, data.len());
        }
        written.write(data.len());
    }
    OK
}

#[unsafe(no_mangle)]
unsafe extern "C" fn rspa_v1_seal(
    handle: *mut Sealer,
    aad: *const u8,
    a: usize,
    clear: *const u8,
    n: usize,
    out: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    if handle.is_null()
        || a > MAX_AAD
        || n > MAX_PLAINTEXT
        || !valid_buffers(handle, aad, a, clear, n, out, cap, written)
    {
        return ARGUMENT;
    }
    if cap < n + OVERHEAD {
        return CAPACITY;
    }
    // SAFETY: handle is live with exclusive access. Inputs are bounded and live.
    let record = unsafe { (&mut *handle).seal(input(aad, a), input(clear, n)) };
    match record {
        Ok(record) => unsafe { write_result(record.as_bytes(), out, written) },
        Err(SealError::BudgetUnavailable | SealError::Store(_)) => BUDGET,
        Err(SealError::ResourcesUnavailable) => UNAVAILABLE,
        Err(SealError::Provider) => PROVIDER,
        Err(SealError::InputTooLong) => ARGUMENT,
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn rspa_v1_open(
    handle: *const Opener,
    aad: *const u8,
    a: usize,
    wire: *const u8,
    n: usize,
    out: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    if handle.is_null() || a > MAX_AAD || !valid_buffers(handle, aad, a, wire, n, out, cap, written)
    {
        return ARGUMENT;
    }
    if !(OVERHEAD..=MAX_RECORD).contains(&n) {
        return INVALID_RECORD;
    }
    if cap < n - OVERHEAD {
        return CAPACITY;
    }
    // SAFETY: the live opener permits shared access. Using the owned open path
    // lets C pass an uninitialized output buffer. Only authenticated bytes are copied.
    match unsafe { (&*handle).open(input(aad, a), input(wire, n)) } {
        Ok(clear) => unsafe { write_result(clear.as_bytes(), out, written) },
        Err(OpenError::InvalidRecord) => INVALID_RECORD,
        Err(OpenError::ResourcesUnavailable) => UNAVAILABLE,
    }
}
