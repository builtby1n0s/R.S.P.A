//! Locked slabs. A lease owns whole pages so freezing or wiping one lease
//! cannot change the page protections of a neighbor.
use super::{KeyError, NonNull, c_void, sodium_memzero};
use std::{ptr, sync::Mutex};

// This crate only builds for Windows x86-64, which has 4 KiB base pages.
const PAGE: usize = 4096;
const PAGES: usize = 32;
const MAX_SLABS: usize = 64;
const CANARY: usize = 16;
const RW: u32 = 4;
const RO: u32 = 2;
static POOL: Mutex<Vec<Slab>> = Mutex::new(Vec::new());

#[link(name = "kernel32")]
unsafe extern "system" {
    fn VirtualAlloc(addr: *mut c_void, len: usize, allocation: u32, protect: u32) -> *mut c_void;
    fn VirtualFree(addr: *mut c_void, len: usize, mode: u32) -> i32;
    fn VirtualProtect(addr: *mut c_void, len: usize, protect: u32, old: *mut u32) -> i32;
    fn VirtualLock(addr: *mut c_void, len: usize) -> i32;
    fn VirtualUnlock(addr: *mut c_void, len: usize) -> i32;
    fn WerRegisterExcludedMemoryBlock(addr: *const c_void, len: u32) -> i32;
    fn WerUnregisterExcludedMemoryBlock(addr: *const c_void) -> i32;
}

struct Slab {
    data: NonNull<u8>,
    pages: usize,
    used: u32,
    locked: u32,
}
// SAFETY: metadata is accessed under POOL. Leases own disjoint page ranges.
unsafe impl Send for Slab {}

impl Slab {
    fn new(pages: usize) -> Result<Self, KeyError> {
        let len = pages * PAGE;
        // SAFETY: the first and last pages remain reserved and inaccessible.
        // Live data enters the interior only after locking and WER registration.
        unsafe {
            let base =
                NonNull::new(VirtualAlloc(ptr::null_mut(), len + 2 * PAGE, 0x2000, 1).cast::<u8>())
                    .ok_or(KeyError)?;
            let data = base.add(PAGE);
            let p = data.as_ptr().cast();
            if VirtualAlloc(p, len, 0x1000, RW).is_null()
                || WerRegisterExcludedMemoryBlock(p, len as u32) < 0
            {
                VirtualFree(base.as_ptr().cast(), 0, 0x8000);
                return Err(KeyError);
            }
            #[cfg(test)]
            if let Some((live, peak)) = super::WER_SLOTS.get() {
                super::WER_SLOTS.set(Some((live + 1, peak.max(live + 1))));
            }
            Ok(Self {
                data,
                pages,
                used: 0,
                locked: 0,
            })
        }
    }

    fn take(&mut self, count: usize) -> Option<(usize, u32)> {
        let last = self.pages.checked_sub(count)?;
        let mask = u32::MAX >> (32 - count);
        let starts = (0..=last).find(|&p| {
            let bits = mask << p;
            self.used & bits == 0 && self.locked & bits == bits
        });
        if let Some(page) = starts {
            let bits = mask << page;
            self.used |= bits;
            return Some((page, bits));
        }
        for page in 0..=last {
            let bits = mask << page;
            if self.used & bits == 0 {
                // Lock before exposing storage. Keep clean pages locked for
                // reuse while the process has working-set headroom.
                if self.locked & bits != bits {
                    // SAFETY: this complete run is committed and read-write.
                    if unsafe {
                        VirtualLock(self.data.add(page * PAGE).as_ptr().cast(), count * PAGE)
                    } == 0
                    {
                        return None;
                    }
                    self.locked |= bits;
                }
                self.used |= bits;
                return Some((page, bits));
            }
        }
        None
    }

    fn release_idle_locks(&mut self) {
        let mut spare = self.locked & !self.used;
        while spare != 0 {
            let first = spare.trailing_zeros() as usize;
            let count = (spare >> first).trailing_ones() as usize;
            let mask = (u32::MAX >> (32 - count)) << first;
            // SAFETY: all slots in the run were wiped on release. No owner can
            // acquire a lease while the pool mutex is held.
            if unsafe { VirtualUnlock(self.data.add(first * PAGE).as_ptr().cast(), count * PAGE) }
                == 0
            {
                std::process::abort();
            }
            self.locked &= !mask;
            spare &= !mask;
        }
    }
}

impl Drop for Slab {
    fn drop(&mut self) {
        assert_eq!(self.used, 0);
        self.release_idle_locks();
        // SAFETY: every lease has already been erased. Never recycle an address
        // while a stale WER registration for it could remain active.
        unsafe {
            let p = self.data.as_ptr();
            if WerUnregisterExcludedMemoryBlock(p.cast()) < 0
                || VirtualFree(p.sub(PAGE).cast(), 0, 0x8000) == 0
            {
                std::process::abort();
            }
        }
        #[cfg(test)]
        if let Some((live, peak)) = super::WER_SLOTS.get() {
            super::WER_SLOTS.set(Some((live - 1, peak)));
        }
    }
}

pub(super) struct Lease {
    pub(super) ptr: NonNull<u8>,
    slab: NonNull<u8>,
    start: NonNull<u8>,
    pages: usize,
    bits: u32,
    size: usize,
    guard: [u8; CANARY],
    readonly: bool,
}

impl Lease {
    pub(super) fn allocate(size: usize) -> Result<Self, KeyError> {
        let pages = size.checked_add(2 * CANARY).ok_or(KeyError)?.div_ceil(PAGE);
        if pages > PAGES {
            return Err(KeyError);
        }
        let mut pool = POOL.lock().expect("guarded pool lock");
        let take_existing = |slabs: &mut Vec<Slab>| {
            slabs
                .iter_mut()
                .find_map(|slab| slab.take(pages).map(|(page, bits)| (slab.data, page, bits)))
        };
        let existing = take_existing(&mut pool).or_else(|| {
            // Spare locked runs may be too fragmented for this request. Return
            // only clean idle pages to the OS before requesting another run.
            for slab in pool.iter_mut() {
                slab.release_idle_locks();
            }
            take_existing(&mut pool)
        });
        let (slab, page, bits) = match existing {
            Some(slot) => slot,
            None => {
                if pool.len() == MAX_SLABS {
                    return Err(KeyError);
                }
                let mut slab = Slab::new(PAGES)?;
                let (page, bits) = slab.take(pages).ok_or(KeyError)?;
                let data = slab.data;
                pool.push(slab);
                (data, page, bits)
            }
        };
        // SAFETY: exclusive whole pages, wiped before reuse or zeroed by Windows.
        unsafe {
            let start = slab.add(page * PAGE);
            let ptr = start.add(CANARY);
            let cookie = std::slice::from_raw_parts_mut(start.as_ptr(), CANARY);
            super::random_fill(cookie);
            ptr::copy_nonoverlapping(cookie.as_ptr(), ptr.as_ptr().add(size), CANARY);
            Ok(Self {
                ptr,
                slab,
                start,
                pages,
                bits,
                size,
                guard: cookie.try_into().expect("fixed guard width"),
                readonly: false,
            })
        }
    }

    fn protect(&self, flags: u32) -> Result<(), KeyError> {
        let mut old = 0;
        // SAFETY: owned page-aligned run inside one live reservation.
        if unsafe {
            VirtualProtect(
                self.start.as_ptr().cast(),
                self.pages * PAGE,
                flags,
                &mut old,
            )
        } == 0
        {
            Err(KeyError)
        } else {
            Ok(())
        }
    }

    pub(super) fn freeze(&mut self) -> Result<(), KeyError> {
        self.protect(RO)?;
        self.readonly = true;
        Ok(())
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if self.readonly && self.protect(RW).is_err() {
            std::process::abort();
        }
        // SAFETY: both per-lease guard values and the complete owned run are live.
        unsafe {
            let first = std::slice::from_raw_parts(self.start.as_ptr(), CANARY);
            let last = std::slice::from_raw_parts(self.ptr.as_ptr().add(self.size), CANARY);
            let valid =
                super::equal_secret(first, &self.guard) & super::equal_secret(last, &self.guard);
            super::erase(&mut self.guard);
            sodium_memzero(self.start.as_ptr().cast(), self.pages * PAGE);
            if !valid {
                std::process::abort();
            }
        }
        let mut pool = POOL.lock().expect("guarded pool lock");
        let index = pool
            .iter()
            .position(|s| s.data == self.slab)
            .expect("live slab");
        pool[index].used &= !self.bits;
        if pool[index].used == 0 {
            // Keep one empty slab while related keys are live for streaming reuse.
            if pool.iter().all(|s| s.used == 0) {
                pool.clear();
            } else if pool.iter().filter(|s| s.used == 0).count() > 1 {
                pool.swap_remove(index);
            }
        }
    }
}
