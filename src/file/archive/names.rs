//! Packed UTF-8 names over locked, WER-excluded pages. Ranges never overlap
//! and are immutable once inserted. The last reference releases and wipes the page.
use super::{MAX_LEAF, MAX_PATH_BYTES, archive_io, invalid};
use crate::ffi::{self, Locked};
use std::{cell::RefCell, cmp::Ordering, io, rc::Rc};

type Page = Rc<RefCell<Locked>>;
#[derive(Default)]
pub(super) struct NameArena {
    current: Option<Page>,
    used: usize,
}
#[derive(Clone)]
pub(super) struct PrivatePath {
    page: Page,
    start: usize,
    end: usize,
}
impl NameArena {
    fn store(&mut self, pieces: &[&str]) -> io::Result<PrivatePath> {
        let len: usize = pieces.iter().map(|s| s.len()).sum();
        if len > MAX_PATH_BYTES {
            return Err(invalid("archive path too long"));
        }
        const PAGE: usize = 4096 - 32; // One locked page including both arena canaries.
        if self.current.is_none() || self.used + len > PAGE {
            self.current = Some(Rc::new(RefCell::new(
                Locked::zeroed(PAGE).map_err(io::Error::other)?,
            )));
            self.used = 0;
        }
        let page = self.current.as_ref().expect("allocated name page");
        let start = self.used;
        let mut bytes = page.borrow_mut();
        for s in pieces {
            bytes[self.used..self.used + s.len()].copy_from_slice(s.as_bytes());
            self.used += s.len();
        }
        Ok(PrivatePath {
            page: page.clone(),
            start,
            end: self.used,
        })
    }
    pub(super) fn insert(&mut self, s: &str) -> io::Result<PrivatePath> {
        self.store(&[s])
    }
    pub(super) fn join(
        &mut self,
        parent: &PrivatePath,
        leaf: &PrivatePath,
    ) -> io::Result<PrivatePath> {
        if parent.start == parent.end {
            return Ok(leaf.clone());
        }
        // End both immutable page borrows before writing another range on the same page.
        let mut scratch = [0u8; MAX_PATH_BYTES];
        let length = parent.with(|p| {
            leaf.with(|n| {
                let len = p.len() + 1 + n.len();
                if len > scratch.len() {
                    return Err(invalid("archive path too long"));
                }
                scratch[..p.len()].copy_from_slice(p.as_bytes());
                scratch[p.len()] = b'\\';
                scratch[p.len() + 1..len].copy_from_slice(n.as_bytes());
                Ok(len)
            })
        })?;
        let result = self.insert(std::str::from_utf8(&scratch[..length]).expect("copied UTF-8"));
        ffi::erase(&mut scratch[..length]);
        result
    }
}
impl PrivatePath {
    pub(super) fn with<T>(&self, f: impl FnOnce(&str) -> T) -> T {
        let bytes = self.page.borrow();
        f(std::str::from_utf8(&bytes[self.start..self.end]).expect("initialized UTF-8"))
    }
}
impl Ord for PrivatePath {
    fn cmp(&self, other: &Self) -> Ordering {
        self.with(|a| other.with(|b| a.cmp(b)))
    }
}
pub(super) struct WindowsName(pub(super) PrivatePath);
impl Ord for WindowsName {
    fn cmp(&self, other: &Self) -> Ordering {
        fn encode(s: &str, buffer: &mut [u16; MAX_LEAF]) -> usize {
            let mut n = 0;
            for unit in s.encode_utf16() {
                buffer[n] = unit;
                n += 1;
            }
            n
        }
        let (mut a, mut b) = ([0; MAX_LEAF], [0; MAX_LEAF]);
        let na = self.0.with(|s| encode(s, &mut a));
        let nb = other.0.with(|s| encode(s, &mut b));
        let result = archive_io::compare_names(&a[..na], &b[..nb]);
        ffi::wipe_wide(&mut a[..na]);
        ffi::wipe_wide(&mut b[..nb]);
        result
    }
}
macro_rules! total_order {
    ($t:ty) => {
        impl PartialOrd for $t {
            fn partial_cmp(&self, rhs: &Self) -> Option<Ordering> {
                Some(self.cmp(rhs))
            }
        }
        impl PartialEq for $t {
            fn eq(&self, rhs: &Self) -> bool {
                self.cmp(rhs).is_eq()
            }
        }
        impl Eq for $t {}
    };
}
total_order!(PrivatePath);
total_order!(WindowsName);
