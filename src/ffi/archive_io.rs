//! NTFS operations rooted at an open directory.
use std::{
    ffi::{OsString, c_void},
    fs::File,
    io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Component, Path},
};

unsafe extern "C" {
    fn rspa_open_relative(
        dir: *mut c_void,
        path: *const u16,
        bytes: u16,
        mode: i32,
        out: *mut *mut c_void,
    ) -> u32;
    fn rspa_next_name(dir: *mut c_void, name: *mut u16, len: *mut u32, attrs: *mut u32) -> u32;
    fn rspa_create_transacted(
        transaction: *mut c_void,
        path: *const u16,
        directory: i32,
        output: *mut *mut c_void,
    ) -> u32;

}

fn status(n: u32) -> io::Result<()> {
    if n == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(n as i32))
    }
}

struct WideName(Vec<u16>);
impl Drop for WideName {
    fn drop(&mut self) {
        super::wipe_wide(&mut self.0);
    }
}

fn relative(path: &Path) -> io::Result<(WideName, u16)> {
    let mut wide = WideName(Vec::with_capacity(path.as_os_str().encode_wide().count()));
    for part in path.components() {
        if !matches!(part, Component::Normal(n) if crate::file::ordinary_name(n)) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
    }
    wide.0.extend(path.as_os_str().encode_wide());
    let bytes = u16::try_from(wide.0.len() * 2).map_err(|_| io::ErrorKind::InvalidInput)?;
    if bytes == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok((wide, bytes))
}

pub(crate) enum Kind {
    SourceFile = 8,
    SourceDirectory = 5,
}

pub(crate) fn open(dir: &File, path: &Path, kind: Kind) -> io::Result<File> {
    let (wide, bytes) = relative(path)?;
    let mut handle = std::ptr::null_mut();
    // SAFETY: dir and counted UTF-16 remain live; success transfers an owned handle.
    unsafe {
        status(rspa_open_relative(
            dir.as_raw_handle(),
            wide.0.as_ptr(),
            bytes,
            kind as i32,
            &mut handle,
        ))?;
        Ok(File::from_raw_handle(handle))
    }
}

pub(crate) fn next(dir: &File) -> io::Result<Option<(OsString, u32)>> {
    let mut wide = [0; 255];
    let (mut len, mut attrs) = (0, 0);
    // SAFETY: the C wrapper copies at most 255 UTF-16 units and checks the provider's returned size.
    let result = status(unsafe {
        rspa_next_name(dir.as_raw_handle(), wide.as_mut_ptr(), &mut len, &mut attrs)
    })
    .map(|()| (len != 0).then(|| (OsString::from_wide(&wide[..len as usize]), attrs)));
    super::wipe_wide(&mut wide);
    result
}

// Ancestors are opened without write or delete sharing and with reparse traversal
// disabled before converting the pinned parent handle to its stable volume-GUID path.
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn GetProcessWorkingSetSize(process: *mut c_void, min: *mut usize, max: *mut usize) -> i32;
    fn SetProcessWorkingSetSize(process: *mut c_void, min: usize, max: usize) -> i32;
    fn GetFinalPathNameByHandleW(handle: *mut c_void, path: *mut u16, size: u32, flags: u32)
    -> u32;
    fn CompareStringOrdinal(
        a: *const u16,
        na: i32,
        b: *const u16,
        nb: i32,
        ignore_case: i32,
    ) -> i32;
}
#[link(name = "ktmw32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateTransaction(
        sa: *const c_void,
        guid: *const c_void,
        opts: u32,
        level: u32,
        flags: u32,
        timeout: u32,
        desc: *const u16,
    ) -> *mut c_void;
    fn CommitTransaction(handle: *mut c_void) -> i32;
}

/// Ask Windows for enough headroom for the bounded directory manifest and buffers.
/// The existing working-set limits can only grow. Every actual lock is still checked.
pub(crate) fn reserve_name_memory() {
    let (mut min, mut max) = (0, 0);
    unsafe {
        let process = GetCurrentProcess();
        if GetProcessWorkingSetSize(process, &mut min, &mut max) != 0 && min < 8 << 20 {
            SetProcessWorkingSetSize(process, 8 << 20, max.max(16 << 20));
        }
    }
}

pub(crate) fn compare_names(a: &[u16], b: &[u16]) -> std::cmp::Ordering {
    // SAFETY: bounded UTF-16 components are live for both explicit counts.
    match unsafe { CompareStringOrdinal(a.as_ptr(), a.len() as i32, b.as_ptr(), b.len() as i32, 1) }
    {
        1 => std::cmp::Ordering::Less,
        2 => std::cmp::Ordering::Equal,
        3 => std::cmp::Ordering::Greater,
        _ => unreachable!("valid Windows name lengths"),
    }
}

pub(crate) struct TreeTransaction {
    transaction: std::os::windows::io::OwnedHandle,
    _pins: Vec<File>,
    root: std::path::PathBuf,
}
impl TreeTransaction {
    pub(crate) fn new(output: &Path) -> io::Result<Self> {
        use crate::file::{disk_file, invalid_path, validate_components};
        validate_components(output)?;
        let full = std::path::absolute(output)?;
        let parent = full.parent().ok_or_else(invalid_path)?;
        let leaf = full.file_name().ok_or_else(invalid_path)?;
        let mut pins = Vec::new();
        for ancestor in parent.ancestors().collect::<Vec<_>>().into_iter().rev() {
            pins.push(
                disk_file(ancestor, super::FileMode::PinDirectory).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("pin archive ancestor at depth {}: {e}", pins.len()),
                    )
                })?,
            );
        }
        let parent = pins.last().ok_or_else(invalid_path)?;
        let mut name = vec![0u16; 32768];
        // SAFETY: output fits the advertised capacity. Flag 1 requests VOLUME_NAME_GUID.
        let n = unsafe {
            GetFinalPathNameByHandleW(
                parent.as_raw_handle(),
                name.as_mut_ptr(),
                name.len() as u32,
                1,
            )
        };
        if n == 0 || n as usize >= name.len() {
            return Err(io::Error::other(format!(
                "resolve pinned directory: {}",
                io::Error::last_os_error()
            )));
        }
        let root = std::path::PathBuf::from(OsString::from_wide(&name[..n as usize])).join(leaf);
        // SAFETY: default security and an unnamed transaction, with no inherited handle.
        let raw = unsafe {
            CreateTransaction(
                std::ptr::null(),
                std::ptr::null(),
                0,
                0,
                0,
                0,
                std::ptr::null(),
            )
        };
        if raw as isize == -1 {
            return Err(io::Error::other(format!(
                "begin archive transaction: {}",
                io::Error::last_os_error()
            )));
        }
        let this = Self {
            transaction: unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(raw) },
            _pins: pins,
            root,
        };
        this.create(Path::new(""), true)?;
        Ok(this)
    }

    pub(crate) fn create(&self, member: &Path, directory: bool) -> io::Result<Option<File>> {
        for part in member.components() {
            if !matches!(part, Component::Normal(n) if crate::file::ordinary_name(n)) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
        }
        let mut name = Vec::with_capacity(
            self.root.as_os_str().encode_wide().count()
                + member.as_os_str().encode_wide().count()
                + 2,
        );
        name.extend(self.root.as_os_str().encode_wide());
        for part in member.components() {
            if let Component::Normal(leaf) = part {
                name.push(92);
                name.extend(leaf.encode_wide());
            }
        }
        name.push(0);
        let mut raw = std::ptr::null_mut();
        // SAFETY: pinned ancestors, new transaction-private descendants, NUL-terminated name.
        let rc = unsafe {
            rspa_create_transacted(
                self.transaction.as_raw_handle(),
                name.as_ptr(),
                directory.into(),
                &mut raw,
            )
        };
        super::wipe_wide(&mut name);
        status(rc)
            .map_err(|e| io::Error::new(e.kind(), format!("create transaction member: {e}")))?;
        Ok(if directory {
            None
        } else {
            Some(unsafe { File::from_raw_handle(raw) })
        })
    }
    pub(crate) fn commit(self) -> io::Result<()> {
        // SAFETY: member handles have closed. Closing the last uncommitted transaction
        // handle on error or process termination lets Windows roll back the whole tree.
        if unsafe { CommitTransaction(self.transaction.as_raw_handle()) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}
