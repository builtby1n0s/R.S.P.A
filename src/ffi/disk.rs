use super::{c_int, c_void};

#[repr(i32)]
#[derive(Clone, Copy)]
pub(crate) enum FileMode {
    Input,
    Ciphertext,
    Private,
    Counter,
    #[cfg(feature = "cli")]
    Temporary = 4,
    #[cfg(feature = "cli")]
    ReadDirectory = 5,
    #[cfg(feature = "cli")]
    PinDirectory = 9,
}

impl FileMode {
    pub(crate) fn allows_root(self) -> bool {
        #[cfg(feature = "cli")]
        if matches!(self, Self::ReadDirectory | Self::PinDirectory) {
            return true;
        }
        false
    }
}

pub(crate) fn open_disk_file(
    drive: u8,
    relative: &std::path::Path,
    mode: FileMode,
) -> std::io::Result<std::fs::File> {
    use std::os::windows::{ffi::OsStrExt, io::FromRawHandle};
    #[link(name = "ntdll")]
    unsafe extern "C" {
        fn rspa_open_disk_file(
            drive: u16,
            path: *mut u16,
            bytes: u16,
            mode: c_int,
            out: *mut *mut c_void,
        ) -> u32;
    }
    let mut path = Vec::new();
    for part in relative.components() {
        let std::path::Component::Normal(name) = part else {
            return Err(std::io::ErrorKind::InvalidInput.into());
        };
        if !path.is_empty() {
            path.push(b'\\' as u16);
        }
        path.extend(name.encode_wide());
    }
    let bytes: u16 = (path.len() * 2)
        .try_into()
        .map_err(|_| std::io::ErrorKind::InvalidInput)?;
    let mut handle = std::ptr::null_mut();
    // SAFETY: NtCreateFile consumes the counted UTF-16 string synchronously.
    let code = unsafe {
        rspa_open_disk_file(
            drive.into(),
            path.as_mut_ptr(),
            bytes,
            mode as i32,
            &mut handle,
        )
    };
    if code != 0 {
        return Err(std::io::Error::from_raw_os_error(code as i32));
    }
    // SAFETY: success transfers one open synchronous disk-file handle.
    Ok(unsafe { std::fs::File::from_raw_handle(handle) })
}

pub(super) fn disposition(file: &std::fs::File, delete: bool) -> std::io::Result<()> {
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

// File handles are private. In particular there is no conversion between a
// pending plaintext sink and an output that can be published independently.
pub(crate) struct PendingPlaintext(std::fs::File);

impl PendingPlaintext {
    pub(crate) fn create(path: &std::path::Path) -> std::io::Result<Self> {
        crate::file::new_output(path, true).map(Self)
    }

    pub(crate) fn sync_all(&self) -> std::io::Result<()> {
        self.0.sync_all()
    }
}

pub(crate) fn publish(synced: crate::file::SyncedPlaintext) -> std::io::Result<()> {
    let PendingPlaintext(file) = synced.into_stage();
    // Clearing deletion is the commit. An error returned to the caller must
    // still leave deletion armed, so no fallible operation follows this call.
    disposition(&file, false)
}

pub(crate) struct RecoveryOrCiphertext(std::fs::File);

impl RecoveryOrCiphertext {
    pub(crate) fn create(path: &std::path::Path, private: bool) -> std::io::Result<Self> {
        crate::file::new_output(path, private).map(Self)
    }
    pub(crate) fn publish(&self) -> std::io::Result<()> {
        disposition(&self.0, false)
    }
    pub(crate) fn discard(&self) -> std::io::Result<()> {
        disposition(&self.0, true)
    }
    pub(crate) fn sync_all(&self) -> std::io::Result<()> {
        self.0.sync_all()
    }
}

impl std::io::Write for PendingPlaintext {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl std::io::Write for RecoveryOrCiphertext {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}
