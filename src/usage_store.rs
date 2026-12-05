//! Durable, process-shared reservations for a persistent record key on Windows NTFS.
use crate::{KeyId, SEALS_PER_KEY, StoreError, UsageStore, ffi, file};
use std::{
    fs::File,
    io::{self, Error, ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

// Distinct pages keep the two writes at distinct offsets. Any malformed page
// makes the entire store unavailable, including when the other checksum passes.
const PAGE: usize = 4096;
#[derive(Clone, Copy)]
#[repr(u8)]
enum Mark {
    Prepared = 0,
    Committed = 1,
}

fn invalid() -> Error {
    Error::new(ErrorKind::InvalidData, "invalid or rolled-back usage store")
}

fn state_path(directory: &Path, id: &KeyId) -> io::Result<PathBuf> {
    use std::fmt::Write;
    let mut name = String::with_capacity(37);
    for byte in id {
        write!(name, "{byte:02x}").expect("writing to a String");
    }
    name.push_str(".rsvc");
    // Resolve once so changing the process working directory cannot redirect a handle.
    std::path::absolute(directory.join(name))
}

fn page(id: &KeyId, mark: Mark, next: u64) -> io::Result<[u8; PAGE]> {
    let mut data = [0; PAGE];
    data[..8].copy_from_slice(b"RSPUSE01");
    data[8..24].copy_from_slice(id);
    data[24] = mark as u8;
    data[32..40].copy_from_slice(&next.to_be_bytes());
    let checksum = ffi::sign::digest(&data[..40])?;
    data[40..72].copy_from_slice(&checksum);
    Ok(data)
}

fn read_mark(file: &mut File, id: &KeyId, mark: Mark) -> io::Result<u64> {
    file.seek(SeekFrom::Start(mark as u64 * PAGE as u64))?;
    let mut bytes = [0; PAGE];
    file.read_exact(&mut bytes)?;
    let next = u64::from_be_bytes(bytes[32..40].try_into().expect("eight bytes"));
    if next > SEALS_PER_KEY || bytes != page(id, mark, next)? {
        return Err(invalid());
    }
    Ok(next)
}

fn write_mark(file: &mut File, id: &KeyId, mark: Mark, next: u64) -> io::Result<()> {
    file.seek(SeekFrom::Start(mark as u64 * PAGE as u64))?;
    file.write_all(&page(id, mark, next)?)?;
    file.sync_all()
}

/// One authoritative reservation file per key in an existing local NTFS directory.
/// All senders using the master must use the same state, including after restarts.
/// Copies, restored snapshots and intentional changes by the owning user require
/// a separate trusted checkpoint or rotation to a fresh master.
pub struct DurableUsageStore {
    path: PathBuf,
    id: KeyId,
    minimum_next: u64,
}

impl DurableUsageStore {
    /// Register an unused, fresh master by its public identifier. Fails if
    /// its file already exists. A missing file for a used key must never be
    /// re-registered. Use `open` for every restart.
    pub fn register(directory: &Path, id: KeyId) -> io::Result<Self> {
        let path = state_path(directory, &id)?;
        let mut stage = ffi::RecoveryOrCiphertext::create(&path, true)?;
        stage.write_all(&page(&id, Mark::Prepared, 0)?)?;
        stage.write_all(&page(&id, Mark::Committed, 0)?)?;
        stage.sync_all()?;
        stage.publish()?;
        stage.sync_all()?;
        Ok(Self {
            path,
            id,
            minimum_next: 0,
        })
    }

    /// Open registered state and validate both pages. A missing state is an error.
    pub fn open(directory: &Path, id: KeyId) -> io::Result<Self> {
        Self::open_with_floor(directory, id, 0)
    }

    /// Require at least the supplied next unused slot. To detect full-file
    /// rollback across restarts, obtain this bound independently of the file.
    pub fn open_with_floor(directory: &Path, id: KeyId, minimum_next: u64) -> io::Result<Self> {
        if minimum_next > SEALS_PER_KEY {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "usage checkpoint exceeds key budget",
            ));
        }
        let mut store = Self {
            path: state_path(directory, &id)?,
            id,
            minimum_next,
        };
        let (_lock, next) = store.locked_state()?;
        store.minimum_next = next;
        Ok(store)
    }

    /// Observe the next unused slot under the same lock as a reservation. The
    /// value can be stored in an independently protected monotonic checkpoint.
    /// This operation does not consume a slot.
    pub fn checkpoint(&mut self) -> io::Result<u64> {
        let (_lock, next) = self.locked_state()?;
        self.minimum_next = next;
        Ok(next)
    }

    // The file itself is the exclusive Windows byte-range lock. Its handle
    // denies delete sharing. Dropping the file or exiting the process releases
    // the lock. Every error path drops this handle before the caller can retry.
    fn locked_state(&self) -> io::Result<(File, u64)> {
        let mut file = file::disk_file(&self.path, ffi::FileMode::Counter)?;
        file.lock()?;
        if file.metadata()?.len() != (2 * PAGE) as u64 {
            return Err(invalid());
        }
        let prepared = read_mark(&mut file, &self.id, Mark::Prepared)?;
        let committed = read_mark(&mut file, &self.id, Mark::Committed)?;
        if prepared < self.minimum_next || prepared < committed || prepared - committed > 1 {
            return Err(invalid());
        }
        if prepared != committed {
            // A process can die after the first flush. Burn the uncertain slot.
            // The first flush may itself have been interrupted after data reached
            // the OS cache. Sync both marks before a later reservation can return.
            write_mark(&mut file, &self.id, Mark::Committed, prepared)?;
        }
        Ok((file, prepared))
    }

    fn reserve(&mut self, id: &KeyId) -> io::Result<Option<u64>> {
        if *id != self.id {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "usage store belongs to another key",
            ));
        }
        let (mut file, slot) = self.locked_state()?;
        if slot == SEALS_PER_KEY {
            return Ok(None);
        }
        let next = slot + 1;
        write_mark(&mut file, id, Mark::Prepared, next)?;
        #[cfg(test)]
        if EXIT_AFTER_PREPARE.take() {
            std::process::exit(73);
        }
        write_mark(&mut file, id, Mark::Committed, next)?;
        self.minimum_next = next;
        Ok(Some(slot))
    }
}

impl UsageStore for DurableUsageStore {
    fn reserve_next(&mut self, id: &KeyId) -> Result<u64, StoreError> {
        self.reserve(id)
            .map_err(StoreError::caused_by)?
            .ok_or(StoreError)
    }
}

#[cfg(test)]
thread_local! { static EXIT_AFTER_PREPARE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs, process};

    #[test]
    fn crash_between_flushes_consumes_the_uncertain_slot() {
        const CHILD: &str = "RSPA_TEST_COUNTER_EXIT_DIR";
        let id = [0x56; 16];
        if let Some(dir) = env::var_os(CHILD) {
            let mut store = DurableUsageStore::open(Path::new(&dir), id).unwrap();
            EXIT_AFTER_PREPARE.set(true);
            let _ = store.reserve_next(&id);
            panic!("expected immediate process exit with the counter locked");
        }
        let dir = env::temp_dir().join(format!("rspa-test-counter-crash-{}", process::id()));
        fs::create_dir(&dir).unwrap();
        let mut store = DurableUsageStore::register(&dir, id).unwrap();
        assert_eq!(store.reserve_next(&id).unwrap(), 0);
        let test = std::thread::current().name().unwrap().to_owned();
        let result = process::Command::new(env::current_exe().unwrap())
            .args(["--exact", &test])
            .env(CHILD, &dir)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(73), "{result:?}");
        let mut restarted = DurableUsageStore::open(&dir, id).unwrap();
        assert_eq!(restarted.reserve_next(&id).unwrap(), 2);
        assert_eq!(store.reserve_next(&id).unwrap(), 3);
        fs::remove_file(&store.path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn inconsistent_valid_pages_and_exhausted_budget() {
        let id = [0xa5; 16];
        let dir = env::temp_dir().join(format!("rspa-test-counter-limit-{}", process::id()));
        fs::create_dir(&dir).unwrap();
        let mut store = DurableUsageStore::register(&dir, id).unwrap();
        for (prepared, committed) in [(0, 1), (3, 1), (SEALS_PER_KEY + 1, SEALS_PER_KEY + 1)] {
            let mut file = file::disk_file(&store.path, ffi::FileMode::Counter).unwrap();
            write_mark(&mut file, &id, Mark::Prepared, prepared).unwrap();
            write_mark(&mut file, &id, Mark::Committed, committed).unwrap();
            drop(file);
            assert!(store.reserve_next(&id).is_err());
        }
        let mut file = file::disk_file(&store.path, ffi::FileMode::Counter).unwrap();
        write_mark(&mut file, &id, Mark::Prepared, SEALS_PER_KEY - 1).unwrap();
        write_mark(&mut file, &id, Mark::Committed, SEALS_PER_KEY - 1).unwrap();
        drop(file);
        assert_eq!(store.reserve_next(&id).unwrap(), SEALS_PER_KEY - 1);
        assert_eq!(store.reserve_next(&id).unwrap_err(), StoreError);
        let mut budget = crate::Budget::Persistent {
            store: Box::new(DurableUsageStore::open(&dir, id).unwrap()),
            key_id: id,
            last_slot: None,
        };
        assert_eq!(budget.reserve(), Err(crate::SealError::BudgetUnavailable));
        assert!(
            DurableUsageStore::open(&dir, id)
                .unwrap()
                .reserve_next(&id)
                .is_err()
        );
        fs::remove_file(&store.path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
