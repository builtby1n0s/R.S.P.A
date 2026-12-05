# Durable record-key usage counters

`usage_store::DurableUsageStore` reserves slots for a persistent Format 0x03 master shared by sending processes on one Windows machine. All processes must use the same local NTFS directory and the same file for that master. A complete reservation spends one of the key's 2²⁰ slots, even if encryption fails afterward. Ordinary file encryption generates a fresh file master per file and needs no counter provisioning.

## Provisioning and restart

Create a dedicated directory in owner-controlled local storage. Register each fresh, unused master exactly once before distributing it to senders. The operation derives the filename from the 16-byte public identifier and exclusively creates a protected current-user file. A duplicate registration fails. The following functions accept a master supplied by the application's key manager.

```rust
use rspa_record::{Sealer, key_id, usage_store::DurableUsageStore};
use std::{error::Error, path::Path};

fn provision(dir: &Path, fresh_master: &[u8; 32]) -> Result<(), Box<dyn Error>> {
    DurableUsageStore::register(dir, key_id(fresh_master)?)?;
    Ok(())
}

fn start_sender(dir: &Path, master: &[u8; 32]) -> Result<Sealer, Box<dyn Error>> {
    let store = DurableUsageStore::open(dir, key_id(master)?)?;
    Ok(Sealer::from_persistent_key(master, store)?)
}
```

Use `open` on every restart. A missing file for a previously used master requires separate authoritative state or rotation to a fresh key. Calling `register` again after losing the file would reset its budget. The file is named `<32 lowercase hexadecimal key-ID digits>.rsvc`. It contains the key identifier and high-water marks. It never stores the record master.

## Commit and crash recovery

Each reservation opens the existing file through the local no-reparse NTFS path policy, checks its owner-only protected DACL and takes an exclusive lock using Rust's `File::lock`. Handles permit other senders to open the file and exclude deletion or renaming of the open file. Readers and writers take the same lock. Releasing the handle on return, error or process exit releases that lock. [Rust file locking](https://doc.rust-lang.org/std/fs/struct.File.html#method.lock) · [Windows lock semantics](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-lockfileex)

The state file has two 4,096-byte pages. Slot zero is available when both hold next-slot value zero. Each page contains the eight ASCII bytes `RSPUSE01`, 16-byte key ID, one-byte role (prepared = 0, committed = 1), seven reserved zero bytes, the unsigned big-endian 64-bit next-slot value, SHA-256 of those first 40 bytes, then zero bytes through the end of the page. The reader validates the exact file length, both complete pages, their roles and key binding, and the per-key ceiling.

1. Read the prepared and committed marks while holding the lock. Equal marks are the normal state. If prepared is exactly one ahead, finish the interrupted update by flushing the committed mark up to prepared. This burns the uncertain slot.
2. Refuse a corrupt page, reversed or wider gap, value below the handle's high-water mark, or reservation at the ceiling. Keep rejected state in place for diagnosis.
3. For available slot `s`, write and flush prepared = `s + 1`. Then write and flush committed = `s + 1`. Only after both successful flushes may the sender receive `s`. All state access and recovery use the locked file handle. [Windows file flush semantics](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers)

A process crash between the flushes can waste a slot. A torn or corrupt page can stop further sending. Neither case authorizes refunding a previously returned slot. Durability depends on NTFS, the operating system and the device honoring successful flushes.

## Rollback and custody

A live store remembers the largest next-slot value it has observed. After restart, use `open_with_floor(dir, id, minimum_next)` when an independently protected, trusted high-water mark is available. A coordinator can read `checkpoint()` under the lock and persist the value monotonically outside the volume or VM snapshot domain, bound to this key ID. This detects rollback below the last independently recorded floor. Reservations made since that checkpoint need a correspondingly newer floor for equivalent coverage.

An older complete state file has valid checksums. Both copies can roll back together in a VM snapshot, filesystem restore, or cloned installation. A fresh process with only that state cannot distinguish it from an earlier legitimate run. A second directory for the same master likewise creates a second authority. Never start independent senders from a cloned master and counter. Use an external monotonic authority or rotate the master when the local history is uncertain.

The checksums detect accidental corruption. An actor with write access as the owner can forge counter pages or prevent sending. An actor obtaining the master can decrypt and forge records for that master, irrespective of counter state. Other independently keyed records remain protected while their keys stay secret. These counters enforce a usage budget and confer no forward secrecy.

## Test evidence

`cargo test --locked --offline --test durable_usage` exercises the public sealer, restart, missing-state rejection, duplicate registration, wrong-key binding, both corrupted pages, partial and oversized files, complete rollback against an independent floor, and six concurrent processes reserving 144 distinct slots. `cargo test --locked --offline --lib usage_store::tests` covers the last admissible slot, exhaustion, inconsistent well-formed pages, and a real child process exiting with the file locked after its prepared mark reached disk. On reopening, the next reservation skipped the uncertain slot. The SPARK record proof assumes caller-side key custody and reservation behavior. [Store implementation](../src/usage_store.rs) · [Process tests](../tests/durable_usage.rs)
