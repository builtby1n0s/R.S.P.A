//! Only this module constructs completion evidence. The token owns the actual
//! sink of the authenticated bytes, preventing use with a different destination.
use super::{FILE_AAD, FILE_DIRECTION, FILE_MAGIC, STREAM_CONTEXT, map_open_error, open_input};
use crate::ffi::PendingPlaintext;
use crate::{MAX_RECORD, OVERHEAD, Opener, stream::StreamReceiver};
use std::{
    io::{self, Error, ErrorKind, Read, Write},
    path::Path,
};

pub(super) struct VerifiedCompletion<W>(W);

pub(crate) struct SyncedPlaintext(PendingPlaintext);

#[cfg(feature = "cli")]
impl VerifiedCompletion<super::spool::Writer> {
    pub(super) fn rewind_stage(self) -> io::Result<super::spool::Reader> {
        self.0.finish()
    }
}

impl VerifiedCompletion<PendingPlaintext> {
    pub(super) fn sync(self) -> io::Result<SyncedPlaintext> {
        SyncedPlaintext::sync(self.0)
    }
}

impl SyncedPlaintext {
    fn sync(stage: PendingPlaintext) -> io::Result<Self> {
        stage.sync_all()?;
        Ok(Self(stage))
    }

    pub(super) fn from_range(range: super::seek::VerifiedRange) -> io::Result<Self> {
        Self::sync(range.into_stage())
    }

    pub(crate) fn into_stage(self) -> PendingPlaintext {
        self.0
    }
}

pub(super) fn verify(input: &Path, opener: &Opener) -> io::Result<()> {
    authenticate(input, opener, io::sink()).map(drop)
}

pub(super) fn restore(
    input: &Path,
    opener: &Opener,
    destination: &Path,
) -> io::Result<VerifiedCompletion<PendingPlaintext>> {
    // The exclusive, delete-on-close handle moves directly into the verifier.
    authenticate(input, opener, PendingPlaintext::create(destination)?)
}

fn authenticate<W: Write>(
    input: &Path,
    opener: &Opener,
    dest: W,
) -> io::Result<VerifiedCompletion<W>> {
    let (mut source, _) = open_input(input)?;
    authenticate_reader(&mut source, opener, STREAM_CONTEXT, dest)
}

pub(super) fn authenticate_reader<W: Write>(
    source: &mut impl Read,
    opener: &Opener,
    context: &[u8],
    mut dest: W,
) -> io::Result<VerifiedCompletion<W>> {
    let mut header = [0u8; 8];
    source.read_exact(&mut header)?;
    if context != STREAM_CONTEXT && &header != FILE_MAGIC {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "context requires RSPAFS01",
        ));
    }
    if &header == super::epoch::MAGIC {
        super::epoch::read_after_magic(source, opener, &mut dest)?;
        return Ok(VerifiedCompletion(dest));
    }
    if header[0] == 3 {
        let mut wire = header.to_vec();
        source
            .take((MAX_RECORD + 1 - header.len()) as u64)
            .read_to_end(&mut wire)?;
        if !(OVERHEAD..=MAX_RECORD).contains(&wire.len()) {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "invalid legacy record length",
            ));
        }
        let clear = opener.open(FILE_AAD, &wire).map_err(map_open_error)?;
        dest.write_all(clear.as_bytes())?;
        return Ok(VerifiedCompletion(dest));
    }
    if &header != FILE_MAGIC {
        return Err(Error::new(ErrorKind::InvalidData, "unknown file format"));
    }
    let mut id = [0u8; 24];
    source.read_exact(&mut id)?;
    let receiver =
        StreamReceiver::new(opener, id, FILE_DIRECTION, context).map_err(map_open_error)?;
    receiver.receive_all(
        || {
            let mut prefix = [0; 4];
            loop {
                match source.read(&mut prefix[..1]) {
                    Ok(0) => return Ok(None),
                    Ok(_) => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            source.read_exact(&mut prefix[1..])?;
            let len = u32::from_be_bytes(prefix) as usize;
            if !(OVERHEAD + 5..=MAX_RECORD).contains(&len) {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "invalid stream record length",
                ));
            }
            let mut wire = vec![0; len];
            source.read_exact(&mut wire)?;
            Ok(Some(wire))
        },
        |clear| dest.write_all(clear),
    )?;
    Ok(VerifiedCompletion(dest))
}

#[cfg(test)]
#[path = "../../tests/common/v2.rs"]
mod v2;

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs, process};

    #[test]
    fn disk_full_after_a_verified_prefix_discards_staged_plaintext() {
        struct FullDisk(PendingPlaintext, bool);
        impl Write for FullDisk {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                if self.1 {
                    return Err(Error::from_raw_os_error(112));
                } // ERROR_DISK_FULL
                self.1 = true;
                self.0.write(data)
            }
            fn flush(&mut self) -> io::Result<()> {
                self.0.flush()
            }
        }
        let root =
            env::temp_dir().join(format!("rspa-io-fixture-{:x?}", crate::ffi::random_nonce()));
        fs::create_dir(&root).unwrap();
        let output = root.join("partial");
        let opener = Opener::from_key(v2::bytes("master").as_slice().try_into().unwrap()).unwrap();
        let source = v2::bytes("v2");
        let err = authenticate_reader(
            &mut source.as_slice(),
            &opener,
            STREAM_CONTEXT,
            FullDisk(PendingPlaintext::create(&output).unwrap(), false),
        )
        .err()
        .expect("write failure");
        assert_eq!(err.raw_os_error(), Some(112));
        assert!(!output.exists());
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn process_exit_after_first_authenticated_chunk_discards_stage() {
        const CHILD_DIR: &str = "RSPA_TEST_EXIT_DURING_RESTORE";
        const AFTER_FIRST_WRITE: i32 = 73;

        if let Some(dir) = env::var_os(CHILD_DIR) {
            struct ExitDuringWrite(PendingPlaintext);
            impl Write for ExitDuringWrite {
                fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                    assert_eq!(bytes, b"first\0");
                    self.0.write_all(bytes)?;
                    self.0.sync_all()?;
                    // Skip Rust drops with an actual NTFS handle still open.
                    process::exit(AFTER_FIRST_WRITE);
                }
                fn flush(&mut self) -> io::Result<()> {
                    self.0.flush()
                }
            }

            let dir = Path::new(&dir);
            let opener =
                super::super::load_opener(&dir.join("key"), crate::file::Unlock::LegacyRaw)
                    .unwrap();
            let stage = PendingPlaintext::create(&dir.join("output")).unwrap();
            let _ = authenticate(&dir.join("backup"), &opener, ExitDuringWrite(stage));
            panic!("child returned before reaching the first staged write");
        }

        let dir = env::temp_dir().join(format!(
            "rspa-exit-{}-{:x?}",
            process::id(),
            crate::ffi::random_nonce()
        ));
        fs::create_dir(&dir).unwrap();
        let backup = dir.join("backup");
        let key = dir.join("key");
        let output = dir.join("output");
        fs::write(&backup, v2::bytes("v2")).unwrap();
        fs::write(&key, v2::bytes("master")).unwrap();
        let child = process::Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "file::reader::tests::process_exit_after_first_authenticated_chunk_discards_stage",
            ])
            .env(CHILD_DIR, &dir)
            .output()
            .unwrap();
        assert_eq!(child.status.code(), Some(AFTER_FIRST_WRITE), "{child:?}");
        assert!(!output.try_exists().unwrap());
        fs::remove_file(backup).unwrap();
        fs::remove_file(key).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
