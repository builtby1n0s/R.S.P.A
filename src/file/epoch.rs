//! RSPSTR02 file profile. See docs/epoch-stream.md for the wire encoding.
use super::{check_eof, map_open_error, write_frame};
use crate::{Budget, Keys, MAX_PLAINTEXT, OVERHEAD, Opener, SEALS_PER_KEY, Sealer, ffi};
use std::{
    fs::File,
    io::{self, Error, ErrorKind, Read, Write},
    sync::Arc,
};

pub(super) const MAGIC: &[u8; 8] = b"RSPSTR02";
const EPOCH_CONTEXT: &[u8; 8] = b"RSPEPC02";
const EPOCH_FRAMES: u64 = 1024;
const TOTAL_FRAMES: u64 = EPOCH_FRAMES * (u32::MAX as u64 + 1);
const PAYLOAD_HEADER: usize = 5;
const HEADER: usize = 8 + 24 + 4;
const _: () = assert!(EPOCH_FRAMES <= SEALS_PER_KEY);

#[derive(Clone, Copy)]
struct Layout {
    payload: usize,
    padded: bool,
}

impl Layout {
    fn new(bucket: u32) -> io::Result<Self> {
        if bucket == 0 {
            return Ok(Self {
                payload: MAX_PLAINTEXT,
                padded: false,
            });
        }
        if !(256..=65_536).contains(&bucket) || !bucket.is_power_of_two() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "invalid RSPSTR02 bucket",
            ));
        }
        Ok(Self {
            payload: bucket as usize,
            padded: true,
        })
    }

    fn capacity(self) -> usize {
        self.payload - PAYLOAD_HEADER
    }

    fn check_size(self, size: u64) -> io::Result<()> {
        if size > TOTAL_FRAMES * self.capacity() as u64 {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "epoch file exceeds its frame budget",
            ));
        }
        Ok(())
    }
}

fn invalid() -> Error {
    Error::new(ErrorKind::InvalidData, "invalid RSPSTR02 stream")
}

fn epoch_keys(base: &Keys, epoch: u32) -> io::Result<Arc<Keys>> {
    let derive = |key| ffi::derive_key(key, EPOCH_CONTEXT, epoch.into()).map_err(Error::other);
    Ok(Arc::new(Keys {
        enc: derive(base.enc.as_key())?,
        mac: derive(base.mac.as_key())?,
    }))
}

struct Position {
    header: [u8; HEADER],
    previous: [u8; 32],
    epoch: u32,
    slot: u16,
}

impl Position {
    fn new(header: [u8; HEADER]) -> Self {
        Self {
            header,
            previous: [0; 32],
            epoch: 0,
            slot: 0,
        }
    }

    fn aad(&self) -> [u8; HEADER + 4 + 2 + 32] {
        let mut aad = [0; HEADER + 4 + 2 + 32];
        aad[..HEADER].copy_from_slice(&self.header);
        aad[HEADER..HEADER + 4].copy_from_slice(&self.epoch.to_be_bytes());
        aad[HEADER + 4..HEADER + 6].copy_from_slice(&self.slot.to_be_bytes());
        aad[HEADER + 6..].copy_from_slice(&self.previous);
        aad
    }

    // Called only for an authenticated or locally produced non-final frame.
    fn advance(&mut self, wire: &[u8]) -> io::Result<()> {
        self.previous.copy_from_slice(&wire[wire.len() - 32..]);
        self.slot += 1;
        if u64::from(self.slot) == EPOCH_FRAMES {
            self.epoch = self.epoch.checked_add(1).ok_or_else(invalid)?;
            self.slot = 0;
        }
        Ok(())
    }
}

/// The caller supplies a newly generated file key dedicated to this write.
pub(super) fn write(
    mut source: File,
    mut size: u64,
    base: &Sealer,
    output: &mut impl Write,
    bucket: u32,
) -> io::Result<()> {
    let layout = Layout::new(bucket)?;
    layout.check_size(size)?;
    let mut header = [0; HEADER];
    header[..8].copy_from_slice(MAGIC);
    header[8..32].copy_from_slice(&ffi::random_nonce());
    header[32..].copy_from_slice(&bucket.to_be_bytes());
    output.write_all(&header)?;
    let mut pos = Position::new(header);
    let buffer_len = if layout.padded {
        layout.payload
    } else {
        PAYLOAD_HEADER + size.min(layout.capacity() as u64) as usize
    };
    let mut buffer = ffi::Locked::zeroed(buffer_len).map_err(Error::other)?;
    loop {
        // All three old subkeys are dropped at the epoch boundary.
        let mut epoch = Sealer {
            keys: epoch_keys(&base.keys, pos.epoch)?,
            nonce_key: ffi::derive_key(base.nonce_key.as_key(), EPOCH_CONTEXT, pos.epoch.into())
                .map_err(Error::other)?,
            budget: Budget::Session(0),
        };
        loop {
            let used = size.min(layout.capacity() as u64) as usize;
            size -= used as u64;
            let final_chunk = size == 0;
            let end = PAYLOAD_HEADER + used;
            buffer[0] = u8::from(final_chunk);
            buffer[1..PAYLOAD_HEADER].copy_from_slice(&(used as u32).to_be_bytes());
            source.read_exact(&mut buffer[PAYLOAD_HEADER..end])?;
            if final_chunk {
                check_eof(&mut source)?;
            }
            let payload = if layout.padded {
                buffer[end..].fill(0);
                &buffer[..]
            } else {
                &buffer[..end]
            };
            let wire = epoch.seal(&pos.aad(), payload).map_err(Error::other)?;
            if !final_chunk {
                pos.advance(wire.as_bytes())?;
            }
            write_frame(output, wire)?;
            if final_chunk {
                return Ok(());
            }
            if pos.slot == 0 {
                break;
            }
        }
    }
}

/// The caller has consumed the exact eight-byte magic. Success includes physical EOF.
pub(super) fn read_after_magic(
    source: &mut impl Read,
    base: &Opener,
    dest: &mut impl Write,
) -> io::Result<()> {
    let mut header = [0; HEADER];
    header[..8].copy_from_slice(MAGIC);
    source.read_exact(&mut header[8..])?;
    let bucket = u32::from_be_bytes(header[32..].try_into().unwrap());
    let layout = Layout::new(bucket).map_err(|_| invalid())?;
    let mut pos = Position::new(header);
    let mut wire = Vec::new();
    loop {
        let epoch = Opener {
            keys: epoch_keys(&base.keys, pos.epoch)?,
        };
        loop {
            let mut length = [0; 4];
            source.read_exact(&mut length)?;
            let length = u32::from_be_bytes(length) as usize;
            let max = OVERHEAD + layout.payload;
            if !(OVERHEAD + PAYLOAD_HEADER..=max).contains(&length)
                || (layout.padded && length != max)
            {
                return Err(invalid());
            }
            wire.resize(length, 0);
            source.read_exact(&mut wire)?;
            let payload = epoch.open(&pos.aad(), &wire).map_err(map_open_error)?;
            let bytes = payload.as_bytes();
            let used = u32::from_be_bytes(bytes[1..PAYLOAD_HEADER].try_into().unwrap()) as usize;
            let final_chunk = match bytes[0] {
                0 => false,
                1 => true,
                _ => return Err(invalid()),
            };
            if used > bytes.len() - PAYLOAD_HEADER
                || (!final_chunk && used != layout.capacity())
                || (used == 0 && (pos.epoch != 0 || pos.slot != 0))
            {
                return Err(invalid());
            }
            let end = PAYLOAD_HEADER + used;
            if (!layout.padded && end != bytes.len())
                || bytes[PAYLOAD_HEADER..]
                    .iter()
                    .enumerate()
                    .fold(0u8, |diff, (i, &b)| {
                        diff | (b & std::hint::black_box(0u8.wrapping_sub((i >= used) as u8)))
                    })
                    != 0
            {
                return Err(invalid());
            }
            if !final_chunk {
                pos.advance(&wire)?;
            }
            dest.write_all(&bytes[PAYLOAD_HEADER..end])?;
            drop(payload);
            if final_chunk {
                return check_eof(source);
            }
            if pos.slot == 0 {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Temp(PathBuf);

    impl Temp {
        fn new(case: &str) -> Self {
            let name = format!(
                "rspa-epoch-test-{case}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let dir = std::env::temp_dir().join(name);
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            for entry in fs::read_dir(&self.0).unwrap() {
                fs::remove_file(entry.unwrap().path()).unwrap();
            }
            fs::remove_dir(&self.0).unwrap();
        }
    }

    #[test]
    fn independent_public_file_vector() {
        let value = |name: &str| -> Vec<u8> {
            let s = include_str!("../../docs/epoch-stream.md")
                .lines()
                .filter_map(|line| line.split_once('='))
                .find(|(label, _)| *label == name)
                .unwrap()
                .1;
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let tmp = Temp::new("vector");
        let wire = tmp.0.join("example.rspa");
        let key = tmp.0.join("raw");
        let dest = tmp.0.join("clear");
        let master = std::array::from_fn::<u8, 32, _>(|i| i as u8);
        fs::write(&key, master).unwrap();
        fs::write(&wire, value("wire")).unwrap();
        crate::file::decrypt_with_recovery(&wire, &dest, &key, crate::file::Unlock::LegacyRaw)
            .unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"example");
        let keys = Keys::derive(&master).unwrap();
        assert_eq!(
            epoch_keys(&keys, 1).unwrap().enc.as_key().as_slice(),
            value("epoch1_enc")
        );
        assert_eq!(
            epoch_keys(&keys, u32::MAX).unwrap().mac.as_key().as_slice(),
            value("last_epoch_mac")
        );
    }

    #[test]
    fn rejects_authenticated_noncanonical_payloads() {
        let tmp = Temp::new("invalid");
        let encrypted = tmp.0.join("encrypted");
        let key = tmp.0.join("key");
        let restored = tmp.0.join("restored");
        let master = ffi::generate_master().unwrap();
        fs::write(&key, master.as_key()).unwrap();
        let base = Keys::derive(master.as_key()).unwrap();
        let keys = epoch_keys(&base, 0).unwrap();

        let reject = |bucket: u32, flag: u8, used: u32, last: u8| {
            let mut header = [0; HEADER];
            header[..8].copy_from_slice(MAGIC);
            header[32..].copy_from_slice(&bucket.to_be_bytes());
            let pos = Position::new(header);
            let mut payload = [0; 256];
            payload[0] = flag;
            payload[1..PAYLOAD_HEADER].copy_from_slice(&used.to_be_bytes());
            *payload.last_mut().unwrap() = last;
            let record = ffi::seal(&keys, &ffi::random_nonce(), &pos.aad(), &payload).unwrap();
            let mut wire = header.to_vec();
            write_frame(&mut wire, record).unwrap();
            fs::write(&encrypted, wire).unwrap();
            assert!(
                crate::file::verify_with_recovery(&encrypted, &key, crate::file::Unlock::LegacyRaw)
                    .is_err()
            );
            assert!(
                crate::file::decrypt_with_recovery(
                    &encrypted,
                    &restored,
                    &key,
                    crate::file::Unlock::LegacyRaw
                )
                .is_err()
            );
            assert!(!restored.try_exists().unwrap());
        };

        reject(256, 2, 1, 0); // reserved final flag
        reject(256, 1, 252, 0); // declared length exceeds capacity
        reject(256, 0, 250, 0); // short non-final frame
        reject(256, 1, 1, 3); // nonzero padding
        reject(0, 1, 1, 0); // surplus bytes in unpadded mode
    }

    #[test]
    fn capacity_and_last_epoch_refuse_wraparound() {
        let layout = Layout::new(0).unwrap();
        let max = TOTAL_FRAMES * 65_531;
        assert!(max > (1_u64 << 42));
        layout.check_size(max).unwrap();
        assert!(layout.check_size(max + 1).is_err());
        assert!(Layout::new(1).is_err());
        assert!(Layout::new(513).is_err());
        assert!(Layout::new(131_072).is_err());
        let mut pos = Position::new([0; HEADER]);
        pos.slot = (EPOCH_FRAMES - 1) as u16;
        pos.epoch = u32::MAX;
        assert!(pos.advance(&[42; 32]).is_err());
    }

    #[test]
    fn padded_files_cross_authentic_epoch_boundaries() {
        if !ffi::run_in_own_test_process() {
            return;
        }
        let tmp = Temp::new("rollover");
        let source = tmp.0.join("input");
        let key = tmp.0.join("key");
        let wire_path = tmp.0.join("wire");
        let dest = tmp.0.join("restored");
        let master = ffi::generate_master().unwrap();
        fs::write(&key, master.as_key()).unwrap();
        let sender = Sealer::from_fresh_master(&master).unwrap();
        let save = |input: &[u8], bucket: u32| {
            fs::write(&source, input).unwrap();
            let mut wire = Vec::new();
            write(
                File::open(&source).unwrap(),
                input.len() as u64,
                &sender,
                &mut wire,
                bucket,
            )
            .unwrap();
            wire
        };

        // With a 256-byte padded payload each frame carries up to 251 user bytes.
        let width = 4 + OVERHEAD + 256;
        for (length, n) in [(0, 1), (1, 1), (251, 1), (252, 2)] {
            let input = vec![23; length];
            let wire = save(&input, 256);
            assert_eq!(wire.len(), HEADER + n * width);
            fs::write(&wire_path, wire).unwrap();
            crate::file::verify_with_recovery(&wire_path, &key, crate::file::Unlock::LegacyRaw)
                .unwrap();
            crate::file::decrypt_with_recovery(
                &wire_path,
                &dest,
                &key,
                crate::file::Unlock::LegacyRaw,
            )
            .unwrap();
            assert_eq!(fs::read(&dest).unwrap(), input);
            fs::remove_file(&dest).unwrap();
        }
        let unpadded = save(b"message", 0);
        assert_eq!(unpadded.len(), HEADER + 4 + OVERHEAD + PAYLOAD_HEADER + 7);
        fs::write(&wire_path, unpadded).unwrap();
        crate::file::decrypt_with_recovery(&wire_path, &dest, &key, crate::file::Unlock::LegacyRaw)
            .unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"message");
        fs::remove_file(&dest).unwrap();

        let len = 251 * EPOCH_FRAMES as usize + 37;
        let input: Vec<_> = (0..len).map(|i| (i ^ (i >> 8)) as u8).collect();
        let wire = save(&input, 256);
        let boundary = HEADER + EPOCH_FRAMES as usize * width;
        assert_eq!(wire.len(), boundary + width);
        fs::write(&wire_path, &wire).unwrap();
        crate::file::decrypt_with_recovery(&wire_path, &dest, &key, crate::file::Unlock::LegacyRaw)
            .unwrap();
        assert_eq!(fs::read(&dest).unwrap(), input);
        fs::remove_file(&dest).unwrap();

        // Independently assemble the AAD for epoch 1, slot 0: its predecessor
        // is the last tag of the prior epoch. A recycled epoch-0 key must fail.
        let mut aad = wire[..HEADER].to_vec();
        aad.extend_from_slice(&1_u32.to_be_bytes());
        aad.extend_from_slice(&0_u16.to_be_bytes());
        aad.extend_from_slice(&wire[boundary - 32..boundary]);
        let final_record = &wire[boundary + 4..];
        let open = |index| Opener {
            keys: epoch_keys(&sender.keys, index).unwrap(),
        };
        let clear = open(1).open(&aad, final_record).unwrap();
        assert_eq!(&clear.as_bytes()[5..42], &input[len - 37..]);
        assert!(open(0).open(&aad, final_record).is_err());
        drop(clear);

        let reject = |bad: &[u8]| {
            fs::write(&wire_path, bad).unwrap();
            assert!(
                crate::file::verify_with_recovery(&wire_path, &key, crate::file::Unlock::LegacyRaw)
                    .is_err()
            );
            assert!(
                crate::file::decrypt_with_recovery(
                    &wire_path,
                    &dest,
                    &key,
                    crate::file::Unlock::LegacyRaw
                )
                .is_err()
            );
            assert!(!dest.try_exists().unwrap());
        };
        reject(&wire[..boundary]); // complete first epoch, missing final
        reject(&[&wire[..boundary - width], &wire[boundary..]].concat());
        reject(&[&wire[..boundary], &wire[boundary - width..]].concat());
        let mut trailing = wire.clone();
        trailing.push(0);
        reject(&trailing);
        let mut altered = wire.clone();
        altered[8] ^= 1;
        reject(&altered);
        let mut wrong_bucket = wire;
        wrong_bucket[32..36].copy_from_slice(&512_u32.to_be_bytes());
        reject(&wrong_bucket);
    }
}
