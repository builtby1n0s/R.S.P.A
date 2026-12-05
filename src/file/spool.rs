//! Seekable private staging. Only authenticated ciphertext is written to the
//! temporary file. A directory has at most 64 GiB minus 5 MiB of clear archive data,
//! which fits one ephemeral record key at 65,536 clear bytes per spool block. The ephemeral key and trusted clear length live in-process.
use super::{
    map_open_error,
    workflows::{invalid, spool},
};
use crate::{MAX_PLAINTEXT, MAX_RECORD, OVERHEAD, Opener, Plaintext, Sealer, ffi};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
};

fn aad(index: u64) -> [u8; 16] {
    let mut value = *b"RSPSPL01........";
    value[8..].copy_from_slice(&index.to_be_bytes());
    value
}

pub(super) struct Writer {
    file: File,
    sender: Sealer,
    clear: ffi::Locked,
    used: usize,
    blocks: u64,
    length: u64,
}
impl Writer {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            file: spool()?,
            sender: Sealer::generate().map_err(io::Error::other)?,
            clear: ffi::Locked::zeroed(MAX_PLAINTEXT).map_err(io::Error::other)?,
            used: 0,
            blocks: 0,
            length: 0,
        })
    }
    fn seal_block(&mut self) -> io::Result<()> {
        if self.used > 0 {
            let wire = self
                .sender
                .seal(&aad(self.blocks), &self.clear[..self.used])
                .map_err(io::Error::other)?;
            self.file.write_all(wire.as_bytes())?;
            ffi::erase(&mut self.clear[..self.used]);
            self.blocks += 1;
            self.used = 0;
        }
        Ok(())
    }
    pub fn finish(mut self) -> io::Result<Reader> {
        self.seal_block()?;
        Ok(Reader {
            file: self.file,
            opener: self.sender.opener(),
            length: self.length,
            pos: 0,
            cached: None,
        })
    }
}
impl Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.used == MAX_PLAINTEXT {
            self.seal_block()?;
        }
        let n = bytes.len().min(MAX_PLAINTEXT - self.used);
        self.clear[self.used..self.used + n].copy_from_slice(&bytes[..n]);
        self.used += n;
        self.length += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

pub(super) struct Reader {
    file: File,
    opener: Opener,
    length: u64,
    pos: u64,
    cached: Option<(u64, Plaintext)>,
}
impl Read for Reader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.length || out.is_empty() {
            return Ok(0);
        }
        let index = self.pos / MAX_PLAINTEXT as u64;
        if self.cached.as_ref().is_none_or(|(n, _)| *n != index) {
            self.cached = None;
            let n = (self.length - index * MAX_PLAINTEXT as u64).min(MAX_PLAINTEXT as u64) as usize;
            let mut record = vec![0; n + OVERHEAD];
            self.file.seek(SeekFrom::Start(index * MAX_RECORD as u64))?;
            self.file.read_exact(&mut record)?;
            self.cached = Some((
                index,
                self.opener
                    .open(&aad(index), &record)
                    .map_err(map_open_error)?,
            ));
        }
        let offset = (self.pos % MAX_PLAINTEXT as u64) as usize;
        let data = &self.cached.as_ref().unwrap().1.as_bytes()[offset..];
        let n = out.len().min(data.len());
        out[..n].copy_from_slice(&data[..n]);
        self.pos += n as u64;
        Ok(n)
    }
}
impl Seek for Reader {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        self.pos = match from {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::End(n) => self.length.checked_add_signed(n),
            SeekFrom::Current(n) => self.pos.checked_add_signed(n),
        }
        .ok_or_else(|| invalid("invalid spool seek"))?;
        Ok(self.pos)
    }
}
