//! File CLI workflows with authenticated contexts and explicit pipe release rules.
use super::{
    FILE_DIRECTION, FILE_MAGIC, MAX_FILE_PLAINTEXT, Passphrase, Recovery, STREAM_CONTEXT, Unlock,
    check_file_capacity, disk_file, load_opener, open_input, publish_after_key, reader,
    write_frame,
};
use crate::{
    MAX_RECORD, OVERHEAD, Sealer, ffi,
    stream::{MAX_CHUNK, MAX_CONTEXT, Padding, StreamSender},
};
use std::{
    fs::File,
    io::{self, Error, ErrorKind, Read, Seek, SeekFrom, Write},
    path::Path,
};

pub(super) fn invalid(message: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, message)
}

pub(super) fn context(aad: Option<&str>, directory: bool) -> io::Result<Vec<u8>> {
    if aad.is_none() && !directory {
        return Ok(STREAM_CONTEXT.to_vec());
    }
    let domain: &[u8] = if directory {
        b"rspa/dir/v1"
    } else {
        b"rspa/file/v2/aad"
    };
    let data = aad.unwrap_or_default().as_bytes();
    if data.len() > MAX_CONTEXT - domain.len() - 5 {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "associated data exceeds the stream context limit",
        ));
    }
    let mut out = domain.to_vec();
    out.push(u8::from(aad.is_some()));
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

pub(super) fn fresh_name() -> String {
    let nonce = ffi::random_nonce();
    let mut name = String::from(".rspa-");
    use std::fmt::Write;
    for b in nonce {
        write!(&mut name, "{b:02x}").expect("write to string");
    }
    name
}

pub(super) fn spool() -> io::Result<File> {
    disk_file(
        &std::env::temp_dir().join(fresh_name()),
        ffi::FileMode::Temporary,
    )
}

pub(super) fn copy_private(
    src: &mut impl Read,
    out: &mut (impl Write + ?Sized),
) -> io::Result<u64> {
    let mut buffer = ffi::Locked::zeroed(8192).map_err(Error::other)?;
    let mut written = 0u64;
    loop {
        let size = match src.read(&mut buffer) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            other => other?,
        };
        if size == 0 {
            return Ok(written);
        }
        out.write_all(&buffer[..size])?;
        written = written
            .checked_add(size as u64)
            .ok_or_else(|| invalid("input too large"))?;
    }
}

// Hold a full chunk until the next byte or EOF determines its final flag.
struct FrameWriter<'a, 'b> {
    sender: StreamSender<'a>,
    output: &'b mut dyn Write,
    chunk: ffi::Locked,
    used: usize,
    total: u64,
}

impl Write for FrameWriter<'_, '_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.total == MAX_FILE_PLAINTEXT {
            return Err(invalid("per-key stream capacity exceeded"));
        }
        if self.used == MAX_CHUNK {
            let wire = self
                .sender
                .chunk(&self.chunk, Padding::None)
                .map_err(Error::other)?;
            write_frame(&mut self.output, wire)?;
            self.used = 0;
        }
        let count = data.len().min(MAX_CHUNK - self.used);
        self.chunk[self.used..self.used + count].copy_from_slice(&data[..count]);
        self.used += count;
        self.total += count as u64;
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

pub(super) fn encrypt_with(
    output: Option<&Path>,
    key_path: &Path,
    pass: Option<Passphrase>,
    context: &[u8],
    supply: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> io::Result<()> {
    let master = ffi::generate_master().map_err(Error::other)?;
    let mut sealer = Sealer::from_fresh_master(&master).map_err(Error::other)?;
    let wrapped = Recovery::Key(pass).wrap(master.as_key())?;
    drop(master);
    let mut key = ffi::RecoveryOrCiphertext::create(key_path, true)?;
    let emit = |out: &mut dyn Write| -> io::Result<()> {
        let sender =
            StreamSender::new(&mut sealer, FILE_DIRECTION, context).map_err(Error::other)?;
        let chunk = ffi::Locked::zeroed(MAX_CHUNK).map_err(Error::other)?;
        out.write_all(FILE_MAGIC)?;
        out.write_all(&sender.id())?;
        let mut stream = FrameWriter {
            sender,
            output: out,
            chunk,
            used: 0,
            total: 0,
        };
        supply(&mut stream)?;
        let last = stream
            .sender
            .finish(&stream.chunk[..stream.used], Padding::None)
            .map_err(Error::other)?;
        write_frame(&mut stream.output, last)?;
        stream.output.flush()
    };
    if let Some(path) = output {
        let mut ciphertext = ffi::RecoveryOrCiphertext::create(path, false)?;
        emit(&mut ciphertext)?;
        ciphertext.sync_all()?;
        key.write_all(&wrapped)?;
        key.sync_all()?;
        publish_after_key(&key, || ciphertext.publish())?;
        ciphertext.sync_all()
    } else {
        use std::os::windows::io::AsHandle;
        // Finish reading input and sealing the archive before publishing its key.
        let mut stage = spool()?;
        emit(&mut stage)?;
        stage.rewind()?;
        key.write_all(&wrapped)?;
        key.sync_all()?;
        let mut stdout = File::from(io::stdout().as_handle().try_clone_to_owned()?);
        publish_after_key(&key, || io::copy(&mut stage, &mut stdout).map(drop))
    }
}

/// None selects redirected stdin or stdout.
pub fn encrypt(
    input: Option<&Path>,
    output: Option<&Path>,
    key: &Path,
    pass: Option<Passphrase>,
    aad: Option<&str>,
) -> io::Result<()> {
    let ctx = context(aad, false)?;
    if let Some(path) = input {
        let (mut source, size) = open_input(path)?;
        check_file_capacity(size)?;
        encrypt_with(output, key, pass, &ctx, |out| {
            if copy_private(&mut source, out)? != size {
                return Err(invalid("input changed"));
            }
            Ok(())
        })
    } else {
        encrypt_with(output, key, pass, &ctx, |out| {
            copy_private(&mut io::stdin().lock(), out).map(drop)
        })
    }
}

pub(super) fn input(path: Option<&Path>) -> io::Result<Box<dyn Read>> {
    Ok(match path {
        Some(p) => Box::new(open_input(p)?.0),
        None => Box::new(io::stdin().lock()),
    })
}

pub fn verify(
    source: Option<&Path>,
    key: &Path,
    unlock: Unlock,
    aad: Option<&str>,
) -> io::Result<()> {
    reader::authenticate_reader(
        &mut input(source)?,
        &load_opener(key, unlock)?,
        &context(aad, false)?,
        io::sink(),
    )
    .map(drop)
}

struct RecordInput<'a> {
    source: &'a mut dyn Read,
    copy: &'a mut File,
}
impl Read for RecordInput<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.source.read(out)?;
        self.copy.write_all(&out[..n])?;
        Ok(n)
    }
}

/// Whole mode verifies completion and EOF before replaying private ciphertext.
/// Chunk mode may release an authenticated prefix if a later frame fails.
pub enum Release {
    Whole,
    Chunks,
}

pub fn decrypt(
    source: Option<&Path>,
    output: Option<&Path>,
    key: &Path,
    unlock: Unlock,
    aad: Option<&str>,
    release: Release,
) -> io::Result<()> {
    let ctx = context(aad, false)?;
    let mut src = input(source)?;
    let opener = load_opener(key, unlock)?;
    match (output, release) {
        (Some(path), Release::Whole) => {
            let stage = ffi::PendingPlaintext::create(path)?;
            let complete = reader::authenticate_reader(&mut src, &opener, &ctx, stage)?;
            ffi::publish(complete.sync()?)
        }
        (Some(_), Release::Chunks) => Err(invalid("chunk release requires stdout")),
        (None, Release::Chunks) => {
            let mut output = io::stdout().lock();
            reader::authenticate_reader(&mut src, &opener, &ctx, &mut output)?;
            output.flush()
        }
        (None, Release::Whole) => {
            let mut ciphertext = spool()?;
            let mut replay = RecordInput {
                source: &mut src,
                copy: &mut ciphertext,
            };
            reader::authenticate_reader(&mut replay, &opener, &ctx, io::sink())?;
            ciphertext.rewind()?;
            let mut output = io::stdout().lock();
            reader::authenticate_reader(&mut ciphertext, &opener, &ctx, &mut output)?;
            output.flush()
        }
    }
}

/// Inspect public framing and lengths without opening a key or disclosing its bytes.
pub fn inspect(path: &Path, out: &mut impl Write) -> io::Result<()> {
    let (mut file, size) = open_input(path)?;
    writeln!(out, "Unauthenticated metadata\nEncoded bytes: {size}")?;
    if size == 32 {
        return writeln!(
            out,
            "Format: untyped 32 bytes (possible legacy raw key or Ed25519 public key)"
        );
    }
    let mut header = [0u8; 8];
    file.read_exact(&mut header[..size.min(8) as usize])?;
    if &header == FILE_MAGIC || &header == super::epoch::MAGIC {
        let epoch = &header == super::epoch::MAGIC;
        let start = if epoch { 36 } else { 32 };
        writeln!(
            out,
            "Container: {}\nRecord format: 0x03\nRecord overhead: {OVERHEAD} bytes",
            if epoch { "RSPSTR02" } else { "RSPAFS01" }
        )?;
        if size < start {
            return Err(invalid("incomplete stream header"));
        }
        writeln!(
            out,
            "Frame prefix: 4 bytes\nAuthenticated chunk header: 5 bytes"
        )?;
        let mut padded = 0;
        if epoch {
            file.seek(SeekFrom::Start(32))?;
            let mut field = [0; 4];
            file.read_exact(&mut field)?;
            let bucket = u32::from_be_bytes(field);
            if bucket != 0 && (!(256..=65_536).contains(&bucket) || !bucket.is_power_of_two()) {
                return Err(invalid("invalid public epoch bucket"));
            }
            padded = bucket as usize;
            writeln!(out, "Declared bucket: {bucket} bytes (0 selects unpadded)")?;
        }
        file.seek(SeekFrom::Start(start))?;
        let mut pos = start;
        let mut count = 0u64;
        let (mut min, mut max) = (usize::MAX, 0usize);
        while pos < size {
            let mut prefix = [0; 5];
            file.read_exact(&mut prefix)?;
            let len = u32::from_be_bytes(prefix[..4].try_into().unwrap()) as usize;
            if !(OVERHEAD + 5..=MAX_RECORD).contains(&len)
                || (padded != 0 && len != OVERHEAD + padded)
                || prefix[4] != 3
                || size - pos < len as u64 + 4
            {
                return Err(invalid("invalid public frame layout"));
            }
            count += 1;
            if !epoch && count > crate::SEALS_PER_KEY {
                return Err(invalid("record budget exceeded"));
            }
            min = min.min(len);
            max = max.max(len);
            pos += len as u64 + 4;
            file.seek(SeekFrom::Start(pos))?;
        }
        if count == 0 {
            return Err(invalid("stream has no frames"));
        }
        return writeln!(
            out,
            "Frames: {count}\nEncoded record sizes: {min}..{max} bytes"
        );
    }
    let kind = match &header {
        b"RSPKEY03" => "RSPKEY03 current-user DPAPI file key",
        b"RSPXID02" => "RSPXID02 protected recipient identity",
        b"RSPSIG02" => "RSPSIG02 protected signing identity",
        b"RSPXPW01" if size == 146 => "RSPXPW01 portable recipient identity",
        b"RSPSPW01" if size == 146 => "RSPSPW01 portable signing identity",
        b"RSPSPK01" if size == 40 => "RSPSPK01 Ed25519 public key",
        b"RSPKEY01" => "RSPKEY01 current-user DPAPI envelope",
        b"RSPKEY02" => "RSPKEY02 Argon2id envelope",
        b"RSPSLT01" => "RSPSLT01 recipient slots",
        b"RSPASK01" => {
            file.seek(SeekFrom::Start(32))?;
            let mut fields = [0; 9];
            file.read_exact(&mut fields)?;
            let length = u64::from_be_bytes(fields[1..].try_into().unwrap());
            if fields[0] > 1 || length > super::seek::MAX_LENGTH {
                return Err(invalid("invalid seekable header"));
            }
            let blocks = length.div_ceil(crate::MAX_PLAINTEXT as u64);
            let overhead =
                41 + OVERHEAD as u64 + blocks * (32 + OVERHEAD as u64) + u64::from(fields[0]) * 64;
            if size != overhead + length {
                return Err(invalid("inconsistent seekable file size"));
            }
            writeln!(
                out,
                "Record format: 0x03\nRecord overhead: {OVERHEAD} bytes\nBlock capacity: {} bytes\nBlocks: {blocks}\nDeclared payload bytes: {length}\nTotal overhead: {overhead} bytes",
                crate::MAX_PLAINTEXT
            )?;
            "RSPASK01 seekable archive"
        }
        b"RSPXID01" => "RSPXID01 protected recipient identity",
        b"RSPXPK01" => "RSPXPK01 recipient public key",
        b"RSPSIG01" => "RSPSIG01 protected signing key",
        _ if header[0] == 3 && (OVERHEAD as u64..=MAX_RECORD as u64).contains(&size) => {
            writeln!(
                out,
                "Record overhead: {OVERHEAD} bytes\nPayload bytes: {}",
                size - OVERHEAD as u64
            )?;
            "legacy Format 0x03 record"
        }
        _ => return Err(invalid("unrecognized format")),
    };
    writeln!(out, "Format: {kind}")
}
