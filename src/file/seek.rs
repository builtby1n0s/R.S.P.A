//! Seekable RSPASK01 files. Each block has an independent authenticated record.
//! A bounded digest index commits to block contents and order.
use super::{
    Recovery, Unlock, bounded_input, check_eof, load_opener, map_open_error, open_input,
    publish_after_key,
};
use crate::ffi::{PendingPlaintext, RecoveryOrCiphertext, sign};
use crate::{MAX_PLAINTEXT, OVERHEAD, Opener, Plaintext, SEALS_PER_KEY, Sealer, ffi};
use std::fs::File;
use std::io::{self, Error, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;

mod workers;

const MAGIC: &[u8; 8] = b"RSPASK01";
#[cfg(feature = "dpapi")]
const SIGN_KEY_MAGIC: &[u8; 8] = b"RSPSIG01";
const BLOCK: &[u8] = b"rspa/seek/block/v1";
const INDEX: &[u8] = b"rspa/seek/index/v1";
const SIGNATURE: &[u8] = b"rspa/seek/ed25519/v1";
const HEADER: usize = 41;
/// One seal is reserved for the index authenticator.
pub const MAX_LENGTH: u64 = (SEALS_PER_KEY - 1) * MAX_PLAINTEXT as u64;

fn invalid() -> Error {
    Error::new(ErrorKind::InvalidData, "invalid seekable backup")
}

struct Layout {
    header: [u8; HEADER],
    size: u64,
    count: u64,
}

impl Layout {
    fn create(size: u64, signed: bool) -> io::Result<Self> {
        let mut header = [0u8; HEADER];
        header[..8].copy_from_slice(MAGIC);
        header[8..32].copy_from_slice(&ffi::random_nonce());
        header[32] = u8::from(signed);
        header[33..].copy_from_slice(&size.to_be_bytes());
        Self::parse(header)
    }

    fn parse(header: [u8; HEADER]) -> io::Result<Self> {
        let size = u64::from_be_bytes(header[33..].try_into().unwrap());
        if &header[..8] != MAGIC || header[32] > 1 || size > MAX_LENGTH {
            return Err(invalid());
        }
        Ok(Self {
            header,
            size,
            count: size.div_ceil(MAX_PLAINTEXT as u64),
        })
    }

    fn index_offset(&self) -> u64 {
        HEADER as u64 + self.size + self.count * OVERHEAD as u64
    }

    fn file_size(&self) -> u64 {
        self.index_offset() + self.count * 32 + OVERHEAD as u64 + u64::from(self.header[32]) * 64
    }

    fn block_size(&self, index: u64) -> io::Result<usize> {
        if index >= self.count {
            return Err(Error::new(ErrorKind::InvalidInput, "block outside file"));
        }
        Ok((self.size - index * MAX_PLAINTEXT as u64).min(MAX_PLAINTEXT as u64) as usize)
    }

    fn block_aad(&self, index: u64) -> Vec<u8> {
        [BLOCK, &self.header, &index.to_be_bytes()].concat()
    }
}

// The size and count are bounded before all offset arithmetic or allocation.
fn digest_table(count: u64) -> io::Result<Vec<u8>> {
    let size = (count * 32) as usize;
    let mut table = Vec::new();
    table.try_reserve_exact(size).map_err(Error::other)?;
    Ok(table)
}

fn bounded_bytes(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    let (mut file, n) = bounded_input(path, max)?;
    let mut bytes = vec![0; n];
    file.read_exact(&mut bytes)?;
    check_eof(&mut file)?;
    Ok(bytes)
}

#[cfg(feature = "dpapi")]
pub(super) fn signing_key(master: &[u8; 32]) -> io::Result<sign::SigningKey> {
    let seed = ffi::derive_key(master, b"RSPSIG01", 1).map_err(Error::other)?;
    sign::SigningKey::from_seed(seed.as_key())
}

/// Compatibility wrapper for callers using positional paths.
#[deprecated(note = "use generate_signing_pair with named KeyPairPaths")]
#[cfg(feature = "dpapi")]
pub fn generate_signing_key(secret_path: &Path, public_path: &Path) -> io::Result<()> {
    generate_signing_pair(super::KeyPairPaths {
        public: public_path,
        private: secret_path,
    })
}

#[cfg(feature = "dpapi")]
pub fn generate_signing_pair(paths: super::KeyPairPaths<'_>) -> io::Result<()> {
    let (secret_path, public_path) = (paths.private, paths.public);
    let master = ffi::generate_master().map_err(Error::other)?;
    let key = signing_key(master.as_key())?;
    let envelope = ffi::dpapi::wrap_for(master.as_key(), b"RSPSIG02")?;
    let mut sk_file = RecoveryOrCiphertext::create(secret_path, true)?;
    let mut pk_file = RecoveryOrCiphertext::create(public_path, false)?;
    sk_file.write_all(&envelope)?;
    sk_file.sync_all()?;
    pk_file.write_all(b"RSPSPK01")?;
    pk_file.write_all(&key.public)?;
    pk_file.sync_all()?;
    publish_after_key(&sk_file, || pk_file.publish())?;
    pk_file.sync_all()
}

#[cfg(feature = "dpapi")]
fn load_signing_key(path: &Path) -> io::Result<sign::SigningKey> {
    let blob = bounded_bytes(path, SIGN_KEY_MAGIC.len() + ffi::dpapi::MAX_FILE)?;
    let master = ffi::dpapi::identity(&blob, b"RSPSIG02", SIGN_KEY_MAGIC)?;
    signing_key(master.as_slice().try_into().map_err(|_| invalid())?)
}

#[cfg(not(feature = "dpapi"))]
fn load_signing_key(_: &Path) -> io::Result<sign::SigningKey> {
    Err(super::dpapi_disabled())
}

/// Seal a new file with an authenticated index. Supply a signing key path to sign the index.
pub fn encrypt(
    input: &Path,
    output: &Path,
    recovery_path: &Path,
    recovery: impl Into<Recovery>,
    signing_secret: Option<&Path>,
) -> io::Result<()> {
    let limit = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(workers::MAX);
    encrypt_with_workers(
        input,
        output,
        recovery_path,
        recovery,
        signing_secret,
        limit,
    )
    .map(|_| ())
}

/// Set an upper limit of 1 through 4 encryption workers. One selects the
/// sequential writer. Returns the actual parallelism, including one for the
/// sequential writer or zero for an empty file.
pub fn encrypt_with_workers(
    input: &Path,
    output: &Path,
    recovery_path: &Path,
    recovery: impl Into<Recovery>,
    signing_secret: Option<&Path>,
    worker_limit: usize,
) -> io::Result<usize> {
    if !(1..=workers::MAX).contains(&worker_limit) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "worker limit must be 1 through 4",
        ));
    }
    let (mut source, size) = open_input(input)?;
    if size > MAX_LENGTH {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "file exceeds seekable profile limit",
        ));
    }
    let signer = signing_secret.map(load_signing_key).transpose()?;
    let master = ffi::generate_master().map_err(Error::other)?;
    let layout = Layout::create(size, signer.is_some())?;
    let mut sealer = Sealer::from_fresh_master(&master).map_err(Error::other)?;
    let envelope = recovery.into().wrap(master.as_key())?;
    drop(master);
    let mut output = RecoveryOrCiphertext::create(output, false)?;
    let mut recovery = RecoveryOrCiphertext::create(recovery_path, true)?;
    output.write_all(&layout.header)?;
    let mut digests = digest_table(layout.count)?;
    let used = workers::write_blocks(
        &layout,
        &mut sealer,
        &mut source,
        &mut output,
        &mut digests,
        worker_limit,
    )?;
    check_eof(&mut source)?;
    let root = sign::digest(&digests)?;
    let seal = sealer
        .seal(&[INDEX, &layout.header, &root].concat(), &[])
        .map_err(Error::other)?;
    output.write_all(&digests)?;
    output.write_all(seal.as_bytes())?;
    if let Some(signer) = signer {
        let transcript = [SIGNATURE, &layout.header, &root, seal.as_bytes()].concat();
        output.write_all(&signer.sign(&transcript)?)?;
    }
    output.sync_all()?;
    recovery.write_all(&envelope)?;
    recovery.sync_all()?;
    publish_after_key(&recovery, || output.publish())?;
    output.sync_all()?;
    Ok(used)
}

struct Archive {
    source: File,
    layout: Layout,
    digests: Vec<u8>,
    root: [u8; 32],
    seal: [u8; OVERHEAD],
}

impl Archive {
    fn open(input: &Path, trusted_signer: Option<&Path>) -> io::Result<Self> {
        let (mut source, size) = open_input(input)?;
        let mut header = [0; HEADER];
        source.read_exact(&mut header)?;
        let layout = Layout::parse(header)?;
        if size != layout.file_size() || (layout.header[32] == 1) != trusted_signer.is_some() {
            return Err(invalid());
        }
        source.seek(SeekFrom::Start(layout.index_offset()))?;
        let mut digests = digest_table(layout.count)?;
        digests.resize(layout.count as usize * 32, 0);
        source.read_exact(&mut digests)?;
        let root = sign::digest(&digests)?;
        let mut seal = [0; OVERHEAD];
        source.read_exact(&mut seal)?;
        if seal[0] != 3 {
            return Err(invalid());
        }
        if let Some(path) = trusted_signer {
            let bytes = bounded_bytes(path, 40)?;
            let public: [u8; 32] = match bytes.len() {
                32 => bytes.as_slice(),
                40 => bytes.strip_prefix(b"RSPSPK01").ok_or_else(invalid)?,
                _ => return Err(invalid()),
            }
            .try_into()
            .map_err(|_| invalid())?;
            let mut signature = [0; 64];
            source.read_exact(&mut signature)?;
            sign::verify(
                &public,
                &[SIGNATURE, &header, &root, &seal].concat(),
                &signature,
            )?;
        }
        check_eof(&mut source)?;
        Ok(Self {
            source,
            layout,
            digests,
            root,
            seal,
        })
    }

    fn wire(&mut self, index: u64) -> io::Result<Vec<u8>> {
        let used = self.layout.block_size(index)?;
        let offset = HEADER as u64 + index * (MAX_PLAINTEXT + OVERHEAD) as u64;
        self.source.seek(SeekFrom::Start(offset))?;
        let mut record = vec![0; used + OVERHEAD];
        self.source.read_exact(&mut record)?;
        let start = index as usize * 32;
        if record[0] != 3 || sign::digest(&record)? != self.digests[start..start + 32] {
            return Err(invalid());
        }
        Ok(record)
    }
}

/// Holds one open disk handle and an authenticated index for repeated seeks.
pub struct SeekReader {
    archive: Archive,
    opener: Opener,
}

impl SeekReader {
    /// Signed backups require a trusted public key obtained independently.
    pub fn open(
        input: &Path,
        recovery_path: &Path,
        credential: impl Into<Unlock>,
        signer_public: Option<&Path>,
    ) -> io::Result<Self> {
        let opener = load_opener(recovery_path, credential)?;
        let archive = Archive::open(input, signer_public)?;
        let aad = [INDEX, &archive.layout.header, &archive.root].concat();
        opener
            .open_record(&aad, &archive.seal, &mut [])
            .map_err(map_open_error)?;
        Ok(Self { archive, opener })
    }

    pub fn len(&self) -> u64 {
        self.archive.layout.size
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Authenticate and open just one 65,536-byte block (the last may be shorter).
    pub fn read_block(&mut self, index: u64) -> io::Result<Plaintext> {
        let record = self.archive.wire(index)?;
        self.opener
            .open(&self.archive.layout.block_aad(index), &record)
            .map_err(map_open_error)
    }
}

/// Authenticate the entire index and all records with the recovery key.
pub fn verify(
    input: &Path,
    recovery_path: &Path,
    credential: impl Into<Unlock>,
    signer_public: Option<&Path>,
) -> io::Result<()> {
    let mut reader = SeekReader::open(input, recovery_path, credential, signer_public)?;
    for i in 0..reader.archive.layout.count {
        reader.read_block(i)?;
    }
    Ok(())
}

/// Publicly verify the signed index and every ciphertext digest, without unlocking plaintext.
pub fn verify_signature(input: &Path, signer_public: &Path) -> io::Result<()> {
    let mut archive = Archive::open(input, Some(signer_public))?;
    for i in 0..archive.layout.count {
        archive.wire(i)?;
    }
    Ok(())
}

pub(super) struct VerifiedRange(PendingPlaintext);
impl VerifiedRange {
    pub(super) fn into_stage(self) -> PendingPlaintext {
        self.0
    }
}

/// Publish only a complete authenticated range. Unselected blocks need not be read.
pub fn extract(
    input: &Path,
    output: &Path,
    recovery_path: &Path,
    credential: impl Into<Unlock>,
    signer_public: Option<&Path>,
    offset: u64,
    length: u64,
) -> io::Result<()> {
    let mut reader = SeekReader::open(input, recovery_path, credential, signer_public)?;
    let end = offset
        .checked_add(length)
        .filter(|&e| e <= reader.len())
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "range outside file"))?;
    let mut stage = PendingPlaintext::create(output)?;
    if length > 0 {
        for i in offset / MAX_PLAINTEXT as u64..end.div_ceil(MAX_PLAINTEXT as u64) {
            let block = reader.read_block(i)?;
            let base = i * MAX_PLAINTEXT as u64;
            let from = offset.saturating_sub(base) as usize;
            let to = (end - base).min(block.as_bytes().len() as u64) as usize;
            stage.write_all(&block.as_bytes()[from..to])?;
        }
    }
    ffi::publish(super::SyncedPlaintext::from_range(VerifiedRange(stage))?)
}
