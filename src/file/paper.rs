//! Checksummed paper keys and threshold shares. See docs/recovery-paper.md.
use super::{Recovery, Unlock, bounded_input, check_eof};
use crate::ffi::{self, Locked, RecoveryOrCiphertext};
use std::io::{self, Error, ErrorKind, Read, Write};
use std::path::Path;

pub const MAX_SHARES: usize = 16;
const MASTER: usize = 32;
const CHECK: usize = 16;
const SECRET: usize = MASTER + CHECK;
const SET: usize = 16;
const META: usize = 3 + SET; // version, threshold, count, random set ID
const ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M: u32 = 0x2bc830a3;

fn invalid() -> Error {
    Error::new(ErrorKind::InvalidData, "invalid paper recovery material")
}

fn locked(len: usize) -> io::Result<Locked> {
    Locked::zeroed(len).map_err(Error::other)
}

// Force every lookup to read all 32 alphabet entries in public index order.
fn letter(word: u8) -> u8 {
    let mut out = 0;
    for (i, &ch) in ALPHABET.iter().enumerate() {
        out |= ch & mask_eq(word, i as u8);
    }
    out
}

#[inline(always)]
fn mask_eq(a: u8, b: u8) -> u8 {
    std::hint::black_box(((u16::from(a ^ b).wrapping_sub(1)) >> 8) as u8)
}

fn word(ch: u8) -> (u8, u8) {
    let mut value = 0;
    let mut valid = 0;
    for (i, &letter) in ALPHABET.iter().enumerate() {
        let matches = mask_eq(ch, letter) | mask_eq(ch, letter.to_ascii_uppercase());
        value |= (i as u8) & matches;
        valid |= matches;
    }
    (value, valid)
}

fn step(state: u32, word: u8) -> u32 {
    const G: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let top = state >> 25;
    let mut next = ((state & 0x1ff_ffff) << 5) ^ u32::from(word);
    for (i, g) in G.into_iter().enumerate() {
        next ^= g & std::hint::black_box(0u32.wrapping_sub((top >> i) & 1));
    }
    next
}

fn start(hrp: &[u8]) -> u32 {
    let mut state = 1;
    for byte in hrp {
        state = step(state, byte >> 5);
    }
    state = step(state, 0);
    for byte in hrp {
        state = step(state, byte & 31);
    }
    state
}

fn encode(hrp: &[u8], data: &[u8]) -> io::Result<Locked> {
    let words = (data.len() * 8).div_ceil(5);
    let size = hrp.len() + 1 + words + 6;
    if size > 90 {
        return Err(invalid());
    }
    let mut out = locked(size)?;
    out[..hrp.len()].copy_from_slice(hrp);
    out[hrp.len()] = b'1';
    let mut at = hrp.len() + 1;
    let mut state = start(hrp);
    let mut acc = 0u16;
    let mut bits = 0;
    for &byte in data {
        acc = (acc << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let w = ((acc >> bits) & 31) as u8;
            state = step(state, w);
            out[at] = letter(w);
            at += 1;
        }
    }
    if bits > 0 {
        let w = ((acc << (5 - bits)) & 31) as u8;
        state = step(state, w);
        out[at] = letter(w);
        at += 1;
    }
    for _ in 0..6 {
        state = step(state, 0);
    }
    let checksum = state ^ BECH32M;
    for i in 0..6 {
        out[at + i] = letter(((checksum >> (5 * (5 - i))) & 31) as u8);
    }
    Ok(out)
}

fn decode(hrp: &[u8], line: &[u8], size: usize) -> io::Result<Locked> {
    let words = (size * 8).div_ceil(5);
    if line.len() != hrp.len() + 1 + words + 6
        || line.len() > 90
        || !line[..hrp.len()].eq_ignore_ascii_case(hrp)
        || line[hrp.len()] != b'1'
    {
        return Err(invalid());
    }
    let mut out = locked(size)?;
    let mut state = start(hrp);
    let mut acc = 0u16;
    let mut bits = 0;
    let mut at = 0;
    let mut valid = u8::MAX;
    let upper = line[0].is_ascii_uppercase();
    for (i, b) in line[hrp.len() + 1..].iter().enumerate() {
        let (w, accepted) = word(*b);
        let same_case = !(b.is_ascii_alphabetic() & (b.is_ascii_uppercase() ^ upper));
        valid &= accepted & 0u8.wrapping_sub(same_case as u8);
        state = step(state, w);
        if i < words {
            acc = (acc << 5) | u16::from(w);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out[at] = (acc >> bits) as u8;
                at += 1;
            }
        }
    }
    if valid != u8::MAX
        || (line[..hrp.len()]
            .iter()
            .any(|b| b.is_ascii_uppercase() != upper && b.is_ascii_alphabetic()))
        || state != BECH32M
        || acc & ((1 << bits) - 1) != 0
    {
        return Err(invalid());
    }
    Ok(out)
}

fn read_text(path: &Path, lines: usize) -> io::Result<Locked> {
    let (mut f, n) = bounded_input(path, lines * 92)?;
    let mut buf = locked(n)?;
    f.read_exact(&mut buf)?;
    check_eof(&mut f)?;
    Ok(buf)
}

fn strip_eol(text: &[u8]) -> &[u8] {
    text.strip_suffix(b"\r\n")
        .or_else(|| text.strip_suffix(b"\n"))
        .unwrap_or(text)
}

fn publish_key(path: &Path, master: &[u8], recovery: Recovery) -> io::Result<()> {
    let envelope = recovery.wrap(master.try_into().map_err(|_| invalid())?)?;
    let mut file = RecoveryOrCiphertext::create(path, true)?;
    file.write_all(&envelope)?;
    file.sync_all()?;
    file.publish()
}

/// Write the entire file master as a new, private, single-line paper backup.
pub fn export(key: &Path, paper: &Path, unlock: impl Into<Unlock>) -> io::Result<()> {
    let master = unlock.into().exportable_master(key)?;
    let mut bytes = locked(1 + MASTER)?;
    bytes[0] = 1;
    bytes[1..].copy_from_slice(&master);
    let code = encode(b"rspk", &bytes)?;
    let mut file = RecoveryOrCiphertext::create(paper, true)?;
    file.write_all(&code)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    file.publish()
}

/// Import a checksummed paper master into a new protected recovery envelope.
pub fn import(paper: &Path, new_key: &Path, recovery: impl Into<Recovery>) -> io::Result<()> {
    let text = read_text(paper, 1)?;
    let line = strip_eol(&text);
    let bytes = decode(b"rspk", line, 1 + MASTER)?;
    if bytes[0] != 1 {
        return Err(invalid());
    }
    publish_key(new_key, &bytes[1..], recovery.into())
}

// Eight fixed rounds in GF(2^8), with reduction by x^8+x^4+x^3+x+1.
fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    for _ in 0..8 {
        product ^= a & std::hint::black_box(0u8.wrapping_sub(b & 1));
        a = (a << 1) ^ (0x1b & std::hint::black_box(0u8.wrapping_sub(a >> 7)));
        b >>= 1;
    }
    product
}

fn inverse(x: u8) -> u8 {
    debug_assert_ne!(x, 0);
    // x^254. x is a public nonzero difference between share indices.
    let mut y = 1;
    for bit in (0..8).rev() {
        y = mul(y, y);
        if 254 & (1 << bit) != 0 {
            y = mul(y, x);
        }
    }
    y
}

fn check(master: &[u8], meta: &[u8; META]) -> io::Result<Locked> {
    // Bind the entire public set header to the master. The 128-bit check is
    // itself shared; a holder below threshold receives no master verifier.
    let key = ffi::derive_key(master.try_into().map_err(|_| invalid())?, b"RSPSHR01", 0)
        .map_err(Error::other)?;
    let mut check = locked(CHECK)?;
    ffi::keyed_hash16(&key, meta, (&mut check[..]).try_into().unwrap()).map_err(Error::other)?;
    Ok(check)
}

fn write_share(
    file: &mut RecoveryOrCiphertext,
    meta: &[u8; META],
    x: u8,
    y: &[u8],
) -> io::Result<()> {
    let mut a = locked(META + 1 + CHECK)?;
    a[..META].copy_from_slice(meta);
    a[META] = x;
    a[META + 1..].copy_from_slice(&y[MASTER..]);
    let mut b = locked(SET + 1 + MASTER)?;
    b[..SET].copy_from_slice(&meta[3..]);
    b[SET] = x;
    b[SET + 1..].copy_from_slice(&y[..MASTER]);
    for line in [encode(b"rsph", &a)?, encode(b"rsps", &b)?] {
        file.write_all(&line)?;
        file.write_all(b"\n")?;
    }
    file.sync_all()
}

/// Write one private, printable share to each new path. The first threshold
/// distinct shares from this set suffice to reconstruct the same file master.
pub fn split<P: AsRef<Path>>(
    key: &Path,
    threshold: u8,
    outputs: &[P],
    unlock: impl Into<Unlock>,
) -> io::Result<()> {
    let k = usize::from(threshold);
    if k < 2 || !(k..=MAX_SHARES).contains(&outputs.len()) {
        return Err(invalid());
    }
    let master = unlock.into().exportable_master(key)?;
    let mut meta = [0u8; META];
    meta[..3].copy_from_slice(&[1, threshold, outputs.len() as u8]);
    ffi::random_fill(&mut meta[3..]);
    let mut coeff = locked(k * SECRET)?;
    coeff[..MASTER].copy_from_slice(&master);
    coeff[MASTER..SECRET].copy_from_slice(&check(&master, &meta)?);
    ffi::random_fill(&mut coeff[SECRET..]);
    let mut files = Vec::with_capacity(outputs.len());
    for (i, path) in outputs.iter().enumerate() {
        let x = (i + 1) as u8;
        let mut y = locked(SECRET)?;
        for row in coeff.chunks_exact(SECRET).rev() {
            for (v, &c) in y.iter_mut().zip(row) {
                *v = mul(*v, x) ^ c;
            }
        }
        let mut file = RecoveryOrCiphertext::create(path.as_ref(), true)?;
        write_share(&mut file, &meta, x, &y)?;
        files.push(file);
    }
    for (i, file) in files.iter().enumerate() {
        if let Err(error) = file.publish() {
            let mut cleanup = Ok(());
            for published in &files[..i] {
                if let Err(e) = published.discard() {
                    cleanup = Err(e);
                }
            }
            return match cleanup {
                Ok(()) => Err(error),
                Err(e) => Err(Error::other(format!(
                    "share publication failed ({error}) and cleanup failed ({e})"
                ))),
            };
        }
    }
    Ok(())
}

struct Share {
    meta: [u8; META],
    x: u8,
    value: Locked,
}

impl Share {
    fn read(path: &Path) -> io::Result<Self> {
        let text = read_text(path, 2)?;
        let mut lines = strip_eol(&text).split(|&b| b == b'\n');
        let head = lines.next().ok_or_else(invalid)?;
        let a = decode(
            b"rsph",
            head.strip_suffix(b"\r").unwrap_or(head),
            META + 1 + CHECK,
        )?;
        let b = decode(b"rsps", lines.next().ok_or_else(invalid)?, SET + 1 + MASTER)?;
        let meta: [u8; META] = a[..META].try_into().unwrap();
        let x = a[META];
        if lines.next().is_some()
            || meta[0] != 1
            || meta[1] < 2
            || meta[2] < meta[1]
            || usize::from(meta[2]) > MAX_SHARES
            || x == 0
            || x > meta[2]
            || a[3..=META] != b[..=SET]
        {
            return Err(invalid());
        }
        let mut value = locked(SECRET)?;
        value[..MASTER].copy_from_slice(&b[SET + 1..]);
        value[MASTER..].copy_from_slice(&a[META + 1..]);
        Ok(Self { meta, x, value })
    }
}

// Evaluate the polynomial through the validated, distinct shares at target.
fn interpolate(shares: &[Share], target: u8) -> io::Result<Locked> {
    let mut result = locked(SECRET)?;
    for share in shares {
        let mut numerator = 1;
        let mut denominator = 1;
        for other in shares {
            if other.x != share.x {
                numerator = mul(numerator, target ^ other.x);
                denominator = mul(denominator, share.x ^ other.x);
            }
        }
        let weight = mul(numerator, inverse(denominator));
        for (b, &y) in result.iter_mut().zip(share.value.iter()) {
            *b ^= mul(y, weight);
        }
    }
    Ok(result)
}

/// Validate distinct shares from one set, reconstruct the file master, and
/// publish its new protected envelope only after validating the shared check.
pub fn recover<P: AsRef<Path>>(
    inputs: &[P],
    new_key: &Path,
    recovery: impl Into<Recovery>,
) -> io::Result<()> {
    if !(2..=MAX_SHARES).contains(&inputs.len()) {
        return Err(invalid());
    }
    let mut shares = Vec::with_capacity(inputs.len());
    let mut seen = [false; MAX_SHARES + 1];
    for path in inputs {
        let share = Share::read(path.as_ref())?;
        if seen[usize::from(share.x)]
            || shares.first().is_some_and(|s: &Share| s.meta != share.meta)
        {
            return Err(invalid());
        }
        seen[usize::from(share.x)] = true;
        shares.push(share);
    }
    let meta = shares[0].meta;
    let k = usize::from(meta[1]);
    if shares.len() < k {
        return Err(invalid());
    }
    let (basis, extra) = shares.split_at(k);
    let bytes = interpolate(basis, 0)?;
    let mut valid = ffi::equal_secret(&check(&bytes[..MASTER], &meta)?, &bytes[MASTER..]);
    for share in extra {
        valid &= ffi::equal_secret(&interpolate(basis, share.x)?, &share.value);
    }
    if !valid {
        return Err(invalid());
    }
    publish_key(new_key, &bytes[..MASTER], recovery.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bech32m_and_field_known_answers() {
        assert_eq!(&*encode(b"a", b"").unwrap(), b"a1lqfn3a");
        assert!(decode(b"a", b"A1LQFN3A", 0).is_ok());
        assert!(decode(b"a", b"A12UEL5L", 0).is_err()); // older Bech32 constant
        assert_eq!(mul(0x57, 0x83), 0xc1);
        for x in 1..=255 {
            assert_eq!(mul(x, inverse(x)), 1);
        }
        let bytes: Vec<u8> = (0..33).collect();
        let code = encode(b"rspk", &bytes).unwrap();
        for i in 0..code.len() {
            let mut bad = code.to_vec();
            bad[i] = if bad[i] == b'q' { b'p' } else { b'q' };
            assert!(decode(b"rspk", &bad, bytes.len()).is_err());
        }
        // Recompute a valid checksum around nonzero low padding bits.
        let mut bad = code.to_vec();
        let last = bad.len() - 7;
        let pos = ALPHABET.iter().position(|b| *b == bad[last]).unwrap();
        bad[last] = ALPHABET[pos | 1];
        let mut state = start(b"rspk");
        for b in &bad[5..=last] {
            state = step(state, ALPHABET.iter().position(|w| w == b).unwrap() as u8);
        }
        for _ in 0..6 {
            state = step(state, 0);
        }
        let sum = state ^ BECH32M;
        for i in 0..6 {
            bad[last + 1 + i] = ALPHABET[((sum >> (25 - 5 * i)) & 31) as usize];
        }
        assert!(decode(b"rspk", &bad, bytes.len()).is_err());
    }
}
