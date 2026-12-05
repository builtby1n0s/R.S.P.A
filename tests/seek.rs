use rspa_record::file::{Recovery, Unlock, seek, slots};
use rspa_record::{MAX_PLAINTEXT, OVERHEAD};
use std::{env, fs, io, path::PathBuf, process};
#[path = "common/working_set.rs"]
mod working_set;

struct Files(PathBuf);

impl Files {
    fn new(case: &str) -> Self {
        for n in 0.. {
            let path = env::temp_dir().join(format!("rspa-seek-{}-{case}-{n}", process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create test directory: {e}"),
            }
        }
        unreachable!()
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        for entry in fs::read_dir(&self.0).unwrap() {
            fs::remove_file(entry.unwrap().path()).unwrap();
        }
        fs::remove_dir(&self.0).unwrap();
    }
}

#[test]
fn signed_random_access_and_verified_publication() {
    let t = Files::new("signed");
    let (input, file, recovery, secret, public, out) = (
        t.path("in"),
        t.path("file"),
        t.path("key"),
        t.path("sign"),
        t.path("trusted"),
        t.path("out"),
    );
    let clear: Vec<_> = (0..2 * MAX_PLAINTEXT + 9)
        .map(|i| (i % 251) as u8)
        .collect();
    fs::write(&input, &clear).unwrap();
    seek::generate_signing_pair(rspa_record::file::KeyPairPaths {
        public: &public,
        private: &secret,
    })
    .unwrap();
    assert!(fs::read(&secret).unwrap().starts_with(b"RSPSIG02"));
    seek::encrypt(&input, &file, &recovery, None, Some(&secret)).unwrap();
    seek::verify_signature(&file, &public).unwrap();
    seek::verify(&file, &recovery, None, Some(&public)).unwrap();
    assert!(seek::verify(&file, &recovery, None, None).is_err());
    let wrong = t.path("wrong");
    fs::write(&wrong, [0x11; 32]).unwrap();
    assert!(seek::verify_signature(&file, &wrong).is_err());
    assert!(seek::SeekReader::open(&file, &recovery, None, Some(&wrong)).is_err());
    // An unrelated recovery key does not open the signed, public-verifiable archive.
    assert!(seek::SeekReader::open(&file, &wrong, None, Some(&public)).is_err());
    {
        let mut r = seek::SeekReader::open(&file, &recovery, None, Some(&public)).unwrap();
        assert_eq!(r.len(), clear.len() as u64);
        assert_eq!(
            r.read_block(2).unwrap().as_bytes(),
            &clear[2 * MAX_PLAINTEXT..]
        );
        assert_eq!(r.read_block(0).unwrap().as_bytes(), &clear[..MAX_PLAINTEXT]);
        assert!(r.read_block(3).is_err());
        assert!(r.read_block(u64::MAX).is_err());
    }
    seek::extract(
        &file,
        &out,
        &recovery,
        None,
        Some(&public),
        MAX_PLAINTEXT as u64 - 11,
        40,
    )
    .unwrap();
    assert_eq!(
        fs::read(&out).unwrap(),
        clear[MAX_PLAINTEXT - 11..MAX_PLAINTEXT + 29]
    );
    fs::remove_file(&out).unwrap();

    let wire = fs::read(&file).unwrap();
    let bad = t.path("bad");
    let mut damaged = wire.clone();
    damaged[41 + MAX_PLAINTEXT + OVERHEAD + 29] ^= 1; // second block
    fs::write(&bad, &damaged).unwrap();
    let mut r = seek::SeekReader::open(&bad, &recovery, None, Some(&public)).unwrap();
    assert_eq!(r.read_block(0).unwrap().as_bytes(), &clear[..MAX_PLAINTEXT]);
    assert!(r.read_block(1).is_err());
    drop(r);
    assert!(seek::verify(&bad, &recovery, None, Some(&public)).is_err());
    assert!(seek::verify_signature(&bad, &public).is_err());
    assert!(
        seek::extract(
            &bad,
            &out,
            &recovery,
            None,
            Some(&public),
            0,
            clear.len() as u64
        )
        .is_err()
    );
    assert!(!out.exists());
    let mut reordered = wire.clone();
    let (head, tail) = reordered[41..].split_at_mut(MAX_PLAINTEXT + OVERHEAD);
    head.swap_with_slice(&mut tail[..MAX_PLAINTEXT + OVERHEAD]);
    fs::write(&bad, reordered).unwrap();
    assert!(seek::verify_signature(&bad, &public).is_err());
    assert!(seek::verify(&bad, &recovery, None, Some(&public)).is_err());

    let idx = 41 + clear.len() + 3 * OVERHEAD;
    for at in [
        0,
        8,
        32,
        33,
        40,
        idx,
        idx + 32,
        idx + 96,
        idx + 96 + 40,
        wire.len() - 1,
    ] {
        let mut changed = wire.clone();
        changed[at] ^= 1;
        fs::write(&bad, changed).unwrap();
        assert!(
            seek::SeekReader::open(&bad, &recovery, None, Some(&public)).is_err(),
            "offset {at}"
        );
        assert!(
            seek::verify_signature(&bad, &public).is_err(),
            "offset {at}"
        );
    }
    fs::write(&bad, &wire[..wire.len() - 1]).unwrap();
    assert!(seek::SeekReader::open(&bad, &recovery, None, Some(&public)).is_err());
    let mut extended = wire.clone();
    extended.push(0);
    fs::write(&bad, extended).unwrap();
    assert!(seek::verify_signature(&bad, &public).is_err());
    let mut downgraded = wire[..wire.len() - 64].to_vec();
    downgraded[32] = 0;
    fs::write(&bad, downgraded).unwrap();
    assert!(seek::SeekReader::open(&bad, &recovery, None, None).is_err());
    assert!(seek::verify_signature(&bad, &public).is_err());
}

#[test]
fn unsigned_keyed_index_and_range_limits() {
    let t = Files::new("unsigned");
    let (input, file, key, out) = (t.path("in"), t.path("file"), t.path("key"), t.path("out"));
    fs::write(&input, b"x").unwrap();
    assert_eq!(
        seek::encrypt_with_workers(&input, &file, &key, None, None, 4).unwrap(),
        1
    );
    assert!(seek::verify_signature(&file, &t.path("unused")).is_err());
    assert_eq!(seek::MAX_LENGTH, (1 << 36) - (1 << 16));
    for (start, size) in [(2, 0), (1, 1), (1, u64::MAX)] {
        assert!(seek::extract(&file, &out, &key, None, None, start, size).is_err());
        assert!(!out.exists());
    }
    seek::extract(&file, &out, &key, None, None, 1, 0).unwrap();
    assert!(fs::read(&out).unwrap().is_empty());
    fs::remove_file(&out).unwrap();
    let original = fs::read(&file).unwrap();
    for at in [8, 41 + 1 + OVERHEAD, original.len() - 1] {
        let mut wire = original.clone();
        wire[at] ^= 1;
        fs::write(&file, wire).unwrap();
        assert!(seek::extract(&file, &out, &key, None, None, 1, 0).is_err());
        assert!(!out.exists());
    }
    let mut too_large = original;
    too_large[33..41].copy_from_slice(&(seek::MAX_LENGTH + 1).to_be_bytes());
    fs::write(&file, too_large).unwrap();
    assert!(seek::SeekReader::open(&file, &key, None, None).is_err());
}

#[test]
fn empty_with_recipient_slot_still_authenticates_manifest() {
    let t = Files::new("empty");
    let (input, file, key, out) = (t.path("in"), t.path("file"), t.path("key"), t.path("out"));
    fs::write(&input, []).unwrap();
    let used = seek::encrypt_with_workers(
        &input,
        &file,
        &key,
        Recovery::Slots(vec![slots::Recipient::Dpapi]),
        None,
        4,
    )
    .unwrap();
    assert_eq!(used, 0);
    assert_eq!(fs::metadata(&file).unwrap().len(), 41 + OVERHEAD as u64);
    let credential = || Unlock::Slot {
        index: 0,
        credential: slots::Credential::Dpapi,
    };
    let mut r = seek::SeekReader::open(&file, &key, credential(), None).unwrap();
    assert!(r.is_empty());
    assert!(r.read_block(0).is_err());
    drop(r);
    seek::verify(&file, &key, credential(), None).unwrap();
    seek::extract(&file, &out, &key, credential(), None, 0, 0).unwrap();
    assert!(fs::read(&out).unwrap().is_empty());
}

fn decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn independent_signed_seekable_vector() {
    let t = Files::new("vector");
    let (file, key, public) = (t.path("archive"), t.path("raw"), t.path("public"));
    // Python reference_v2 scalar HChaCha + OpenSSL IETF AEAD, hashlib.sha256 and
    // cryptography Ed25519. Master 00..1f, file ID 00..17, signing seed 20..3f.
    fs::write(&key, (0..32).collect::<Vec<u8>>()).unwrap();
    fs::write(
        &public,
        decode("29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7"),
    )
    .unwrap();
    fs::write(&file, include_bytes!("vectors/signed-seek.bin")).unwrap();
    seek::verify_signature(&file, &public).unwrap();
    let mut reader = seek::SeekReader::open(&file, &key, Unlock::LegacyRaw, Some(&public)).unwrap();
    assert_eq!(reader.read_block(0).unwrap().as_bytes(), b"hello");
}

#[test]
fn parallel_signed_file_opens_out_of_order_and_rejects_reordered_blocks() {
    // Four simultaneous full-block locks exercise this process's working-set
    // quota. Other Cargo tests have independent allocation requirements.
    const CHILD: &str = "RSPA_PARALLEL_SEEK_TEST";
    if env::var_os(CHILD).is_none() {
        let status = process::Command::new(env::current_exe().unwrap())
            .args(["--exact", std::thread::current().name().unwrap()])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    working_set::provision();
    let t = Files::new("parallel");
    let (input, file, key, secret, public) = (
        t.path("input"),
        t.path("seek"),
        t.path("key"),
        t.path("sign"),
        t.path("public"),
    );
    let data: Vec<_> = (0..(MAX_PLAINTEXT * 17 + 19))
        .map(|i| (i % 251) as u8)
        .collect();
    fs::write(&input, &data).unwrap();
    seek::generate_signing_pair(rspa_record::file::KeyPairPaths {
        public: &public,
        private: &secret,
    })
    .unwrap();
    for limit in [0, 5, usize::MAX] {
        assert_eq!(
            seek::encrypt_with_workers(&input, &file, &key, None, Some(&secret), limit)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(!key.exists() && !file.exists());
    }
    assert_eq!(
        seek::encrypt_with_workers(&input, &file, &key, None, Some(&secret), 4).unwrap(),
        4
    );
    seek::verify_signature(&file, &public).unwrap();
    let mut r = seek::SeekReader::open(&file, &key, None, Some(&public)).unwrap();
    for i in (0..18).rev() {
        let start = i * MAX_PLAINTEXT;
        assert_eq!(
            r.read_block(i as u64).unwrap().as_bytes(),
            &data[start..(start + MAX_PLAINTEXT).min(data.len())]
        );
    }
    drop(r);
    let mut wire = fs::read(&file).unwrap();
    let width = MAX_PLAINTEXT + OVERHEAD;
    let (first, rest) = wire[41..].split_at_mut(width);
    first.swap_with_slice(&mut rest[width * 7..width * 8]);
    fs::write(&file, wire).unwrap();
    assert!(seek::verify(&file, &key, None, Some(&public)).is_err());
    assert!(seek::verify_signature(&file, &public).is_err());
}

#[test]
#[ignore = "release throughput measurement on local NTFS"]
fn measure_seek_worker_limits() {
    use std::time::Instant;
    let t = Files::new("rates");
    let (input, file, key) = (t.path("input"), t.path("seek"), t.path("key"));
    let data: Vec<_> = (0..32 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    fs::write(&input, &data).unwrap();
    for round in 0..6 {
        let order = if round % 2 == 0 { [1, 4] } else { [4, 1] };
        for workers in order {
            let start = Instant::now();
            let used =
                seek::encrypt_with_workers(&input, &file, &key, None, None, workers).unwrap();
            let elapsed = start.elapsed().as_secs_f64();
            seek::verify(&file, &key, None, None).unwrap();
            println!(
                "seek round={round} limit={workers} used={used} MiB/s={:.2}",
                32. / elapsed
            );
            fs::remove_file(&file).unwrap();
            fs::remove_file(&key).unwrap();
        }
    }
}
