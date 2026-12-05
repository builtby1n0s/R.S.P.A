use super::*;
use crate::{Budget, Opener, SEALS_PER_KEY};
#[path = "../../tests/common/mod.rs"]
mod common;
use common::{bad_inner, fixture, hex, master};
#[cfg(feature = "password")]
#[path = "../../tests/common/v2.rs"]
mod v2;
#[path = "../../tests/common/working_set.rs"]
mod working_set;
mod workspace;
mod wycheproof;

#[cfg(feature = "password")]
#[test]
fn production_writers_match_all_public_v2_vector_bytes() {
    use crate::{
        Sealer,
        stream::{Direction, Padding, StreamSender},
    };
    let mut secret = Locked::zeroed(32).unwrap();
    secret.copy_from_slice(&v2::bytes("master"));
    let master = Secret(secret.freeze().unwrap());
    let id: Vec<u8> = (0..24).collect();
    let salt: Vec<u8> = (0..16).collect();
    let draws = [vec![3; 24], id, vec![1; 24], vec![2; 24], salt, vec![4; 24]];
    FIXTURE_DRAWS.with_borrow_mut(|q| *q = Some(draws.into()));
    let plain = v2::bytes("plaintext");
    let legacy = Sealer::from_fresh_master(&master)
        .unwrap()
        .seal(b"rspa/file/v1", &plain)
        .unwrap();
    assert_eq!(legacy.as_bytes(), v2::bytes("v1_nonce04"));
    let mut sealer = Sealer::from_fresh_master(&master).unwrap();
    let mut stream = StreamSender::new(
        &mut sealer,
        Direction::InitiatorToResponder,
        b"rspa/file/v2",
    )
    .unwrap();
    let mut container = b"RSPAFS01".to_vec();
    container.extend_from_slice(&stream.id());
    for chunk in [
        stream.chunk(&plain[..6], Padding::None).unwrap(),
        stream.finish(&plain[6..], Padding::None).unwrap(),
    ] {
        container.extend_from_slice(&(chunk.as_bytes().len() as u32).to_be_bytes());
        container.extend_from_slice(chunk.as_bytes());
    }
    assert_eq!(container, v2::bytes("v2_nonce04"));
    let pass = portable::Passphrase::read(v2::bytes("passphrase").as_slice()).unwrap();
    assert_eq!(
        portable::wrap(master.as_key(), &pass).unwrap(),
        v2::bytes("key02_256m")
    );
    assert!(FIXTURE_DRAWS.take().unwrap().is_empty());
}

#[cfg(feature = "dpapi")]
#[test]
fn file_streams_keep_a_constant_peak_of_registered_guarded_allocations() {
    use crate::{file, stream::MAX_CHUNK};
    use std::fs;

    if !run_in_own_test_process() {
        return;
    }
    initialize().unwrap();
    fn measure(f: impl FnOnce() -> std::io::Result<()>) -> usize {
        WER_SLOTS.set(Some((0, 0)));
        f().unwrap();
        let (live, peak) = WER_SLOTS.take().unwrap();
        assert_eq!(live, 0);
        assert!(peak > 0);
        peak
    }

    let dir = std::env::temp_dir().join(format!(
        "rspa-wer-{}-{:x?}",
        std::process::id(),
        random_nonce()
    ));
    fs::create_dir(&dir).unwrap();
    let input = dir.join("input");
    let mut measurements = Vec::new();
    for n in [2, 20] {
        let wire = dir.join(format!("cipher-{n}"));
        let key = dir.join(format!("key-{n}"));
        let output = dir.join(format!("restored-{n}"));
        fs::write(&input, vec![0x5a; MAX_CHUNK * n]).unwrap();
        measurements.push([
            measure(|| file::encrypt(&input, &wire, &key)),
            measure(|| file::verify(&wire, &key)),
            measure(|| file::decrypt(&wire, &output, &key)),
        ]);
        for path in [wire, key, output] {
            fs::remove_file(path).unwrap();
        }
    }
    fs::remove_file(input).unwrap();
    fs::remove_dir(dir).unwrap();
    assert_eq!(measurements[0], measurements[1]);
}

#[test]
fn hedged_nonce_binds_slot_and_both_inputs_even_with_repeated_randomness() {
    initialize().unwrap();
    let key = subkey(&master(), 3).unwrap();
    let random = [0; 24];
    let reference = seal_nonce(&key, 19, &random, b"ctx", b"hello").unwrap();
    // Independent Python hashlib.blake2b KDF and 24-byte nonce transcript.
    assert_eq!(
        reference.as_slice(),
        hex("cf55bc320edaa394f88fb8ded04e271ab294e17ce2e725a4")
    );
    for n in [
        seal_nonce(&key, 20, &random, b"ctx", b"hello"),
        seal_nonce(&key, 19, &random, b"ctxh", b"ello"),
        seal_nonce(&key, 19, &random, b"ctx", b"Hello"),
        seal_nonce(&key, 19, &[1; 24], b"ctx", b"hello"),
        seal_nonce(&subkey(&[9; 32], 3).unwrap(), 19, &random, b"ctx", b"hello"),
    ] {
        assert_ne!(n.unwrap(), reference);
    }
}

#[cfg(feature = "dpapi")]
#[test]
fn dpapi_envelopes_restore_exact_keys_and_reject_corruption() {
    initialize().unwrap();
    let key = master();
    let mut envelope = dpapi::wrap(&key).unwrap();
    assert_eq!(dpapi::unwrap(&envelope).unwrap().as_slice(), key.as_slice());
    assert_ne!(dpapi::wrap(&key).unwrap(), envelope);
    let last = envelope.len() - 1;
    envelope[last] ^= 1;
    assert!(dpapi::unwrap(&envelope).is_err());
    assert!(dpapi::unwrap(dpapi::MAGIC).is_err());
    envelope[0] = 0;
    assert!(dpapi::unwrap(&envelope).is_err());
}

#[cfg(feature = "dpapi")]
#[test]
fn dpapi_recovery_rejects_every_truncated_prefix_and_changed_header() {
    let key = master();
    let envelope = dpapi::wrap(&key).unwrap();
    assert_eq!(dpapi::unwrap(&envelope).unwrap().as_slice(), key);
    for end in 0..envelope.len() {
        assert!(dpapi::unwrap(&envelope[..end]).is_err(), "prefix {end}");
    }
    for pos in 0..8 {
        let mut other = envelope.clone();
        other[pos] ^= 0x80;
        assert!(dpapi::unwrap(&other).is_err());
    }
    assert!(dpapi::unwrap(&vec![0; dpapi::MAX_FILE + 1]).is_err());
}

#[test]
fn sealing_with_the_fixture_nonce_matches_all_78_bytes() {
    let opener = Opener::from_key(&master()).unwrap();
    let nonce = std::array::from_fn(|i| i as u8);
    let record = seal(&opener.keys, &nonce, b"ctx", b"hello").unwrap();
    assert_eq!(record.as_bytes(), fixture());
}

#[test]
fn independent_record_vector_with_257_bytes_of_aad() {
    // RustCrypto chacha20poly1305 0.10.1 supplied the combined ciphertext.
    // Python hashlib.blake2b and hmac.digest supplied the KDF and outer tag.
    let master = std::array::from_fn(|i| 31 - i as u8);
    let nonce = std::array::from_fn(|i| 128 + i as u8);
    let aad: Vec<_> = (0..=256).map(|i| i as u8).collect();
    let message = b"\0\xff\x80\0spark";
    let expected = hex(concat!(
        "03",
        "808182838485868788898a8b8c8d8e8f9091929394959697",
        "d3148a4745a5c47aafc5005867049671db4f46e8cebef4a0d5",
        "b95a22a6cda4087054d66eb6db4258824fe5347e4e55b915aba4ba1904555747"
    ));
    let opener = Opener::from_key(&master).unwrap();
    assert_eq!(
        seal(&opener.keys, &nonce, &aad, message)
            .unwrap()
            .as_bytes(),
        expected
    );
    assert_eq!(opener.open(&aad, &expected).unwrap().as_bytes(), message);
}

#[test]
fn kdf_matches_independent_blake2b_vectors() {
    let opener = Opener::from_key(&master()).unwrap();
    assert_eq!(
        opener.keys.enc.0.as_slice(),
        hex("a6fa31ad16368f6f5a999e60d1f79aaa323ee6f30d947b8e84746b3089cdc864")
    );
    assert_eq!(
        opener.keys.mac.0.as_slice(),
        hex("5b17147a86ea023800e2708328a8a74853ebd3d8489550462dbe58217cbd3f33")
    );
    let mut other = [0u8; 32];
    // SAFETY: fixed-size public test key, context and separate output.
    let rc = unsafe {
        crypto_kdf_derive_from_key(
            other.as_mut_ptr(),
            32,
            1,
            b"RSPKAE02".as_ptr().cast(),
            master().as_ptr(),
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(
        other.as_slice(),
        hex("41acb66f2b6130d319c1eb5e727b4db6eb0ecd7551ca1d567c36ea8c58dc3031")
    );
    assert_ne!(opener.keys.enc.0.as_slice(), other);
}

fn raw_open(keys: &Keys, wire: &[u8], scratch: &mut [u8], output: &mut [u8]) -> (c_int, usize) {
    let mut n = usize::MAX; // Catch a failure path that forgets to reset it.
    // SAFETY: the distinct initialized borrows cover exactly the extents passed.
    let rc = unsafe {
        rspa_open_record(
            keys.enc.0.as_ptr(),
            keys.mac.0.as_ptr(),
            b"ctx".as_ptr(),
            3,
            wire.as_ptr(),
            wire.len(),
            scratch.as_mut_ptr(),
            scratch.len(),
            output.as_mut_ptr(),
            output.len(),
            &mut n,
        )
    };
    (rc, n)
}

#[test]
fn private_abi_checks_both_layers_count_and_every_byte() {
    let opener = Opener::from_key(&master()).unwrap();
    let before: [u8; 64] = std::array::from_fn(|i| (3 * i + 1) as u8);
    let mut outer = fixture();
    outer[46] ^= 2;
    for (wire, capacity) in [(outer, 19), (bad_inner(), 19), (fixture(), 4)] {
        let mut output = before;
        let mut scratch = vec![0xec; capacity];
        assert_eq!(
            raw_open(&opener.keys, &wire, &mut scratch, &mut output),
            (-1, 0)
        );
        assert_eq!(output, before);
        assert_eq!(scratch, vec![0; capacity]);
    }
    let mut output = before;
    let mut scratch = [0xec; 19];
    assert_eq!(
        raw_open(&opener.keys, &fixture(), &mut scratch, &mut output),
        (0, 5)
    );
    assert_eq!(&output[..5], b"hello");
    assert_eq!(output[5..], before[5..]);
    assert_eq!(scratch, [0; 19]);
}

#[test]
fn abi_handles_null_empty_views_and_checks_sizes_before_conversion() {
    let opener = Opener::from_key(&master()).unwrap();
    let keys = &opener.keys;
    let empty = seal(keys, &[7; 24], &[], &[]).unwrap();
    let mut n = usize::MAX;
    let null = std::ptr::null_mut();
    // SAFETY: each null buffer in this valid record has length zero.
    let rc = unsafe {
        rspa_open_record(
            keys.enc.0.as_ptr(),
            keys.mac.0.as_ptr(),
            null,
            0,
            empty.0.as_ptr(),
            empty.0.len(),
            null,
            0,
            null,
            0,
            &mut n,
        )
    };
    assert_eq!((rc, n), (0, 0));
    for wire_len in [0, 1, usize::MAX] {
        n = usize::MAX;
        let mut output = [0x5a; 5];
        // SAFETY: these malformed descriptors are required to be rejected
        // before reading the null wire pointer. The count/output are live.
        let rc = unsafe {
            rspa_open_record(
                keys.enc.0.as_ptr(),
                keys.mac.0.as_ptr(),
                null,
                0,
                null,
                wire_len,
                null,
                0,
                output.as_mut_ptr(),
                output.len(),
                &mut n,
            )
        };
        assert_eq!((rc, n), (-1, 0));
        assert_eq!(output, [0x5a; 5]);
    }
}

#[test]
fn boundary_range_check_distinguishes_overlap_adjacency_and_empty_ranges() {
    let bytes = [0; 16];
    assert!(disjoint(&bytes[..8], &bytes[8..]));
    assert!(disjoint(&bytes[8..], &bytes[..8]));
    assert!(disjoint(&bytes[..0], &bytes));
    assert!(!disjoint(&bytes[..9], &bytes[8..]));
    assert!(!disjoint(&bytes, &bytes));
}

#[test]
fn empty_record_with_valid_outer_and_invalid_inner_leaves_destination_intact() {
    // Python hashlib/hmac over an empty ciphertext and a zero inner tag.
    let wire = hex(concat!(
        "03000102030405060708090a0b0c0d0e0f1011121314151617",
        "00000000000000000000000000000000",
        "6ab5427f7ea2d290b339bd1b6e79937596c8f29e31f55466c31774e99c1f7678"
    ));
    let opener = Opener::from_key(&master()).unwrap();
    let mut dest = [0xa5; 17];
    assert_eq!(preflight(&opener.keys, b"ctx", &wire, dest.len()), Ok(0));
    assert_eq!(
        opener.open_record(b"ctx", &wire, &mut dest),
        Err(OpenError::InvalidRecord)
    );
    assert_eq!(dest, [0xa5; 17]);
}

#[test]
fn abi_rejects_overlapping_work_preserves_output_and_wipes_safe_early_exits() {
    let opener = Opener::from_key(&master()).unwrap();
    let keys = &opener.keys;
    let wire = fixture();
    let mut dest = [0xa5; 9];
    let mut work = [0x66; 7];
    let mut n = usize::MAX;
    // SAFETY: all storage is live. The private adapter checks descriptors
    // before overlaying mutable array views or writing into shared ranges.
    unsafe {
        let rc = rspa_open_record(
            keys.enc.0.as_ptr(),
            keys.mac.0.as_ptr(),
            b"ctx".as_ptr(),
            3,
            wire.as_ptr(),
            wire.len(),
            dest.as_mut_ptr(),
            5,
            dest.as_mut_ptr(),
            dest.len(),
            &mut n,
        );
        assert_eq!((rc, n, dest), (-1, 0, [0xa5; 9]));
        n = usize::MAX;
        let rc = rspa_open_record(
            std::ptr::null(),
            keys.mac.0.as_ptr(),
            b"ctx".as_ptr(),
            3,
            wire.as_ptr(),
            wire.len(),
            work.as_mut_ptr(),
            work.len(),
            dest.as_mut_ptr(),
            dest.len(),
            &mut n,
        );
        assert_eq!((rc, n, dest, work), (-1, 0, [0xa5; 9], [0; 7]));
    }
    let mut large = vec![0xcc; MAX_PLAINTEXT + 10];
    assert_eq!(raw_open(keys, &wire, &mut work, &mut large), (0, 5));
    assert_eq!(&large[..5], b"hello");
    assert!(large[5..].iter().all(|&b| b == 0xcc));
}

#[test]
fn session_budget_stops_after_the_last_slot() {
    let mut budget = Budget::Session(SEALS_PER_KEY - 1);
    assert_eq!(budget.reserve(), Ok(SEALS_PER_KEY - 1));
    assert_eq!(budget.reserve(), Err(SealError::BudgetUnavailable));
}

#[test]
fn rejected_outer_tags_allocate_no_plaintext_at_either_size_limit() {
    let opener = Opener::from_key(&master()).unwrap();
    let mut dest = vec![0xa5; MAX_PLAINTEXT];
    let before = ALLOCATIONS.get();
    for size in [OVERHEAD, MAX_RECORD] {
        let mut wire = vec![0; size];
        for version in [0, 3] {
            wire[0] = version;
            assert!(opener.open(b"ctx", &wire).is_err());
            assert_eq!(
                opener.open_record(b"ctx", &wire, &mut dest),
                Err(OpenError::InvalidRecord)
            );
        }
    }
    assert_eq!(ALLOCATIONS.get(), before);
    assert!(dest.iter().all(|&b| b == 0xa5));
    assert_eq!(
        opener.open(b"ctx", &fixture()).unwrap().as_bytes(),
        b"hello"
    );
    assert_eq!(ALLOCATIONS.get(), before + 1);
}

#[test]
fn abi_seal_wipes_on_failure_and_accepts_oversized_destinations() {
    let opener = Opener::from_key(&master()).unwrap();
    let keys = &opener.keys;
    let mut dest = [0x5a; OVERHEAD];
    let mut count = usize::MAX;
    // SAFETY: all input buffers cover their advertised extents. The
    // destination is disjoint and deliberately one byte too short.
    let rc = unsafe {
        rspa_seal_record(
            keys.enc.0.as_ptr(),
            keys.mac.0.as_ptr(),
            [0u8; 24].as_ptr(),
            [].as_ptr(),
            0,
            b"x".as_ptr(),
            1,
            dest.as_mut_ptr(),
            dest.len(),
            &mut count,
        )
    };
    assert_eq!((rc, count), (-1, 0));
    assert!(dest.iter().all(|&byte| byte == 0));

    let mut large = vec![0x5a; MAX_RECORD + 11];
    let nonce: [u8; 24] = std::array::from_fn(|i| i as u8);
    // SAFETY: independent input arrays and a real destination larger than the wire limit.
    let rc = unsafe {
        rspa_seal_record(
            keys.enc.0.as_ptr(),
            keys.mac.0.as_ptr(),
            nonce.as_ptr(),
            b"ctx".as_ptr(),
            3,
            b"hello".as_ptr(),
            5,
            large.as_mut_ptr(),
            large.len(),
            &mut count,
        )
    };
    assert_eq!((rc, count), (0, fixture().len()));
    assert_eq!(&large[..count], fixture());
    assert!(large[count..].iter().all(|&byte| byte == 0x5a));
}

#[test]
fn guarded_memory_failure_is_distinct_and_leaves_destination_untouched() {
    let opener = Opener::from_key(&master()).unwrap();
    let mut dest = [0x5a; 5];
    FAIL_NEXT_ALLOCATION.set(true);
    assert!(matches!(
        opener.open(b"ctx", &fixture()),
        Err(OpenError::ResourcesUnavailable)
    ));
    FAIL_NEXT_ALLOCATION.set(true);
    assert_eq!(
        opener.open_record(b"ctx", &fixture(), &mut dest),
        Err(OpenError::ResourcesUnavailable)
    );
    assert_eq!(dest, [0x5a; 5]);
}

#[test]
fn native_open_status_distinguishes_initialization_and_authentication() {
    let mut sealer = crate::Sealer::generate().unwrap();
    let opener = sealer.opener();
    let wire = sealer.seal(b"ctx", b"public").unwrap();
    let mut out = [0xa5; 16];
    for entry in [Entry::Outer, Entry::Copy] {
        UNAVAILABLE_ENTRY.set(Some(entry));
        assert_eq!(
            opener.open_record(b"ctx", wire.as_bytes(), &mut out),
            Err(OpenError::ResourcesUnavailable)
        );
        assert_eq!(out, [0xa5; 16]);
    }
    for entry in [Entry::Outer, Entry::Private] {
        UNAVAILABLE_ENTRY.set(Some(entry));
        assert!(matches!(
            opener.open(b"ctx", wire.as_bytes()),
            Err(OpenError::ResourcesUnavailable)
        ));
    }
    UNAVAILABLE_ENTRY.set(Some(Entry::Seal));
    assert!(matches!(
        sealer.seal(b"ctx", b"public"),
        Err(SealError::ResourcesUnavailable)
    ));
    UNAVAILABLE_ENTRY.set(None);
    assert_eq!(opener.open_record(b"ctx", wire.as_bytes(), &mut out), Ok(6));
    assert_eq!(&out[..6], b"public");
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
}

#[test]
fn guarded_slabs_share_wer_registrations_and_wipe_reused_pages() {
    if !run_in_own_test_process() {
        return;
    }
    working_set::provision();
    WER_SLOTS.set(Some((0, 0)));
    let mut keys = Vec::new();
    for i in 0..544 {
        let mut bytes = Locked::zeroed(32).unwrap();
        bytes.fill((i % 251 + 1) as u8);
        keys.push(bytes.freeze().unwrap());
    }
    let (live, peak) = WER_SLOTS.get().unwrap();
    assert_eq!((live, peak), (17, 17));
    #[repr(C)]
    struct WorkingSetEntry {
        address: *const u8,
        flags: usize,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn K32QueryWorkingSetEx(process: *mut c_void, data: *mut WorkingSetEntry, size: u32)
        -> i32;
    }
    let mut entries: Vec<_> = keys
        .iter()
        .map(|k| WorkingSetEntry {
            address: k.as_ptr(),
            flags: 0,
        })
        .collect();
    let bytes = u32::try_from(size_of_val(entries.as_slice())).unwrap();
    assert_ne!(
        unsafe { K32QueryWorkingSetEx(GetCurrentProcess(), entries.as_mut_ptr(), bytes) },
        0
    );
    assert!(
        entries
            .iter()
            .all(|e| e.flags & (1 | 1 << 22) == (1 | 1 << 22))
    );
    let last = keys.pop().unwrap();
    let previous_address = last.as_ptr();
    drop(last);
    let reused = Locked::zeroed(32).unwrap();
    assert_eq!(reused.as_ptr(), previous_address);
    assert_eq!(&*reused, &[0; 32]);
    for (i, key) in keys.iter().enumerate() {
        assert_eq!(key.as_slice(), &[(i % 251 + 1) as u8; 32]);
    }
    drop(reused);
    drop(keys);
    assert_eq!(WER_SLOTS.take(), Some((0, 17)));
}

#[test]
fn long_records_match_independent_wire_digests() {
    if !run_in_own_test_process() {
        return;
    }
    unsafe extern "C" {
        fn crypto_hash_sha256(out: *mut u8, data: *const u8, len: u64) -> c_int;
    }
    // Python hashlib/hmac, draft HChaCha20 and cryptography ChaCha20Poly1305.
    let opener = Opener::from_key(&master()).unwrap();
    let nonce = std::array::from_fn(|i| i as u8);
    for (n, expected) in [
        (
            256,
            "64a963287049447f7153d87fcf2dfc1b52c8400f05666e21565a7be7f463d7e6",
        ),
        (
            65536,
            "69f80c3d80bc5034be680cddba89f40c1da37ba6a1b7af9c9bae0ec7b908257a",
        ),
    ] {
        let clear: Vec<_> = (0..n).map(|i| (i ^ (i >> 8)) as u8).collect();
        let record = seal(&opener.keys, &nonce, b"ctx", &clear).unwrap();
        let wire = record.as_bytes();
        let mut digest = [0u8; 32];
        // SAFETY: the buffers have the exact SHA-256 output and advertised input lengths.
        assert_eq!(
            unsafe { crypto_hash_sha256(digest.as_mut_ptr(), wire.as_ptr(), wire.len() as u64) },
            0
        );
        assert_eq!(digest.as_slice(), hex(expected));
        assert_eq!(opener.open(b"ctx", wire).unwrap().as_bytes(), clear);
    }
}

#[test]
fn changed_ciphertext_with_authentic_outer_tag_preserves_output() {
    let wire = hex(concat!(
        "03000102030405060708090a0b0c0d0e0f1011121314151617",
        "e9d9eb2727f5a6808d51ab5c53828e28540904de06",
        "373bc3a5f544066b8c6ec94dced69989b474db4ae6b0995959b505b51dd87468"
    ));
    let opener = Opener::from_key(&master()).unwrap();
    let mut dest = [0xa5; 5];
    assert_eq!(preflight(&opener.keys, b"ctx", &wire, dest.len()), Ok(5));
    assert_eq!(
        opener.open_record(b"ctx", &wire, &mut dest),
        Err(OpenError::InvalidRecord)
    );
    assert_eq!(dest, [0xa5; 5]);
}

#[test]
fn seal_abi_wipes_identifiable_rejected_destination_and_preserves_success_suffix() {
    let keys = Opener::from_key(&master()).unwrap().keys;
    let nonce = [7u8; 24];
    let mut dest = [0xa5; OVERHEAD + 7];
    let mut written = usize::MAX;
    // SAFETY: each non-null pointer covers its declared extent. A missing key
    // exercises the documented early error path with a valid destination.
    unsafe {
        for valid in [false, true] {
            dest.fill(0xa5);
            let rc = rspa_seal_record(
                if valid {
                    keys.enc.0.as_ptr()
                } else {
                    std::ptr::null()
                },
                keys.mac.0.as_ptr(),
                nonce.as_ptr(),
                b"x".as_ptr(),
                1,
                b"y".as_ptr(),
                1,
                dest.as_mut_ptr(),
                dest.len(),
                &mut written,
            );
            if valid {
                assert_eq!((rc, written), (0, OVERHEAD + 1));
                assert_eq!(&dest[written..], &[0xa5; 6]);
            } else {
                assert_eq!((rc, written), (-1, 0));
                assert_eq!(dest, [0; OVERHEAD + 7]);
            }
        }
    }
}

#[test]
fn key_and_owned_plaintext_pages_are_readonly() {
    #[repr(C)]
    #[derive(Default)]
    struct MemoryInfo {
        base: usize,
        allocation_base: usize,
        allocation_protect: u32,
        partition: u16,
        region_size: usize,
        state: u32,
        protect: u32,
        kind: u32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualQuery(address: *const u8, info: *mut MemoryInfo, size: usize) -> usize;
    }
    let master = generate_master().unwrap();
    let opener = Opener::from_key(master.as_key()).unwrap();
    let record = seal(&opener.keys, &[8; 24], b"", b"x").unwrap();
    let text = opener.open(b"", record.as_bytes()).unwrap();
    for bytes in [
        master.0.as_slice(),
        opener.keys.enc.0.as_slice(),
        opener.keys.mac.0.as_slice(),
        text.as_bytes(),
    ] {
        let mut info = MemoryInfo::default();
        let size = size_of::<MemoryInfo>();
        // SAFETY: passive page query over a live allocation and a full-size output descriptor.
        assert_eq!(
            unsafe { VirtualQuery(bytes.as_ptr(), &mut info, size) },
            size
        );
        assert_eq!(info.protect & 0xff, 0x02); // PAGE_READONLY
    }
}

#[test]
fn raw_c_entry_initializes_without_a_rust_key_handle() {
    // These are public fixture subkeys. Calling this test in a fresh process
    // exercises the same bootstrap as a direct native consumer.
    let key = hex("5b17147a86ea023800e2708328a8a74853ebd3d8489550462dbe58217cbd3f33");
    let wire = fixture();
    // SAFETY: key, context and record have their advertised extents.
    let status =
        unsafe { rspa_check_outer(key.as_ptr(), b"ctx".as_ptr(), 3, wire.as_ptr(), wire.len()) };
    assert_eq!(status, 0);
}
#[cfg(feature = "cli")]
#[path = "../../tests/tier_c/fixture_snapshot.rs"]
mod fixture_snapshot;
