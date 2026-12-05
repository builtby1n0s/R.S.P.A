mod common;
use common::{bad_inner, fixture, master};
use rspa_record::*;

fn rejected(opener: &Opener, aad: &[u8], wire: &[u8], capacity: usize) {
    let original: Vec<u8> = (0..capacity)
        .map(|i| (i as u8).wrapping_mul(37) ^ 0xa5)
        .collect();
    let mut output = original.clone();
    assert_eq!(
        opener.open_record(aad, wire, &mut output),
        Err(rspa_record::OpenError::InvalidRecord)
    );
    assert_eq!(output, original);
    assert!(matches!(
        opener.open(aad, wire),
        Err(rspa_record::OpenError::InvalidRecord)
    ));
}

#[test]
fn public_fixture_opens_and_writes_only_five_bytes() {
    let opener = Opener::from_key(&master()).unwrap();
    assert_eq!(
        opener.open(b"ctx", &fixture()).unwrap().as_bytes(),
        b"hello"
    );
    let mut output = [0xaa; 12];
    assert_eq!(opener.open_record(b"ctx", &fixture(), &mut output), Ok(5));
    assert_eq!(&output[..5], b"hello");
    assert_eq!(output[5..], [0xaa; 7]);
}

#[test]
fn bad_outer_preserves_every_output_byte() {
    let mut wire = fixture();
    wire[77] ^= 1;
    rejected(&Opener::from_key(&master()).unwrap(), b"ctx", &wire, 91);
}

#[test]
fn valid_outer_bad_inner_preserves_every_output_byte() {
    rejected(
        &Opener::from_key(&master()).unwrap(),
        b"ctx",
        &bad_inner(),
        MAX_PLAINTEXT + 7,
    );
}

#[test]
fn rejects_wrong_key_aad_and_each_changed_wire_byte() {
    let valid = fixture();
    let opener = Opener::from_key(&master()).unwrap();
    rejected(&Opener::from_key(&[0xff; 32]).unwrap(), b"ctx", &valid, 15);
    rejected(&opener, b"ctX", &valid, 15);
    for i in 0..valid.len() {
        let mut wire = valid.clone();
        wire[i] ^= 1;
        rejected(&opener, b"ctx", &wire, 15);
    }
}

#[test]
fn rejects_every_truncation_and_extra_byte() {
    let opener = Opener::from_key(&master()).unwrap();
    let mut wire = fixture();
    for end in 0..wire.len() {
        rejected(&opener, b"ctx", &wire[..end], 9);
    }
    wire.push(0);
    rejected(&opener, b"ctx", &wire, 9);
}

#[test]
fn empty_and_maximum_records_round_trip_with_empty_and_maximum_aad() {
    let mut sealer = Sealer::generate().unwrap();
    let opener = sealer.opener();
    for size in [0, 1, MAX_PLAINTEXT] {
        let message: Vec<_> = (0..size).map(|i| (i ^ (i >> 8)) as u8).collect();
        for aad_size in [0, MAX_AAD] {
            let aad = vec![0xec; aad_size];
            let wire = sealer.seal(&aad, &message).unwrap();
            assert_eq!(wire.as_bytes().len(), size + OVERHEAD);
            assert_eq!(
                opener.open(&aad, wire.as_bytes()).unwrap().as_bytes(),
                message
            );
            let mut output = vec![0xac; size + 7];
            assert_eq!(
                opener.open_record(&aad, wire.as_bytes(), &mut output),
                Ok(size)
            );
            assert_eq!(&output[..size], message);
            assert_eq!(output[size..], [0xac; 7]);
        }
    }
}

#[test]
fn limits_and_insufficient_capacity_fail_cleanly() {
    let mut sealer = Sealer::generate().unwrap();
    let too_much_aad = vec![0; MAX_AAD + 1];
    assert!(matches!(
        sealer.seal(&too_much_aad, &[]),
        Err(SealError::InputTooLong)
    ));
    assert!(matches!(
        sealer.seal(&[], &vec![0; MAX_PLAINTEXT + 1]),
        Err(SealError::InputTooLong)
    ));
    let opener = Opener::from_key(&master()).unwrap();
    let mut short = [0xa5, 0x5a, 0x42, 0xfe];
    let before = short;
    assert_eq!(
        opener.open_record(b"ctx", &fixture(), &mut short),
        Err(rspa_record::OpenError::InvalidRecord)
    );
    assert_eq!(short, before);
    rejected(&opener, &too_much_aad, &fixture(), 17);
    rejected(&opener, &[], &vec![0; MAX_RECORD + 1], 17);
}

#[test]
fn seal_draws_fresh_nonces_and_the_opener_supports_parallel_calls() {
    let mut sealer = Sealer::generate().unwrap();
    let a = sealer.seal(b"", b"sample").unwrap();
    let b = sealer.seal(b"", b"sample").unwrap();
    assert_ne!(&a.as_bytes()[1..25], &b.as_bytes()[1..25]);
    let opener = sealer.opener();
    std::thread::scope(|scope| {
        for record in [&a, &b, &a, &b] {
            let opener = &opener;
            scope.spawn(move || {
                assert_eq!(
                    opener.open(b"", record.as_bytes()).unwrap().as_bytes(),
                    b"sample"
                );
            });
        }
    });
}

#[test]
fn persistent_seals_require_a_reserved_slot_below_the_limit() {
    struct LastSlots(u64);
    impl UsageStore for LastSlots {
        fn reserve_next(&mut self, _: &KeyId) -> Result<u64, StoreError> {
            let slot = self.0;
            self.0 += 1;
            Ok(slot)
        }
    }
    let mut sealer = Sealer::from_persistent_key(&master(), LastSlots(SEALS_PER_KEY - 1)).unwrap();
    let wire = sealer.seal(&[], b"last").unwrap();
    assert_eq!(
        Opener::from_key(&master())
            .unwrap()
            .open(&[], wire.as_bytes())
            .unwrap()
            .as_bytes(),
        b"last"
    );
    assert!(matches!(
        sealer.seal(&[], &[]),
        Err(SealError::BudgetUnavailable)
    ));
    struct Unavailable;
    impl UsageStore for Unavailable {
        fn reserve_next(&mut self, _: &KeyId) -> Result<u64, StoreError> {
            Err(StoreError)
        }
    }
    let mut unavailable = Sealer::from_persistent_key(&master(), Unavailable).unwrap();
    assert!(matches!(
        unavailable.seal(&[], &[]),
        Err(SealError::BudgetUnavailable)
    ));
}

#[test]
fn persistent_reservations_are_keyed_and_strictly_increasing_per_handle() {
    struct Slots {
        expected: KeyId,
        slots: std::vec::IntoIter<u64>,
    }
    impl UsageStore for Slots {
        fn reserve_next(&mut self, key_id: &KeyId) -> Result<u64, StoreError> {
            assert_eq!(key_id, &self.expected);
            self.slots.next().ok_or(StoreError)
        }
    }
    // Independent Python hashlib.blake2b vectors for context RSPKID03, ID 0.
    for (master, id) in [
        (master(), "d4cc8a44118d7f2d261722062230caf7"),
        ([7; 32], "5b60335214ca52293a49b58d90e90912"),
    ] {
        let expected: KeyId = common::hex(id).try_into().unwrap();
        assert_eq!(rspa_record::key_id(&master).unwrap(), expected);
        let store = Slots {
            expected,
            slots: vec![3, 3, 1, 4, SEALS_PER_KEY, 5].into_iter(),
        };
        let mut sealer = Sealer::from_persistent_key(&master, store).unwrap();
        for allowed in [true, false, false, false, false, false, false] {
            let result = sealer.seal(&[], b"record");
            if allowed {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(SealError::BudgetUnavailable)));
            }
        }
    }
}

#[test]
fn reservation_error_retains_the_application_cause() {
    use std::error::Error;
    struct Unavailable;
    impl UsageStore for Unavailable {
        fn reserve_next(&mut self, _: &KeyId) -> Result<u64, StoreError> {
            Err(StoreError::caused_by(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            )))
        }
    }
    let mut sealer = Sealer::from_persistent_key(&[42; 32], Unavailable).unwrap();
    let error = sealer.seal(b"", b"").err().unwrap();
    let cause = error
        .source()
        .unwrap()
        .source()
        .unwrap()
        .downcast_ref::<std::io::Error>()
        .unwrap();
    assert_eq!(cause.kind(), std::io::ErrorKind::PermissionDenied);
}

#[test]
fn public_argument_preflight_reports_needed_capacity() {
    use rspa_record::{OVERHEAD, OpenArgumentError as E, Opener};
    let mut wire = [0; OVERHEAD + 2];
    assert_eq!(
        Opener::check_buffers(&[], &wire, 2, 2),
        Err(E::InvalidFrame)
    );
    wire[0] = 3;
    assert_eq!(
        Opener::check_buffers(&[], &wire, 1, 2),
        Err(E::InsufficientCapacity { required: 2 })
    );
    assert_eq!(
        Opener::check_buffers(&[], &wire, 2, 1),
        Err(E::InsufficientCapacity { required: 2 })
    );
    assert_eq!(Opener::check_buffers(&[], &wire, 2, 2), Ok(()));
}
