use Direction::{InitiatorToResponder as Forward, ResponderToInitiator as Reverse};
use rspa_record::{OVERHEAD, Sealer, stream::*};

#[test]
fn direction_order_completion_and_padding_are_authenticated() {
    let mut sealer = Sealer::generate().unwrap();
    let opener = sealer.opener();
    let mut sender = StreamSender::new(&mut sealer, Forward, b"transfer").unwrap();
    let id = sender.id();
    let first = sender.chunk(b"x", Padding::To(64)).unwrap();
    let last = sender.finish(b"a longer chunk", Padding::To(64)).unwrap();
    assert_eq!(first.as_bytes().len(), OVERHEAD + 64);
    assert_eq!(last.as_bytes().len(), first.as_bytes().len());
    // Even an exact raw copy of the stream AAD cannot authenticate a
    // stream record with the raw record keys.
    let mut raw_aad = b"RSPSTR01".to_vec();
    raw_aad.push(1);
    raw_aad.extend_from_slice(&id);
    raw_aad.extend_from_slice(&[0; 40]);
    raw_aad.extend_from_slice(b"transfer");
    assert!(matches!(
        opener.open(&raw_aad, first.as_bytes()),
        Err(rspa_record::OpenError::InvalidRecord)
    ));
    let receiver = || StreamReceiver::new(&opener, id, Forward, b"transfer").unwrap();
    let mut complete = receiver();
    assert_eq!(
        complete.open_chunk(first.as_bytes()).unwrap().as_bytes(),
        b"x"
    );
    assert_eq!(
        complete.open_chunk(last.as_bytes()).unwrap().as_bytes(),
        b"a longer chunk"
    );
    complete.finish().unwrap();

    let mut wrong_id = id;
    wrong_id[3] ^= 1;
    for mut wrong in [
        StreamReceiver::new(&opener, id, Reverse, b"transfer").unwrap(),
        StreamReceiver::new(&opener, id, Forward, b"other").unwrap(),
        StreamReceiver::new(&opener, wrong_id, Forward, b"transfer").unwrap(),
    ] {
        assert!(matches!(
            wrong.open_chunk(first.as_bytes()),
            Err(rspa_record::OpenError::InvalidRecord)
        ));
    }
    assert_eq!(
        receiver().finish(),
        Err(rspa_record::OpenError::InvalidRecord)
    );
    let mut truncated = receiver();
    truncated.open_chunk(first.as_bytes()).unwrap();
    assert_eq!(
        truncated.finish(),
        Err(rspa_record::OpenError::InvalidRecord)
    );
    let mut reordered = receiver();
    assert!(matches!(
        reordered.open_chunk(last.as_bytes()),
        Err(rspa_record::OpenError::InvalidRecord)
    ));
    let mut replay = receiver();
    replay.open_chunk(first.as_bytes()).unwrap();
    assert!(matches!(
        replay.open_chunk(first.as_bytes()),
        Err(rspa_record::OpenError::InvalidRecord)
    ));
    assert_eq!(replay.finish(), Err(rspa_record::OpenError::InvalidRecord));
    let mut trailing = receiver();
    trailing.open_chunk(first.as_bytes()).unwrap();
    trailing.open_chunk(last.as_bytes()).unwrap();
    assert!(matches!(
        trailing.open_chunk(first.as_bytes()),
        Err(rspa_record::OpenError::InvalidRecord)
    ));
    assert_eq!(
        trailing.finish(),
        Err(rspa_record::OpenError::InvalidRecord)
    );
}

#[test]
fn stream_handles_empty_multi_record_and_boundaries() {
    let mut sealer = Sealer::generate().unwrap();
    let opener = sealer.opener();
    assert!(StreamSender::new(&mut sealer, Forward, &vec![0; MAX_CONTEXT + 1]).is_err());
    for size in [0, MAX_CHUNK] {
        let context = vec![7; MAX_CONTEXT];
        let mut sender = StreamSender::new(&mut sealer, Forward, &context).unwrap();
        let mut receiver = StreamReceiver::new(&opener, sender.id(), Forward, &context).unwrap();
        let data = vec![0xa5; size];
        assert!(sender.chunk(&data, Padding::To(4)).is_err());
        assert!(
            sender
                .chunk(&vec![0; MAX_CHUNK + 1], Padding::None)
                .is_err()
        );
        if size > 0 {
            let first = sender.chunk(&data, Padding::None).unwrap();
            assert_eq!(
                receiver.open_chunk(first.as_bytes()).unwrap().as_bytes(),
                data
            );
        }
        let last = sender.finish(&data, Padding::None).unwrap();
        assert_eq!(
            receiver.open_chunk(last.as_bytes()).unwrap().as_bytes(),
            data
        );
        receiver.finish().unwrap();
    }
}

#[test]
fn raw_and_stream_sends_consume_the_same_persistent_budget() {
    use rspa_record::{KeyId, SEALS_PER_KEY, SealError, StoreError, UsageStore};
    struct Last(u64);
    impl UsageStore for Last {
        fn reserve_next(&mut self, _: &KeyId) -> Result<u64, StoreError> {
            let slot = self.0;
            self.0 += 1;
            Ok(slot)
        }
    }
    let mut sealer = Sealer::from_persistent_key(&[42; 32], Last(SEALS_PER_KEY - 2)).unwrap();
    sealer.seal(b"raw", b"first").unwrap();
    let stream = StreamSender::new(&mut sealer, Forward, b"ctx").unwrap();
    stream.finish(b"last", Padding::None).unwrap();
    assert!(matches!(
        sealer.seal(b"raw", b"again"),
        Err(SealError::BudgetUnavailable)
    ));
}
