use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use hmac::{Hmac, Mac};
use sha2::Sha512;
use std::{env, thread};

// Values from the format specification, kept independent of parser constants.
const MAX_AAD: usize = 4096;
const MAX_PLAINTEXT: usize = 65536;
const OVERHEAD: usize = 73;

unsafe extern "C" {
    fn rspa_initialize() -> i32;
    fn rspa_check_outer(
        mac: *const u8,
        ad: *const u8,
        al: usize,
        wire: *const u8,
        size: usize,
    ) -> i32;
    fn rspa_open_private(
        enc: *const u8,
        mac: *const u8,
        ad: *const u8,
        al: usize,
        wire: *const u8,
        size: usize,
        work: *mut u8,
        wl: usize,
    ) -> i32;
    fn rspa_open_record(
        enc: *const u8,
        mac: *const u8,
        ad: *const u8,
        al: usize,
        wire: *const u8,
        size: usize,
        work: *mut u8,
        wl: usize,
        dst: *mut u8,
        dl: usize,
        count: *mut usize,
    ) -> i32;
    fn rspa_seal_record(
        enc: *const u8,
        mac: *const u8,
        nonce: *const u8,
        ad: *const u8,
        al: usize,
        msg: *const u8,
        ml: usize,
        dst: *mut u8,
        dl: usize,
        count: *mut usize,
    ) -> i32;
    fn rspa_stream_inspect(
        state: u32,
        index: u32,
        data: *const u8,
        len: u32,
        count: *mut u32,
    ) -> u32;
}

// A bijection on u64 gives every case an independently replayable seed.
fn mix(mut n: u64) -> u64 {
    n = (n ^ (n >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    n = (n ^ (n >> 27)).wrapping_mul(0x94d049bb133111eb);
    n ^ (n >> 31)
}

fn fill(bytes: &mut [u8], seed: u64) {
    for (index, chunk) in bytes.chunks_mut(8).enumerate() {
        chunk.copy_from_slice(&mix(seed.wrapping_add(index as u64)).to_le_bytes()[..chunk.len()]);
    }
}

fn frame(parts: &[&[u8]]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(parts.iter().map(|part| part.len() + 4).sum());
    for part in parts {
        bytes.extend_from_slice(&(part.len() as u32).to_be_bytes());
        bytes.extend_from_slice(part);
    }
    bytes
}

fn authenticate(header: &[u8], wire: &mut [u8], key: &[u8; 32]) {
    let outer = wire.len() - 32;
    let inner = outer - 16;
    let bytes = frame(&[header, &wire[25..inner], &wire[inner..outer]]);
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key).unwrap();
    mac.update(&bytes);
    wire[outer..].copy_from_slice(&mac.finalize().into_bytes()[..32]);
}

fn oracle_record(
    enc: &[u8; 32],
    mac: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    message: &[u8],
) -> Vec<u8> {
    let header = frame(&[&[3], nonce, aad]);
    let mut wire = vec![0; message.len() + OVERHEAD];
    wire[0] = 3;
    wire[1..25].copy_from_slice(nonce);
    let combined = XChaCha20Poly1305::new(enc.into())
        .encrypt(
            nonce.into(),
            Payload {
                msg: message,
                aad: &header,
            },
        )
        .unwrap();
    wire[25..25 + combined.len()].copy_from_slice(&combined);
    authenticate(&header, &mut wire, mac);
    wire
}

fn record(case: u64, seed: u64, n: usize, al: usize) -> usize {
    let mut keys = [[0; 32]; 2];
    fill(&mut keys[0], seed);
    fill(&mut keys[1], seed ^ u64::MAX);
    let [enc, mac] = &keys;
    let mut nonce = [0; 24];
    fill(&mut nonce, seed.rotate_left(19));
    let mut aad = vec![0; al];
    let mut message = vec![0; n];
    fill(&mut aad, seed.rotate_left(7));
    fill(&mut message, seed.rotate_left(28));
    let header = frame(&[&[3], &nonce, &aad]);
    let expected = oracle_record(enc, mac, &nonce, &aad, &message);

    let mut wire = vec![0xa5; expected.len() + 2];
    let mut written = usize::MAX;
    // SAFETY: the count, key, nonce, input and writable extents all have live, disjoint backing.
    let seal = unsafe {
        rspa_seal_record(
            enc.as_ptr(),
            mac.as_ptr(),
            nonce.as_ptr(),
            aad.as_ptr(),
            al,
            message.as_ptr(),
            n,
            wire.as_mut_ptr(),
            wire.len(),
            &mut written,
        )
    };
    assert_eq!((seal, written), (0, expected.len()), "seal case {case}");
    assert_eq!(&wire[..written], expected, "wire case {case}");
    assert_eq!(&wire[written..], [0xa5; 2]);
    wire.truncate(written);

    let class = ((case >> 3) & 7) as usize;
    match class {
        0 | 1 | 6 => {}
        2 => wire[0] ^= 1,
        3 => wire[written - 1 - (seed as usize % 32)] ^= 0x40,
        4 => {
            wire[written - 33] ^= 1;
            authenticate(&header, &mut wire, mac);
        }
        5 => {
            wire.pop();
        }
        7 => wire[1 + (seed as usize % 24)] ^= 1,
        _ => unreachable!(),
    }
    let outer_ok = matches!(class, 0 | 1 | 4 | 6);
    let clear_ok = matches!(class, 0 | 1 | 6);
    let mut work = vec![0xde; n];
    let mut dst = vec![0xa5; n + 3];
    let cap = if class == 6 && n != 0 {
        n - 1
    } else {
        dst.len()
    };
    let caller_ok = clear_ok && cap >= n;
    // SAFETY: lengths describe allocated slices, including n == 0; capacities stay within them.
    unsafe {
        assert_eq!(
            rspa_check_outer(mac.as_ptr(), aad.as_ptr(), al, wire.as_ptr(), wire.len()),
            if outer_ok { 0 } else { -1 },
            "outer case {case}"
        );
        assert_eq!(
            rspa_open_private(
                enc.as_ptr(),
                mac.as_ptr(),
                aad.as_ptr(),
                al,
                wire.as_ptr(),
                wire.len(),
                work.as_mut_ptr(),
                n
            ),
            if clear_ok { 0 } else { -1 },
            "private case {case}"
        );
        if clear_ok {
            assert_eq!(work, message);
        } else {
            assert!(work.iter().all(|&b| b == 0));
        }
        work.fill(0xde);
        assert_eq!(
            rspa_open_record(
                enc.as_ptr(),
                mac.as_ptr(),
                aad.as_ptr(),
                al,
                wire.as_ptr(),
                wire.len(),
                work.as_mut_ptr(),
                n,
                dst.as_mut_ptr(),
                cap,
                &mut written
            ),
            if caller_ok { 0 } else { -1 },
            "open case {case}"
        );
    }
    assert_eq!(written, if caller_ok { n } else { 0 });
    assert!(work.iter().all(|&b| b == 0));
    if caller_ok {
        assert_eq!(&dst[..n], message);
    }
    assert!(dst[written..].iter().all(|&b| b == 0xa5));
    class
}

#[test]
fn public_record_and_chained_receiver_match_independent_encoder() {
    use rspa_record::stream::{Direction, StreamReceiver};
    fn key(hex: &str) -> [u8; 32] {
        std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
    }
    // Independent hashlib.blake2b outputs for the master 00..1f, context
    // RSPKAE03, IDs 1/2, then RSPSTR01 with direction ID 1.
    let enc = key("a6fa31ad16368f6f5a999e60d1f79aaa323ee6f30d947b8e84746b3089cdc864");
    let mac = key("5b17147a86ea023800e2708328a8a74853ebd3d8489550462dbe58217cbd3f33");
    let stream_enc = key("0090acac3dee66585d05d397f8a499c89995a1353b0b90e0834e5c045eba3b74");
    let stream_mac = key("46ef45e8c68b6f5d29eb37cb72ce16c96d86f6703b091c384451f7e41c226536");
    let opener = rspa_record::Opener::from_key(&std::array::from_fn(|i| i as u8)).unwrap();
    for case in 0..1024 {
        let seed = mix(case);
        let mut message = vec![0; seed as usize % 97];
        fill(&mut message, seed);
        let mut nonce = [0; 24];
        fill(&mut nonce, mix(seed));
        let context = seed.to_be_bytes();
        let mut wire = oracle_record(&enc, &mac, &nonce, &context, &message);
        assert_eq!(opener.open(&context, &wire).unwrap().as_bytes(), message);
        let pos = seed as usize % wire.len();
        wire[pos] ^= 1;
        let mut dst = [0x9f; 100];
        assert!(opener.open_record(&context, &wire, &mut dst).is_err());
        assert_eq!(dst, [0x9f; 100]);

        let mut id = [0; 24];
        fill(&mut id, case);
        let mut receiver =
            StreamReceiver::new(&opener, id, Direction::InitiatorToResponder, &context).unwrap();
        let mut previous = [0; 32];
        for index in 0..2u64 {
            let aad = [
                b"RSPSTR01\x01".as_slice(),
                &id,
                &index.to_be_bytes(),
                &previous,
                &context,
            ]
            .concat();
            let mut payload = vec![index as u8];
            payload.extend_from_slice(&(message.len() as u32).to_be_bytes());
            payload.extend_from_slice(&message);
            payload.extend_from_slice(&[0; 8]);
            let bad_padding = case % 2 == 1 && index == 1;
            if bad_padding {
                *payload.last_mut().unwrap() = 1;
            }
            nonce[0] ^= 1;
            let wire = oracle_record(&stream_enc, &stream_mac, &nonce, &aad, &payload);
            if bad_padding {
                assert!(receiver.open_chunk(&wire).is_err());
            } else {
                assert_eq!(receiver.open_chunk(&wire).unwrap().as_bytes(), message);
            }
            previous.copy_from_slice(&wire[wire.len() - 32..]);
        }
        assert_eq!(receiver.finish().is_ok(), case % 2 == 0);
    }
}

fn stream(case: u64, seed: u64) -> usize {
    let mut data = [0; 69];
    fill(&mut data[5..], seed);
    let len = 5 + (seed as usize & 63);
    let used = (seed >> 12) as usize % (len - 4);
    data[0] = (seed >> 42) as u8 & 1;
    data[1..5].copy_from_slice(&(used as u32).to_be_bytes());
    data[5 + used..len].fill(0);
    let mut state = 0;
    let mut index = (seed >> 8) as u32 % (1 << 20);
    let mut actual_len = len;
    match seed >> 60 {
        0 => data[0] |= 2,
        1 => data[1] = 1,
        2 => data[2] = 1,
        3 => data[4] = 100,
        4 if used < len - 5 => data[len - 1] = 1,
        5 => state = 1 + (seed as u32 & 1),
        6 => index = (1 << 20) + (seed as u32 & 1),
        7 => actual_len = seed as usize % 5,
        _ => {}
    }
    let payload = &data[..actual_len];
    let oracle = (|| {
        if state != 0 || index >= 1 << 20 || payload.len() < 5 || payload[0] > 1 {
            return None;
        }
        let declared = u32::from_be_bytes(payload[1..5].try_into().unwrap());
        let suffix = payload[5..].get(declared as usize..)?;
        suffix
            .iter()
            .all(|&b| b == 0)
            .then_some((payload[0] as u32, declared))
    })()
    .unwrap_or((2, 0));
    let mut count = u32::MAX;
    // SAFETY: payload lives through the call and count is a separate writable value.
    let result = unsafe {
        rspa_stream_inspect(
            state,
            index,
            payload.as_ptr(),
            actual_len as u32,
            &mut count,
        )
    };
    assert_eq!((result, count), oracle, "stream case {case}");
    8 + result as usize
}

#[test]
fn differential_campaign() {
    let _abi_link = rspa_record::Opener::from_key(&[0x26; 32]).unwrap();
    assert_eq!(unsafe { rspa_initialize() }, 0);
    let total: u64 = env::var("RSPA_TIER_C_INPUTS").map_or(512, |s| s.parse().unwrap());
    let first: u64 = env::var("RSPA_TIER_C_FIRST").map_or(0, |s| s.parse().unwrap());
    assert!(total > 0);
    let end = first.checked_add(total).unwrap();
    let workers = thread::available_parallelism().unwrap().get().min(8);
    let mut counts = [0u64; 11];
    thread::scope(|scope| {
        let mut handles = Vec::new();
        for worker in 0..workers {
            handles.push(scope.spawn(move || {
                let mut local = [0u64; 11];
                for case in (first + worker as u64..end).step_by(workers) {
                    let seed = mix(case ^ 0xa6323f46bc72d198);
                    let bucket = if case & 7 == 0 {
                        record(case, seed, seed as usize & 63, (seed >> 12) as usize & 31)
                    } else {
                        stream(case, seed)
                    };
                    local[bucket] += 1;
                }
                local
            }));
        }
        for h in handles {
            for (sum, n) in counts.iter_mut().zip(h.join().unwrap()) {
                *sum += n;
            }
        }
    });
    assert_eq!(counts.iter().sum::<u64>(), total);
    // Explicit size limits are supplemental to the counted campaign.
    for (case, n, al) in [
        (0, 0, 0),
        (8, MAX_PLAINTEXT, MAX_AAD),
        (32, MAX_PLAINTEXT, MAX_AAD),
    ] {
        record(case, mix(case), n, al);
    }
    println!(
        "input range [{first},{end}), {workers} workers; record classes {:?}; stream reading/complete/rejected {:?}",
        &counts[..8],
        &counts[8..]
    );
}
