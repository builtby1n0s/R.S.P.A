use super::*;
use crate::OpenWorkspace;

#[test]
fn reuses_one_locked_allocation_and_erases_every_used_byte() {
    let opener = Opener::from_key(&master()).unwrap();
    assert!(matches!(
        OpenWorkspace::new(MAX_PLAINTEXT + 1),
        Err(OpenError::InvalidRecord)
    ));
    let mut workspace = OpenWorkspace::new(8).unwrap();
    let mut output = [0xa5; 9];
    let count = ALLOCATIONS.get();
    let mut bad_outer = fixture();
    bad_outer[46] ^= 1;
    for (wire, capacity, result) in [
        (fixture(), 9, Ok(5)),
        (bad_outer, 9, Err(InvalidRecord)),
        (bad_inner(), 9, Err(InvalidRecord)),
        (vec![], 9, Err(InvalidRecord)),
        (fixture(), 4, Err(InvalidRecord)),
        (fixture(), 9, Ok(5)),
    ] {
        output.fill(0xa5);
        assert_eq!(
            opener.open_record_with_workspace(
                b"ctx",
                &wire,
                &mut output[..capacity],
                &mut workspace
            ),
            result
        );
        let expected = if result.is_ok() {
            *b"hello\xa5\xa5\xa5\xa5"
        } else {
            [0xa5; 9]
        };
        assert_eq!(output, expected);
        assert_eq!(&workspace.0[..], &[0; 8]);
        assert_eq!(ALLOCATIONS.get(), count);
    }
    UNAVAILABLE_ENTRY.set(Some(Entry::Copy));
    output.fill(0xa5);
    let result = opener.open_record_with_workspace(b"ctx", &fixture(), &mut output, &mut workspace);
    UNAVAILABLE_ENTRY.set(None);
    assert_eq!(result, Err(OpenError::ResourcesUnavailable));
    assert_eq!(output, [0xa5; 9]);
    assert_eq!(&workspace.0[..], &[0; 8]);
    assert_eq!(ALLOCATIONS.get(), count);
    let mut short = OpenWorkspace::new(4).unwrap();
    assert_eq!(
        opener.open_record_with_workspace(b"ctx", &fixture(), &mut output, &mut short),
        Err(InvalidRecord)
    );
    assert_eq!(output, [0xa5; 9]);
}

#[test]
fn reusable_empty_and_maximum_records_preserve_suffix() {
    if !run_in_own_test_process() {
        return;
    }
    let mut sender = crate::Sealer::generate().unwrap();
    let opener = sender.opener();
    let mut output = vec![0xa5; MAX_PLAINTEXT + 1];
    for size in [0, MAX_PLAINTEXT] {
        let clear = vec![0x5c; size];
        let wire = sender.seal(b"ctx", &clear).unwrap();
        let mut workspace = OpenWorkspace::new(size).unwrap();
        for _ in 0..3 {
            assert_eq!(
                opener.open_record_with_workspace(
                    b"ctx",
                    wire.as_bytes(),
                    &mut output,
                    &mut workspace
                ),
                Ok(size)
            );
            assert_eq!(&output[..size], &clear);
            assert!(output[size..].iter().all(|&b| b == 0xa5));
            assert!(workspace.0.iter().all(|&b| b == 0));
        }
    }
}

#[test]
#[ignore = "release caller-buffer open throughput"]
fn measure_reused_workspace() {
    use std::{sync::Barrier, thread, time::Instant};
    working_set::provision();
    let mut sealer = crate::Sealer::generate().unwrap();
    let opener = sealer.opener();
    for (size, operations) in [(64, 12_000), (MAX_PLAINTEXT, 512)] {
        let wire = sealer.seal(b"ctx", &vec![0x53; size]).unwrap();
        for threads in [1, 4] {
            let ready = Barrier::new(threads + 1);
            let start = Barrier::new(threads + 1);
            for round in 0..6 {
                let order = if round % 2 == 0 {
                    [false, true]
                } else {
                    [true, false]
                };
                for reuse in order {
                    let (ready, start, wire, opener) = (&ready, &start, wire.as_bytes(), &opener);
                    // If the requested lock quota is unavailable, fail before
                    // any thread can be left waiting at the start barrier.
                    let workspaces: Vec<_> = (0..threads)
                        .map(|_| reuse.then(|| OpenWorkspace::new(size).unwrap()))
                        .collect();
                    let seconds = thread::scope(|scope| {
                        let mut handles = Vec::new();
                        for mut workspace in workspaces {
                            handles.push(scope.spawn(move || {
                                let mut out = vec![0xa5; size];
                                ready.wait();
                                start.wait();
                                for _ in 0..operations / threads {
                                    let result = match &mut workspace {
                                        Some(ws) => opener
                                            .open_record_with_workspace(b"ctx", wire, &mut out, ws),
                                        None => opener.open_record(b"ctx", wire, &mut out),
                                    };
                                    assert_eq!(result, Ok(size));
                                    std::hint::black_box(&out);
                                }
                            }));
                        }
                        ready.wait();
                        let begin = Instant::now();
                        start.wait();
                        for thread in handles {
                            thread.join().unwrap();
                        }
                        begin.elapsed().as_secs_f64()
                    });
                    println!(
                        "open round={round} bytes={size} threads={threads} reuse={reuse} ops/s={:.2}",
                        operations as f64 / seconds
                    );
                }
            }
        }
    }
}
