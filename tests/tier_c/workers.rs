use rspa_record::{Opener, Sealer};
use std::{
    sync::{Arc, Barrier},
    thread,
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentThreadStackLimits(low: *mut usize, high: *mut usize);
    fn GetCurrentProcess() -> *mut std::ffi::c_void;
    fn SetProcessWorkingSetSize(process: *mut std::ffi::c_void, min: usize, max: usize) -> i32;
}

#[test]
fn concurrent_small_stacks() {
    const WORKERS: usize = 64;
    // All 64 senders and their live workspaces must fit simultaneously.
    // The working-set allowance belongs to this test executable only.
    assert_ne!(
        unsafe { SetProcessWorkingSetSize(GetCurrentProcess(), 8 << 20, 64 << 20) },
        0
    );
    let mut sender = Sealer::generate().unwrap();
    let opener = sender.opener();
    let record = sender.seal(b"shared", b"shared test message").unwrap();
    for requested in [32 * 1024, 64 * 1024] {
        let gate = Arc::new(Barrier::new(WORKERS));
        thread::scope(|scope| {
            let mut handles = Vec::new();
            for id in 0..WORKERS {
                let gate = Arc::clone(&gate);
                let opener: &Opener = &opener;
                let wire = record.as_bytes();
                let handle = thread::Builder::new()
                    .stack_size(requested)
                    .spawn_scoped(scope, move || {
                        let mut low = 0;
                        let mut high = 0;
                        // SAFETY: these two writable integers receive the current thread's stack limits.
                        unsafe { GetCurrentThreadStackLimits(&mut low, &mut high) };
                        gate.wait();
                        let mut independent = Sealer::generate().unwrap();
                        let own = independent.opener();
                        let mut out = [0xa5; 32];
                        for round in 0..16u8 {
                            let n = opener.open_record(b"shared", wire, &mut out).unwrap();
                            assert_eq!(&out[..n], b"shared test message");
                            assert!(out[n..].iter().all(|&b| b == 0xa5));
                            let msg = [id as u8, round];
                            let mut sent = independent
                                .seal(b"private", &msg)
                                .unwrap()
                                .as_bytes()
                                .to_vec();
                            assert_eq!(own.open(b"private", &sent).unwrap().as_bytes(), msg);
                            *sent.last_mut().unwrap() ^= 1;
                            let before = out;
                            assert!(own.open_record(b"private", &sent, &mut out).is_err());
                            assert_eq!(out, before);
                        }
                        high - low
                    })
                    .unwrap();
                handles.push(handle);
            }
            let extents: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            println!(
                "{WORKERS} workers, requested {requested} bytes, OS stack limits {}..{} bytes",
                extents.iter().min().unwrap(),
                extents.iter().max().unwrap()
            );
        });
    }
}
