//! Standalone Rust caller for the sanitizer-instrumented native record library.
unsafe extern "C" {
    fn rspa_initialize() -> i32;
    fn rspa_check_outer(
        mac: *const u8,
        ad: *const u8,
        al: usize,
        wire: *const u8,
        size: usize,
    ) -> i32;
    fn rspa_seal_record(
        enc: *const u8,
        mac: *const u8,
        iv: *const u8,
        ad: *const u8,
        al: usize,
        msg: *const u8,
        ml: usize,
        dst: *mut u8,
        dl: usize,
        count: *mut usize,
    ) -> i32;
    fn rspa_open_record(
        enc: *const u8,
        mac: *const u8,
        ad: *const u8,
        al: usize,
        wire: *const u8,
        size: usize,
        scratch: *mut u8,
        sl: usize,
        dst: *mut u8,
        dl: usize,
        count: *mut usize,
    ) -> i32;
    fn rspa_open_private(
        enc: *const u8,
        mac: *const u8,
        ad: *const u8,
        al: usize,
        wire: *const u8,
        size: usize,
        scratch: *mut u8,
        sl: usize,
    ) -> i32;
}

fn main() {
    // Every pointer passed below refers to its own live allocation or immutable fixture.
    assert_eq!(unsafe { rspa_initialize() }, 0);
    let enc = [1; 32];
    let mac = [2; 32];
    let iv = [3; 24];
    for size in [0, 1, 31, 64, 65_535, 65_536] {
        for al in [0, 4096] {
            let plaintext = vec![0x7a; size.max(1)];
            let aad = vec![0x3c; al.max(1)];
            let mut wire = vec![0xaa; size + 75];
            let mut count = 0;
            let mut scratch = vec![0x99; size.max(1)];
            let mut dest = vec![0xee; size + 2];
            let wire_size = size + 73;
            unsafe {
                assert_eq!(
                    rspa_seal_record(
                        enc.as_ptr(),
                        mac.as_ptr(),
                        iv.as_ptr(),
                        aad.as_ptr(),
                        al,
                        plaintext.as_ptr(),
                        size,
                        wire.as_mut_ptr(),
                        wire_size,
                        &mut count
                    ),
                    0
                );
                assert_eq!(count, wire_size);
                assert_eq!(wire[wire_size..], [0xaa; 2]);
                assert_eq!(
                    rspa_check_outer(mac.as_ptr(), aad.as_ptr(), al, wire.as_ptr(), wire_size),
                    0
                );
                assert_eq!(
                    rspa_open_private(
                        enc.as_ptr(),
                        mac.as_ptr(),
                        aad.as_ptr(),
                        al,
                        wire.as_ptr(),
                        wire_size,
                        scratch.as_mut_ptr(),
                        size
                    ),
                    0
                );
                assert_eq!(scratch[..size], plaintext[..size]);
                assert_eq!(
                    rspa_open_record(
                        enc.as_ptr(),
                        mac.as_ptr(),
                        aad.as_ptr(),
                        al,
                        wire.as_ptr(),
                        wire_size,
                        scratch.as_mut_ptr(),
                        size,
                        dest.as_mut_ptr(),
                        size,
                        &mut count
                    ),
                    0
                );
                assert_eq!(count, size);
                assert_eq!(dest[..size], plaintext[..size]);
                assert!(scratch[..size].iter().all(|b| *b == 0));
                assert_eq!(dest[size..], [0xee; 2]);
            }
        }
    }
    println!(
        "PASS 12 Rust/C/Ada record round trips, all four entry points, returned lengths, sentinels and scratch erasure"
    );
}
