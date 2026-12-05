//! Read a private snapshot of this isolated test executable. The child accepts
//! no PID, external input, dump filename or output destination.
use crate::{
    ffi::{self, FileMode, Locked},
    file::disk_file,
};
use std::{
    env,
    ffi::c_void,
    io::{Read, Seek},
    os::windows::io::AsRawHandle,
    process::Command,
};

#[link(name = "dbghelp")]
unsafe extern "system" {
    fn MiniDumpWriteDump(
        process: *mut c_void,
        id: u32,
        file: *mut c_void,
        flags: u32,
        exception: *const c_void,
        streams: *const c_void,
        callback: *const c_void,
    ) -> i32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
}

const WIDTH: usize = 32;

fn marker_byte(seed: u64, position: usize) -> u8 {
    let mut x = seed.wrapping_add((position as u64).wrapping_mul(0x9e3779b97f4a7c15));
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    (x ^ (x >> 31)) as u8
}

#[inline(never)]
fn fill(bytes: &mut [u8], seed: u64) {
    for (i, dest) in bytes.iter_mut().enumerate() {
        // Write the public fixture directly so the test creates no source copy.
        unsafe {
            std::ptr::write_volatile(dest, marker_byte(seed, i));
        }
    }
}

fn child(live: bool) {
    ffi::initialize().unwrap();
    let seed = u64::from(std::process::id()) << 32 | 0xf1e1d;
    let mut positive = vec![0; WIDTH];
    fill(&mut positive, seed);
    let anchor = Locked::zeroed(32).unwrap();
    let mut held = Vec::new();
    for i in 1..=3 {
        let mut allocated = Locked::zeroed(WIDTH).unwrap();
        fill(&mut allocated, seed + i);
        held.push(allocated.freeze().unwrap());
    }
    if !live {
        held.clear();
    }

    let temp = env::temp_dir().join(format!(".rspa-fixture-{:x?}", ffi::random_nonce()));
    let mut snapshot = disk_file(&temp, FileMode::Temporary).unwrap();
    // SAFETY: the only target is the calling test process. The new private,
    // delete-on-close file remains exclusively owned throughout capture/scan.
    let ok = unsafe {
        MiniDumpWriteDump(
            GetCurrentProcess(),
            std::process::id(),
            snapshot.as_raw_handle(),
            2,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
    std::hint::black_box((&positive, &anchor, &held));
    snapshot.rewind().unwrap();
    let patterns: [[u8; WIDTH]; 4] =
        std::array::from_fn(|i| std::array::from_fn(|j| marker_byte(seed + i as u64, j)));
    let mut found = [false; 4];
    let mut buffer = vec![0; 65536 + WIDTH - 1];
    let mut carry = 0;
    let mut signature = false;
    loop {
        let n = snapshot.read(&mut buffer[carry..]).unwrap();
        if n == 0 {
            break;
        }
        let end = carry + n;
        if !signature {
            assert_eq!(&buffer[..4], b"MDMP");
            signature = true;
        }
        for window in buffer[..end].windows(WIDTH) {
            for (i, pattern) in patterns.iter().enumerate() {
                if !found[i] && window[0] == pattern[0] && window == pattern {
                    found[i] = true;
                }
            }
        }
        carry = (WIDTH - 1).min(end);
        buffer.copy_within(end - carry..end, 0);
    }
    assert_eq!(found, [true, live, live, live], "live phase {live}");
    drop(snapshot);
    assert!(!temp.exists());
}

#[test]
fn synthetic_heap_markers_visible_live_and_absent_after_drop() {
    const PHASE: &str = "RSPA_SYNTHETIC_FIXTURE_PHASE";
    if let Ok(phase) = env::var(PHASE) {
        return child(match phase.as_str() {
            "live" => true,
            "dropped" => false,
            _ => panic!("invalid fixture phase"),
        });
    }
    let name = std::thread::current().name().unwrap().to_owned();
    for phase in ["live", "dropped"] {
        let mut command = Command::new(env::current_exe().unwrap());
        command
            .env_clear()
            .args(["--exact", &name])
            .env(PHASE, phase);
        for name in ["SystemRoot", "TEMP", "TMP"] {
            if let Some(path) = env::var_os(name) {
                command.env(name, path);
            }
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{phase}: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    }
}
