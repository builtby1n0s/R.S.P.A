use std::{
    ffi::c_void,
    os::windows::io::AsRawHandle,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetProcessMitigationPolicy(
        process: *mut c_void,
        policy: u32,
        flags: *mut u32,
        size: usize,
    ) -> i32;
}

#[test]
fn windows_reports_all_mitigations_on_the_running_cli() {
    // Wait in key-path input after startup. No key material or output is created.
    let mut child = Command::new(env!("CARGO_BIN_EXE_rspa-file"))
        .args(["verify", "unused", "--key-stdin"])
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let required = [(2, 1u32), (3, 3), (6, 1), (7, 1), (10, 7)];
    let mut observed = [0u32; 5];
    let passed = loop {
        for ((policy, _), value) in required.iter().zip(observed.iter_mut()) {
            // SAFETY: the process handle stays live, and all five Win32 policy
            // structs used here contain one writable DWORD of flags.
            assert_ne!(
                unsafe { GetProcessMitigationPolicy(child.as_raw_handle(), *policy, value, 4) },
                0
            );
        }
        if required
            .iter()
            .zip(observed)
            .all(|((_, wanted), actual)| actual & wanted == *wanted)
            && observed[0] & 6 == 0
        {
            break true;
        }
        if Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
            break false;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    drop(child.stdin.take());
    let exit = child.wait().unwrap();
    assert!(!exit.success());
    assert!(
        passed,
        "dynamic, strict handles, extension, CFG and image-load policy flags: {observed:x?}"
    );
}

#[test]
fn subst_directory_cannot_be_used_as_a_local_volume_root() {
    use std::{fs, os::windows::ffi::OsStrExt};
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLogicalDrives() -> u32;
        fn DefineDosDeviceW(flags: u32, letter: *const u16, target: *const u16) -> i32;
    }
    struct Alias(Vec<u16>, Vec<u16>);
    impl Drop for Alias {
        fn drop(&mut self) {
            // RAW_TARGET_PATH | REMOVE_DEFINITION | EXACT_MATCH_ON_REMOVE | NO_BROADCAST.
            assert_ne!(
                unsafe { DefineDosDeviceW(15, self.0.as_ptr(), self.1.as_ptr()) },
                0
            );
        }
    }
    let dir = std::env::temp_dir().join(format!("rspa-volume-alias-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let drives = unsafe { GetLogicalDrives() };
    let index = (5u8..26)
        .rev()
        .find(|i| drives & (1 << *i) == 0)
        .expect("unused drive letter");
    let letter = format!("{}:", char::from(b'A' + index));
    let name: Vec<_> = letter.encode_utf16().chain([0]).collect();
    let target: Vec<_> = r"\??\"
        .encode_utf16()
        .chain(dir.as_os_str().encode_wide())
        .chain([0])
        .collect();
    assert_ne!(
        unsafe { DefineDosDeviceW(1 | 8, name.as_ptr(), target.as_ptr()) },
        0
    );
    let alias = Alias(name, target);
    fs::write(dir.join("public"), b"known content").unwrap();
    assert_eq!(
        fs::read(format!(r"{letter}\public")).unwrap(),
        b"known content"
    );
    let outcome = Command::new(env!("CARGO_BIN_EXE_rspa-file"))
        .current_dir(&dir)
        .args([
            "encrypt",
            &format!(r"{letter}\public"),
            "out",
            "--key",
            "key",
        ])
        .output()
        .unwrap();
    assert!(!outcome.status.success());
    assert!(!dir.join("out").exists() && !dir.join("key").exists());
    drop(alias);
    fs::remove_file(dir.join("public")).unwrap();
    fs::remove_dir(dir).unwrap();
}
