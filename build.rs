use std::{env, fs, path::Path, path::PathBuf, process::Command};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
}

fn verify_tools(root: &Path) {
    use std::os::windows::ffi::OsStringExt;
    let mut wide = [0u16; 32768];
    // SAFETY: Windows receives the capacity of the writable wide buffer.
    let n = unsafe { GetSystemDirectoryW(wide.as_mut_ptr(), wide.len() as u32) } as usize;
    assert!(
        n > 0 && n < wide.len(),
        "cannot locate Windows system directory"
    );
    let system = PathBuf::from(std::ffi::OsString::from_wide(&wide[..n]));
    let status = Command::new(system.join("WindowsPowerShell/v1.0/powershell.exe"))
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-File",
            "tools/setup.ps1",
            "-VerifyOnly",
            "-BuildOnly",
            "-ToolRoot",
        ])
        .arg(root)
        .status()
        .expect("verify pinned compiler, build tools and headers");
    assert!(status.success(), "native toolchain integrity check failed");
    println!("cargo:rerun-if-changed=tools/setup.ps1");
    for package in ["gnat-15.2", "gprbuild-25", "sodium-1.0.22"] {
        println!("cargo:rerun-if-changed={}", root.join(package).display());
    }
}

fn verify_rust() {
    let version = Command::new(env::var_os("RUSTC").expect("rustc"))
        .arg("-vV")
        .output()
        .expect("query rustc identity");
    let identity = String::from_utf8(version.stdout).unwrap();
    assert!(
        version.status.success()
            && [
                "release: 1.97.1",
                "host: x86_64-pc-windows-gnu",
                "commit-hash: 8bab26f4f68e0e26f0bb7960be334d5b520ea452"
            ]
            .iter()
            .all(|wanted| identity.lines().any(|line| line == *wanted)),
        "use the pinned Rust toolchain from tools/env.ps1"
    );
    let flags = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    let mut parts = flags.split('\x1f');
    let mut self_contained = None;
    while let Some(arg) = parts.next() {
        let setting = if arg == "-C" {
            parts.next()
        } else {
            arg.strip_prefix("-C")
        };
        if let Some(value) = setting.and_then(|s| s.strip_prefix("link-self-contained=")) {
            self_contained = Some(value);
        }
    }
    assert_eq!(
        self_contained,
        Some("yes"),
        "use the link settings from tools/env.ps1"
    );
}

#[link(name = "crypt32")]
unsafe extern "system" {
    fn CryptHashCertificate2(
        algorithm: *const u16,
        flags: u32,
        reserved: *mut std::ffi::c_void,
        bytes: *const u8,
        len: u32,
        hash: *mut u8,
        hash_len: *mut u32,
    ) -> i32;
}

fn pin_archive(source: &Path, dest: &Path, expected: &str) {
    println!("cargo:rerun-if-changed={}", source.display());
    let bytes = fs::read(source).expect("read native archive");
    let name: Vec<u16> = "SHA256\0".encode_utf16().collect();
    let mut digest = [0; 32];
    let mut size = digest.len() as u32;
    // SAFETY: the OS hashes this immutable buffer into a separate 32-byte array.
    let ok = unsafe {
        CryptHashCertificate2(
            name.as_ptr(),
            0,
            std::ptr::null_mut(),
            bytes.as_ptr(),
            bytes.len().try_into().unwrap(),
            digest.as_mut_ptr(),
            &mut size,
        )
    };
    assert_ne!(ok, 0, "SHA-256 failed: {}", std::io::Error::last_os_error());
    assert_eq!(size, 32);
    let hash: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hash, expected, "unexpected archive {}", source.display());
    fs::write(dest, bytes).expect("write verified link input");
}

fn main() {
    assert_eq!(
        env::var("TARGET").unwrap(),
        "x86_64-pc-windows-gnu",
        "see the Windows x64 build instructions in README.md"
    );
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let root = PathBuf::from(env::var_os("RSPA_TOOLS").expect("source tools/env.ps1 first"));
    verify_rust();
    verify_tools(&root);
    let gnat = root.join("gnat-15.2");
    let sodium = root.join("sodium-1.0.22/libsodium-win64");
    let gprbuild = root.join("gprbuild-25/bin/gprbuild.exe");
    println!("cargo:rerun-if-env-changed=RSPA_TOOLS");
    for dir in ["ada", "native"] {
        println!("cargo:rerun-if-changed={dir}");
    }
    println!(
        "cargo:rerun-if-changed={}",
        sodium.join("include").display()
    );
    println!("cargo:rerun-if-changed={}", gprbuild.display());
    println!(
        "cargo:rerun-if-changed={}",
        gnat.join("bin/gcc.exe").display()
    );

    pin_archive(
        &sodium.join("lib/libsodium.a"),
        &out.join("librspa_sodium_1022.a"),
        "5e5efcbf20369a1b65db07ec90a83e3e728b9059d5384d267ef770ac44ddedad",
    );
    pin_archive(
        &gnat.join("lib/gcc/x86_64-w64-mingw32/15.2.0/adalib/libgnat.a"),
        &out.join("librspa_gnat.a"),
        "aebc8f805d705c3dab04bcc8e713a86cb593b138548df5916709864519942855",
    );
    pin_archive(
        &gnat.join("lib/libssp.a"),
        &out.join("librspa_ssp.a"),
        "da826d42e3ce0928ad7bf2e362999c61c50647cdba05a9192ff2e20dd4c1c028",
    );

    let inherited = env::var_os("PATH").unwrap_or_default();
    let tool_path = [gnat.join("bin"), root.join("gprbuild-25/bin")];
    let path = env::join_paths(tool_path.into_iter().chain(env::split_paths(&inherited)))
        .expect("construct native tool search path");
    let status = Command::new(gprbuild)
        .args(["-f", "-p", "-P", "ada/rspa.gpr"])
        .env("PATH", path)
        .env("RSPA_SODIUM_INCLUDE", sodium.join("include"))
        .env("RSPA_ADA_OBJ", out.join("obj"))
        .env("RSPA_ADA_LIB", out.join("lib"))
        .status()
        .expect("run GPRbuild");
    assert!(status.success(), "native library build failed");
    println!(
        "cargo:rustc-link-search=native={}",
        out.join("lib").display()
    );
    println!("cargo:rustc-link-search=native={}", out.display());
    for lib in ["rspa_native", "rspa_sodium_1022", "rspa_gnat", "rspa_ssp"] {
        println!("cargo:rustc-link-lib=static={lib}");
    }
    println!("cargo:rustc-link-lib=advapi32");
    println!("cargo:rustc-link-lib=bcrypt");
    let resource = out.join("rspa-file-manifest.o");
    let status = Command::new(gnat.join("bin/windres.exe"))
        .current_dir("native")
        .arg("--preprocessor")
        .arg(gnat.join("bin/gcc.exe"))
        .args([
            "--preprocessor-arg=-E",
            "--preprocessor-arg=-xc",
            "--preprocessor-arg=-DRC_INVOKED",
        ])
        .args([
            "--input",
            "rspa-file.rc",
            "--output-format",
            "coff",
            "--output",
        ])
        .arg(&resource)
        .status()
        .expect("compile CLI manifest");
    assert!(status.success(), "CLI manifest build failed");
    println!("cargo:rustc-link-arg-bin=rspa-file={}", resource.display());
}
