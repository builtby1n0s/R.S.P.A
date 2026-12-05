use std::{env, fs, path::Path, path::PathBuf, process::Command};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
}

fn system_directory() -> PathBuf {
    use std::os::windows::ffi::OsStringExt;
    let mut wide = [0u16; 32768];
    // SAFETY: Windows receives the capacity of the writable wide buffer.
    let n = unsafe { GetSystemDirectoryW(wide.as_mut_ptr(), wide.len() as u32) } as usize;
    assert!(
        n > 0 && n < wide.len(),
        "cannot locate Windows system directory"
    );
    PathBuf::from(std::ffi::OsString::from_wide(&wide[..n]))
}

fn verify_tools(root: &Path) {
    let status = Command::new(system_directory().join("WindowsPowerShell/v1.0/powershell.exe"))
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
    for package in [
        "gnat-15.2",
        "gprbuild-25",
        "sodium-1.0.22",
        "llvm-ucrt-20261202",
        "provider-ssp-cfg",
    ] {
        println!("cargo:rerun-if-changed={}", root.join(package).display());
    }
}

fn native_command(exe: &Path, root: &Path, out: &Path) -> Command {
    let system = system_directory();
    let path = env::join_paths([
        root.join("gnat-15.2/bin"),
        root.join("gprbuild-25/bin"),
        root.join("llvm-ucrt-20261202/bin"),
        system.clone(),
    ])
    .expect("native tool path");
    let temp = out.join("tmp");
    fs::create_dir_all(&temp).expect("native build scratch directory");
    let mut cmd = Command::new(exe);
    cmd.env_clear()
        .env("SystemRoot", system.parent().unwrap())
        .env("WINDIR", system.parent().unwrap())
        .env("ComSpec", system.join("cmd.exe"))
        .env("PATH", path)
        .env("TMP", &temp)
        .env("TEMP", &temp)
        .env("SOURCE_DATE_EPOCH", "0");
    cmd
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
                "host: x86_64-pc-windows-gnullvm",
                "commit-hash: 8bab26f4f68e0e26f0bb7960be334d5b520ea452"
            ]
            .iter()
            .all(|wanted| identity.lines().any(|line| line == *wanted)),
        "use the pinned Rust toolchain from tools/env.ps1"
    );
    let flags = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    assert!(
        flags.split('\x1f').any(|s| s == "control-flow-guard=yes"),
        "use tools/env.ps1"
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
        "x86_64-pc-windows-gnullvm",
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
        &root.join("provider-ssp-cfg/libsodium.a"),
        &out.join("librspa_sodium_1022.a"),
        "703c380fa91b05f49c914ea2bb37614859ce97d3a535765f0e6a7dba645fde98",
    );
    pin_archive(
        &gnat.join("lib/gcc/x86_64-w64-mingw32/15.2.0/adalib/libgnat.a"),
        &out.join("librspa_gnat.a"),
        "aebc8f805d705c3dab04bcc8e713a86cb593b138548df5916709864519942855",
    );

    let checkout = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let remap = format!("-ffile-prefix-map={}=/rspa", checkout.display());
    let status = native_command(&gprbuild, &root, &out)
        .args(["-f", "-p", "-P", "ada/rspa.gpr"])
        .args(["-cargs:Ada", &remap, "-cargs:C", &remap])
        .env(
            "RSPA_CC",
            root.join("llvm-ucrt-20261202/bin/x86_64-w64-mingw32-clang.exe"),
        )
        .env("RSPA_C_PROFILE", "guarded")
        .env("RSPA_SODIUM_INCLUDE", sodium.join("include"))
        .env("RSPA_ADA_OBJ", out.join("obj"))
        .env("RSPA_ADA_LIB", out.join("lib"))
        .status()
        .expect("run GPRbuild");
    assert!(status.success(), "native library build failed");
    // GPRbuild stores the object directory and GNAT search path in the binder's
    // .GPR.linker_options section for other GPR consumers. Cargo supplies the
    // native link inputs explicitly. Remove just this build-path metadata.
    let binder = "b__rspa_native.o";
    let bin = root.join("llvm-ucrt-20261202/bin");
    let scrub = native_command(&bin.join("llvm-objcopy.exe"), &root, &out)
        .arg("--remove-section=.GPR.linker_options")
        .arg(out.join("obj").join(binder))
        .arg(out.join(binder))
        .status()
        .expect("remove GPR consumer metadata");
    assert!(scrub.success(), "could not normalize GNAT binder object");
    let archive = native_command(&bin.join("llvm-ar.exe"), &root, &out)
        .arg("rD")
        .arg(out.join("lib/librspa_native.a"))
        .arg(out.join(binder))
        .status()
        .expect("replace binder in native archive");
    assert!(archive.success(), "could not update native archive");
    println!(
        "cargo:rustc-link-search=native={}",
        out.join("lib").display()
    );
    println!("cargo:rustc-link-search=native={}", out.display());
    for lib in ["rspa_native", "rspa_sodium_1022", "rspa_gnat"] {
        println!("cargo:rustc-link-lib=static={lib}");
    }
    println!("cargo:rustc-link-lib=advapi32");
    println!("cargo:rustc-link-lib=bcrypt");
    if env::var_os("CARGO_FEATURE_CLI").is_none() {
        return;
    }
    let resource = out.join("rspa-file-manifest.o");
    let status = native_command(&gnat.join("bin/windres.exe"), &root, &out)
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
    println!("cargo:rustc-link-arg-bin=rspa-file=-Xlinker");
    println!(
        "cargo:rustc-link-arg-bin=rspa-file=-Map={}",
        out.join("rspa-file.map").display()
    );
}
