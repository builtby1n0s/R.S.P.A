use rspa_record::{OVERHEAD, stream::MAX_CHUNK};
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::{self, Command, Output},
};

struct TestDir(PathBuf);
impl TestDir {
    fn new(case: &str) -> Self {
        for n in 0.. {
            let path = env::temp_dir().join(format!("rspa-file-test-{}-{case}-{n}", process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create test directory: {e}"),
            }
        }
        unreachable!()
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        for entry in fs::read_dir(&self.0).unwrap().flatten() {
            let path = entry.path();
            use std::os::windows::fs::MetadataExt;
            if fs::symlink_metadata(&path).unwrap().file_attributes() & 0x10 != 0 {
                fs::remove_dir(path).unwrap();
            } else {
                fs::remove_file(path).unwrap();
            }
        }
        fs::remove_dir(&self.0).unwrap();
    }
}

fn run(mode: &str, input: &Path, output: &Path, key: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rspa-file"))
        .arg(mode)
        .arg(input)
        .arg(output)
        .arg("--key")
        .arg(key)
        .output()
        .unwrap()
}

fn succeeds(result: Output) {
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn powershell() -> Command {
    let mut ps = Command::new(
        PathBuf::from(env::var_os("SystemRoot").unwrap())
            .join(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
    );
    ps.args(["-NoProfile", "-NonInteractive", "-Command"]);
    ps
}

#[test]
fn private_outputs_have_one_protected_current_user_access_rule() {
    let dir = TestDir::new("acl");
    let (input, cipher, key, output) = (
        dir.0.join("input"),
        dir.0.join("record"),
        dir.0.join("key"),
        dir.0.join("restored"),
    );
    fs::write(&input, b"private output").unwrap();
    succeeds(run("encrypt", &input, &cipher, &key));
    succeeds(run("decrypt", &cipher, &output, &key));
    let script = r#"$ErrorActionPreference = 'Stop'
        Add-Type -AssemblyName System.Security
        $blob = [IO.File]::ReadAllBytes($env:RSPA_KEY)
        $raw = [Security.Cryptography.ProtectedData]::Unprotect(
            [byte[]]($blob[8..($blob.Length-1)]), [byte[]]($blob[0..7]), 'CurrentUser')
        if ($raw.Length -ne 32) { throw 'DPAPI did not return a 32-byte key' }
        [Array]::Clear($raw, 0, $raw.Length)
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        foreach ($path in $env:RSPA_KEY, $env:RSPA_RESTORED) {
            if (!((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::NotContentIndexed)) {
                throw 'private output did not opt out of content indexing'
            }
            $acl = Get-Acl -LiteralPath $path
            $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
            if (!$acl.AreAccessRulesProtected -or $rules.Count -ne 1 -or
                $acl.GetOwner([Security.Principal.SecurityIdentifier]) -ne $sid -or
                $rules[0].IdentityReference -ne $sid -or $rules[0].IsInherited -or
                $rules[0].AccessControlType -ne 'Allow' -or $rules[0].FileSystemRights -ne 'FullControl') {
                throw 'unexpected file permissions'
            }
        }"#;
    succeeds(
        powershell()
            .arg(script)
            .env("RSPA_KEY", &key)
            .env("RSPA_RESTORED", &output)
            .output()
            .unwrap(),
    );
}

#[test]
fn rejects_alternate_streams_junctions_and_keys_with_an_extra_byte() {
    let dir = TestDir::new("paths");
    let alias_dir = TestDir::new("alias");
    let input = dir.0.join("input");
    let cipher = dir.0.join("record");
    let key = dir.0.join("key");
    let output = dir.0.join("output");
    fs::write(&input, b"bytes").unwrap();
    assert!(
        !run("encrypt", &input, &dir.0.join("input:record"), &key)
            .status
            .success()
    );
    assert!(
        !run("encrypt", &input, &cipher, &dir.0.join("input:key"))
            .status
            .success()
    );
    let junction = alias_dir.0.join("junction");
    succeeds(powershell().arg("$ErrorActionPreference = 'Stop'; New-Item -ItemType Junction -Path $env:RSPA_LINK -Target $env:RSPA_TARGET | Out-Null")
        .env("RSPA_LINK", &junction).env("RSPA_TARGET", &dir.0).output().unwrap());
    assert!(
        !run("encrypt", &junction.join("input"), &cipher, &key)
            .status
            .success()
    );
    assert!(!key.exists() && !cipher.exists());
    succeeds(run("encrypt", &input, &cipher, &key));
    fs::write(&key, [0xce; 33]).unwrap();
    assert!(!run("decrypt", &cipher, &output, &key).status.success());
    assert!(!output.exists());
}

#[test]
fn binary_and_empty_round_trip_across_processes() {
    let dir = TestDir::new("roundtrip");
    for size in [0, MAX_CHUNK, MAX_CHUNK + 1, 1_100_000] {
        let source = dir.0.join(format!("source file {size}"));
        let cipher = source.with_extension("rspa");
        let restored = source.with_extension("restored");
        let key = source.with_extension("key");
        let bytes: Vec<_> = (0..size).map(|i| (i ^ (i >> 8)) as u8).collect();
        fs::write(&source, &bytes).unwrap();
        succeeds(run("encrypt", &source, &cipher, &key));
        assert_eq!(fs::read(&source).unwrap(), bytes);
        let recovery = fs::read(&key).unwrap();
        assert!(recovery.starts_with(b"RSPKEY03") && recovery.len() > 32);
        let wire = fs::read(&cipher).unwrap();
        assert_eq!(&wire[..8], b"RSPAFS01");
        let frames = size.div_ceil(MAX_CHUNK).max(1);
        assert_eq!(wire.len(), 32 + size + frames * (OVERHEAD + 5 + 4));
        succeeds(verify(&cipher, &key));
        succeeds(run("decrypt", &cipher, &restored, &key));
        assert_eq!(fs::read(&restored).unwrap(), bytes);
    }
}

#[test]
fn rejection_creates_no_plaintext_and_preserves_existing_destinations() {
    let dir = TestDir::new("reject");
    let source = dir.0.join("input");
    let cipher = dir.0.join("record");
    let key = dir.0.join("key");
    let other_key = dir.0.join("other-key");
    let output = dir.0.join("output");
    fs::write(&source, b"original bytes").unwrap();
    succeeds(run("encrypt", &source, &cipher, &key));
    assert!(!run("decrypt", &cipher, &source, &key).status.success());
    fs::write(&other_key, [42; 32]).unwrap();
    assert!(
        !run("decrypt", &cipher, &output, &other_key)
            .status
            .success()
    );
    assert!(!output.exists());
    let mut wire = fs::read(&cipher).unwrap();
    *wire.last_mut().unwrap() ^= 1;
    fs::write(&cipher, wire).unwrap();
    assert!(!run("decrypt", &cipher, &output, &key).status.success());
    assert!(!output.exists());
    assert_eq!(fs::read(&source).unwrap(), b"original bytes");
}

#[test]
fn encryption_requires_two_new_paths() {
    let dir = TestDir::new("limits");
    let source = dir.0.join("input");
    let cipher = dir.0.join("record");
    let key = dir.0.join("key");
    fs::write(&source, b"original bytes").unwrap();
    fs::write(&key, b"keep this key file").unwrap();
    assert!(!run("encrypt", &source, &cipher, &key).status.success());
    assert!(!cipher.exists());
    assert_eq!(fs::read(&key).unwrap(), b"keep this key file");
    assert!(!run("encrypt", &source, &cipher, &cipher).status.success());
    assert!(!cipher.exists());
    fs::remove_file(&key).unwrap();
    assert!(!run("encrypt", &source, &source, &key).status.success());
    assert_eq!(fs::read(&source).unwrap(), b"original bytes");
    assert!(!key.exists());
}

#[test]
fn decrypts_independent_file_fixture_with_key_path_on_stdin() {
    use std::io::Write;
    use std::process::Stdio;
    let dir = TestDir::new("known-answer");
    let wire = dir.0.join("record");
    let key = dir.0.join("private key");
    let output = dir.0.join("restored");
    let hex = concat!(
        "03000102030405060708090a0b0c0d0e0f1011121314151617",
        "f0c9e52721462393226c75aa20d02678189cfa46f373bf73a0",
        "4761af80385938edb381182f35c3b47d8d55d79ef837f1087e601d048cd32bc69c1537e3841ca4ba5d4df5"
    );
    let bytes: Vec<_> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    fs::write(&wire, bytes).unwrap();
    fs::write(&key, (0u8..32).collect::<Vec<_>>()).unwrap();
    assert!(!verify(&wire, &key).status.success());
    assert!(!run("decrypt", &wire, &output, &key).status.success());
    assert!(!output.exists());
    let mut checker = Command::new(env!("CARGO_BIN_EXE_rspa-file"))
        .arg("verify")
        .arg(&wire)
        .arg("--key-stdin")
        .arg("--legacy-raw-key")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(checker.stdin.take().unwrap(), "{}", key.display()).unwrap();
    succeeds(checker.wait_with_output().unwrap());
    let mut child = Command::new(env!("CARGO_BIN_EXE_rspa-file"))
        .arg("decrypt")
        .arg(&wire)
        .arg(&output)
        .arg("--key-stdin")
        .arg("--legacy-raw-key")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{}", key.display()).unwrap();
    succeeds(child.wait_with_output().unwrap());
    assert_eq!(fs::read(output).unwrap(), b"public CLI fixture\x00\xff");
}

fn verify(input: &Path, key: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rspa-file"))
        .arg("verify")
        .arg(input)
        .arg("--key")
        .arg(key)
        .output()
        .unwrap()
}

#[test]
fn invalid_containers_fail_verification_and_leave_no_plaintext() {
    let dir = TestDir::new("container-errors");
    let source = dir.0.join("input");
    let cipher = dir.0.join("cipher");
    let key = dir.0.join("key");
    let restored = dir.0.join("clear");
    fs::write(&source, vec![0x5a; MAX_CHUNK + 1]).unwrap();
    succeeds(run("encrypt", &source, &cipher, &key));
    let good = fs::read(&cipher).unwrap();
    let second = 36 + u32::from_be_bytes(good[32..36].try_into().unwrap()) as usize;
    let reject = |bytes: &[u8]| {
        fs::write(&cipher, bytes).unwrap();
        assert!(!verify(&cipher, &key).status.success());
        assert!(!run("decrypt", &cipher, &restored, &key).status.success());
        assert!(!restored.exists());
    };
    reject(&good[..second]);
    reject(&good[..good.len() - 1]);
    reject(&[&good[..], &[0]].concat());
    reject(&[&good[..32], &good[second..], &good[32..second]].concat());
    reject(&[&good[..second], &good[32..]].concat());
    for index in [0, 8, 35, 36 + 25, second + 4 + 25] {
        let mut altered = good.clone();
        altered[index] ^= 1;
        reject(&altered);
    }
    for len in [0u32, 72, 65_610, u32::MAX] {
        let mut altered = good.clone();
        altered[32..36].copy_from_slice(&len.to_be_bytes());
        reject(&altered);
    }
}

fn pass_run(args: &[&Path], pass: &[u8]) -> Output {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_rspa-file"))
        .args(args)
        .arg("--passphrase-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(pass).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn portable_backup_and_authenticated_envelope() {
    let dir = TestDir::new("portable");
    let input = dir.0.join("input");
    let wire = dir.0.join("wire");
    let key = dir.0.join("key");
    let restored = dir.0.join("restored");
    let data = vec![0x5a; MAX_CHUNK + 3];
    fs::write(&input, &data).unwrap();
    let flag = Path::new("--key");
    let check = [Path::new("verify"), &wire, flag, &key];
    let open = [Path::new("decrypt"), &wire, &restored, flag, &key];
    let pass = b"public test passphrase";
    succeeds(pass_run(
        &[Path::new("encrypt"), &input, &wire, flag, &key],
        pass,
    ));
    let envelope = fs::read(&key).unwrap();
    assert_eq!(&envelope[..9], b"RSPKEY02\x02");
    assert_eq!(envelope.len(), 146);
    succeeds(pass_run(&check, pass));
    succeeds(pass_run(&open, pass));
    assert_eq!(fs::read(&restored).unwrap(), data);
    fs::remove_file(&restored).unwrap();
    for args in [check.as_slice(), open.as_slice()] {
        let rejected = pass_run(args, b"wrong");
        assert_eq!(rejected.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&rejected.stderr)
                .contains("invalid portable key or passphrase")
        );
    }
    assert!(!restored.exists());
    // Magic, algorithm, legal alternate costs, salt, record ciphertext and outer tag.
    for (i, bit) in [
        (0, 1),
        (8, 1),
        (16, 1),
        (21, 1),
        (25, 1),
        (41 + 25, 1),
        (145, 1),
    ] {
        let mut changed = envelope.clone();
        changed[i] ^= bit;
        fs::write(&key, changed).unwrap();
        for args in [check.as_slice(), open.as_slice()] {
            assert_eq!(
                pass_run(args, pass).status.code(),
                Some(1),
                "envelope change at {i}"
            );
        }
        assert!(!restored.exists());
    }
    // Reject secrets supplied on argv without echoing the supplied value.
    let argv_secret = "public-argv-test-marker";
    let rejected = Command::new(env!("CARGO_BIN_EXE_rspa-file"))
        .args(open)
        .args(["--passphrase", argv_secret])
        .output()
        .unwrap();
    assert_eq!(rejected.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&rejected.stderr).contains(argv_secret));
    assert!(!restored.exists());
    assert!(
        !pass_run(
            &[Path::new("verify"), &wire, Path::new("--key-stdin")],
            pass
        )
        .status
        .success()
    );
}

#[test]
fn rewrap_preserves_original_key_and_backup() {
    let dir = TestDir::new("rewrap");
    let input = dir.0.join("input");
    let wire = dir.0.join("wire");
    let dpapi = dir.0.join("dpapi");
    let portable = dir.0.join("portable");
    let restored = dir.0.join("restored");
    fs::write(&input, b"rewrap fixture").unwrap();
    succeeds(run("encrypt", &input, &wire, &dpapi));
    let before = fs::read(&wire).unwrap();
    let original_key = fs::read(&dpapi).unwrap();
    let pass = b"test recovery secret\r\n";
    let convert = [Path::new("rewrap-key"), &dpapi, &portable];
    succeeds(pass_run(&convert, pass));
    assert!(!pass_run(&convert, pass).status.success());
    let second = dir.0.join("second-portable");
    succeeds(pass_run(&[Path::new("rewrap-key"), &dpapi, &second], pass));
    assert_ne!(
        &fs::read(&portable).unwrap()[25..41],
        &fs::read(second).unwrap()[25..41]
    );
    assert_eq!(original_key, fs::read(&dpapi).unwrap());
    assert_eq!(before, fs::read(&wire).unwrap());
    succeeds(verify(&wire, &dpapi));
    succeeds(pass_run(
        &[
            Path::new("decrypt"),
            &wire,
            &restored,
            Path::new("--key"),
            &portable,
        ],
        pass,
    ));
    assert_eq!(fs::read(&restored).unwrap(), b"rewrap fixture");
}
#[path = "common/v2.rs"]
mod v2;

#[test]
fn documented_vectors_and_every_truncated_prefix() {
    let dir = TestDir::new("prefixes");
    let wire = dir.0.join("backup");
    let key = dir.0.join("recovery");
    let restored = dir.0.join("restored");
    fs::write(&key, v2::bytes("master")).unwrap();
    let converted = dir.0.join("portable");
    let rewrap = [Path::new("rewrap-key"), &key, &converted];
    assert!(!pass_run(&rewrap, b"fixture passphrase").status.success());
    assert!(!converted.exists());
    succeeds(pass_run(
        &[
            rewrap[0],
            rewrap[1],
            rewrap[2],
            Path::new("--legacy-raw-key"),
        ],
        b"fixture passphrase",
    ));
    let good = v2::bytes("v2");
    let plain = v2::bytes("plaintext");
    let legacy = |op: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rspa-file"));
        cmd.arg(op).arg(&wire);
        if op == "decrypt" {
            cmd.arg(&restored);
        }
        cmd.arg("--key")
            .arg(&key)
            .arg("--legacy-raw-key")
            .output()
            .unwrap()
    };
    for data in [v2::bytes("v1"), good.clone()] {
        fs::write(&wire, data).unwrap();
        succeeds(legacy("verify"));
        succeeds(legacy("decrypt"));
        assert_eq!(fs::read(&restored).unwrap(), plain);
        fs::remove_file(&restored).unwrap();
    }
    let reject = |data: &[u8]| {
        fs::write(&wire, data).unwrap();
        assert!(
            !legacy("verify").status.success(),
            "verify accepted length {}",
            data.len()
        );
        assert!(
            !legacy("decrypt").status.success(),
            "decrypt accepted length {}",
            data.len()
        );
        assert!(!restored.try_exists().unwrap());
    };
    for cut in 0..good.len() {
        reject(&good[..cut]);
    }
    for name in ["truncated", "trailing", "header_tamper"] {
        reject(&v2::bytes(name));
    }
    fs::write(&wire, good).unwrap();
    fs::write(&key, v2::bytes("key02")).unwrap();
    assert!(!legacy("verify").status.success());
    let check = [Path::new("verify"), &wire, Path::new("--key"), &key];
    let open = [
        Path::new("decrypt"),
        &wire,
        &restored,
        Path::new("--key"),
        &key,
    ];
    for args in [check.as_slice(), open.as_slice()] {
        assert!(
            !pass_run(args, &v2::bytes("wrong_passphrase"))
                .status
                .success()
        );
        assert!(!restored.try_exists().unwrap());
        succeeds(pass_run(args, &v2::bytes("passphrase")));
    }
    assert_eq!(fs::read(restored).unwrap(), plain);
}
