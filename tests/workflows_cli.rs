use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Output, Stdio},
    thread,
};

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        for i in 0.. {
            let p = std::env::temp_dir().join(format!("rspa-workflows-{}-{i}", std::process::id()));
            match fs::create_dir(&p) {
                Ok(()) => return Self(p),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("{e}"),
            }
        }
        unreachable!()
    }
    fn run(&self, args: &[&str], input: &[u8]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rspa-file"))
            .args(args)
            .current_dir(&self.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut pipe = child.stdin.take().unwrap();
        thread::scope(|s| {
            s.spawn(move || {
                let _ = pipe.write_all(input);
            });
            child.wait_with_output().unwrap()
        })
    }
    fn ok(&self, args: &[&str], input: &[u8]) -> Vec<u8> {
        let output = self.run(args, input);
        assert!(
            output.status.success(),
            "{args:?} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }
    fn path(&self, p: &str) -> PathBuf {
        self.0.join(p)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        // This test exclusively owns the fresh child of the system temp directory.
        assert_eq!(self.0.parent(), Some(std::env::temp_dir().as_path()));
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn pipe_boundaries_aad_and_whole_or_incremental_release() {
    let dir = Dir::new();
    let n = rspa_record::stream::MAX_CHUNK;
    for (i, size) in [0, n, n + 1, 2 * n + 7].into_iter().enumerate() {
        let key = format!("key{i}");
        let data: Vec<u8> = (0..size).map(|j| (j % 251) as u8).collect();
        let wire = dir.ok(
            &["encrypt", "-", "-", "--aad", "é/2026", "--key", &key],
            &data,
        );
        assert!(wire.starts_with(b"RSPAFS01"));
        let whole = ["decrypt", "-", "-", "--key", &key, "--aad", "é/2026"];
        assert_eq!(dir.ok(&whole, &wire), data);
        dir.ok(&["verify", "-", "--aad", "é/2026", "--key", &key], &wire);
        for wrong in ["other", ""] {
            let res = dir.run(&["decrypt", "-", "-", "--key", &key, "--aad", wrong], &wire);
            assert!(!res.status.success() && res.stdout.is_empty());
        }
        let mut bad = wire.clone();
        bad.push(1);
        let res = dir.run(&whole, &bad);
        assert!(!res.status.success() && res.stdout.is_empty());
        if size > n {
            let end = 36 + u32::from_be_bytes(wire[32..36].try_into().unwrap()) as usize;
            let res = dir.run(
                &[
                    "decrypt",
                    "-",
                    "-",
                    "--release",
                    "chunks",
                    "--aad",
                    "é/2026",
                    "--key",
                    &key,
                ],
                &wire[..end],
            );
            assert!(!res.status.success());
            assert_eq!(res.stdout, &data[..n]);
            let staged = dir.run(
                &["decrypt", "-", "restored", "--aad", "é/2026", "--key", &key],
                &wire[..end],
            );
            assert!(!staged.status.success() && !dir.path("restored").exists());
        }
    }
    for opts in [
        &["encrypt", "-", "-", "--key-stdin"][..],
        &["encrypt", "-", "-", "--key", "key", "--passphrase-stdin"],
    ] {
        assert_eq!(dir.run(opts, b"").status.code(), Some(2));
    }
}

#[test]
fn metadata_is_explicitly_unauthenticated_and_never_exposes_key_content() {
    let dir = Dir::new();
    let wire = dir.ok(&["encrypt", "-", "-", "--key", "key"], b"content");
    fs::write(dir.path("w"), &wire).unwrap();
    let text = String::from_utf8(dir.ok(&["inspect", "w"], b"")).unwrap();
    assert!(
        text.contains("Unauthenticated") && text.contains("Frames: 1") && text.contains("0x03")
    );
    let mut wrong = wire;
    *wrong.last_mut().unwrap() ^= 1;
    fs::write(dir.path("w"), &wrong).unwrap();
    assert_eq!(dir.ok(&["inspect", "w"], b""), text.as_bytes());
    assert!(
        !dir.run(&["verify", "w", "--key", "key"], b"")
            .status
            .success()
    );
    let phrase = b"ZZZ-private-example-marker-12345";
    assert_eq!(phrase.len(), 32);
    fs::write(dir.path("raw"), phrase).unwrap();
    let meta = String::from_utf8(dir.ok(&["inspect", "raw"], b"")).unwrap();
    assert!(meta.contains("possible legacy raw key") && !meta.contains("private-example"));
    let env = String::from_utf8(dir.ok(&["inspect", "key"], b"")).unwrap();
    assert!(env.contains("RSPKEY03"));
    let short = dir.run(&["decrypt", "-", "-", "--key", "key", "--aad", ""], &wrong);
    assert!(!short.status.success() && short.stdout.is_empty());
}

#[test]
fn directory_roundtrip_empty_names_unicode_and_failed_publication() {
    let dir = Dir::new();
    for p in ["src", "src/sub", "src/empty"] {
        fs::create_dir(dir.path(p)).unwrap();
    }
    fs::write(dir.path("src/sub/é.txt"), vec![42; 100_000]).unwrap();
    fs::write(dir.path("src/zero"), []).unwrap();
    let wire = dir.ok(
        &[
            "encrypt-dir",
            "src",
            "-",
            "--key",
            "key",
            "--aad",
            "archive",
        ],
        b"",
    );
    dir.ok(
        &["verify-dir", "-", "--key", "key", "--aad", "archive"],
        &wire,
    );
    assert!(
        !dir.run(&["verify", "-", "--key", "key", "--aad", "archive"], &wire)
            .status
            .success()
    );
    dir.ok(
        &[
            "decrypt-dir",
            "-",
            "out",
            "--key",
            "key",
            "--aad",
            "archive",
        ],
        &wire,
    );
    assert!(dir.path("out/empty").is_dir());
    assert_eq!(
        fs::read(dir.path("out/sub/é.txt")).unwrap(),
        vec![42; 100_000]
    );
    assert_eq!(fs::metadata(dir.path("out/zero")).unwrap().len(), 0);
    assert!(
        !dir.run(
            &[
                "decrypt-dir",
                "-",
                "new",
                "--key",
                "key",
                "--aad",
                "archive"
            ],
            &wire[..wire.len() - 1]
        )
        .status
        .success()
    );
    assert!(!dir.path("new").exists());
    let before = fs::read_dir(&dir.0).unwrap().count();
    assert!(
        !dir.run(
            &[
                "decrypt-dir",
                "-",
                "out",
                "--key",
                "key",
                "--aad",
                "archive"
            ],
            &wire
        )
        .status
        .success()
    );
    assert_eq!(
        fs::read_dir(&dir.0).unwrap().count(),
        before,
        "private tree leaked on rename failure"
    );
    fs::hard_link(dir.path("src/zero"), dir.path("src/link")).unwrap();
    assert!(
        !dir.run(&["encrypt-dir", "src", "bad", "--key", "bad.key"], b"")
            .status
            .success()
    );
    assert!(!dir.path("bad").exists() && !dir.path("bad.key").exists());
}

#[test]
fn passphrase_flag_cannot_be_consumed_as_separated_aad() {
    let dir = Dir::new();
    fs::write(dir.path("input"), b"public fixture").unwrap();
    let bad = dir.run(
        &[
            "encrypt",
            "input",
            "wire",
            "--key",
            "key",
            "--aad",
            "--passphrase-stdin",
        ],
        b"test-pass",
    );
    assert_eq!(bad.status.code(), Some(2));
    assert!(!dir.path("key").exists() && !dir.path("wire").exists());
    for (n, aad) in ["--aad=", "--aad=--literal"].iter().enumerate() {
        let (wire, key) = (format!("wire{n}"), format!("key{n}"));
        dir.ok(
            &[
                "encrypt",
                "input",
                &wire,
                aad,
                "--key",
                &key,
                "--passphrase-stdin",
            ],
            b"test-pass",
        );
        assert!(fs::read(dir.path(&key)).unwrap().starts_with(b"RSPKEY02"));
        dir.ok(
            &["verify", &wire, "--passphrase-stdin", "--key", &key, aad],
            b"test-pass",
        );
    }
}

#[test]
fn portable_identity_restore_matches_trusted_public_key() {
    let dir = Dir::new();
    for (generator, magic) in [
        ("keygen-signing", b"RSPSIG02"),
        ("keygen-xwing", b"RSPXID02"),
    ] {
        let path = |suffix: &str| format!("{generator}.{suffix}");
        let (public, private, backup, restored) =
            (path("pk"), path("id"), path("backup"), path("restored"));
        dir.ok(&[generator, &public, &private], &[]);
        assert!(fs::read(dir.path(&private)).unwrap().starts_with(magic));
        dir.ok(
            &[
                "backup-identity",
                &private,
                &backup,
                "--public",
                &public,
                "--passphrase-stdin",
            ],
            b"public fixture",
        );
        let r = dir.run(
            &["restore-identity", &backup, &restored, "--passphrase-stdin"],
            b"incorrect",
        );
        assert!(!r.status.success() && !dir.path(&restored).exists());
        dir.ok(
            &[
                "restore-identity",
                &backup,
                &restored,
                "--passphrase-stdin",
                "--public",
                &public,
            ],
            b"public fixture",
        );
        assert!(fs::read(dir.path(&restored)).unwrap().starts_with(magic));
    }
}

#[test]
fn closed_ciphertext_pipe_removes_the_unusable_recovery_file() {
    let dir = Dir::new();
    fs::write(dir.path("input"), vec![42; 2 * 1024 * 1024]).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_rspa-file"))
        .args(["encrypt", "input", "-", "--key", "key"])
        .current_dir(&dir.0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let result = child.wait_with_output().unwrap();
    assert!(!result.status.success());
    assert!(!dir.path("key").exists());
}
