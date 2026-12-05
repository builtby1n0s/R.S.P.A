use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{self, Command, Output, Stdio},
};

struct Files(PathBuf);

impl Files {
    fn new(label: &str) -> Self {
        for attempt in 0.. {
            let path = std::env::temp_dir()
                .join(format!("rspa-profiles-{}-{label}-{attempt}", process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create test directory: {e}"),
            }
        }
        unreachable!()
    }

    fn run(&self, args: &[&str], stdin: Option<&[u8]>) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rspa-file"))
            .current_dir(&self.0)
            .args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(bytes) = stdin {
            child.stdin.take().unwrap().write_all(bytes).unwrap();
        }
        child.wait_with_output().unwrap()
    }

    fn ok(&self, args: &[&str], stdin: Option<&[u8]>) {
        let result = self.run(args, stdin);
        assert!(
            result.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    fn rejects(&self, args: &[&str]) {
        assert!(!self.run(args, None).status.success(), "accepted {args:?}");
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(Path::new(name))
    }
}
impl Drop for Files {
    fn drop(&mut self) {
        for entry in fs::read_dir(&self.0).unwrap() {
            fs::remove_file(entry.unwrap().path()).unwrap();
        }
        fs::remove_dir(&self.0).unwrap();
    }
}

#[test]
fn rotate_portable_passphrases_preserves_backup_and_existing_keys() {
    let files = Files::new("rotation");
    fs::write(files.path("clear"), b"portable backup").unwrap();
    files.ok(
        &[
            "encrypt",
            "clear",
            "backup",
            "--key",
            "old",
            "--passphrase-stdin",
        ],
        Some(b"first"),
    );
    let before = fs::read(files.path("backup")).unwrap();
    let old = fs::read(files.path("old")).unwrap();
    assert_eq!(
        u64::from_be_bytes(old[17..25].try_into().unwrap()),
        256 << 20
    );
    let rotate = ["rotate-passphrase", "old", "new", "--passphrases-stdin"];
    for malformed in [
        b"wrong\nsecond".as_slice(),
        b"first",
        b"first\n",
        b"first\nsecond\nthird",
    ] {
        assert!(!files.run(&rotate, Some(malformed)).status.success());
        assert!(!files.path("new").try_exists().unwrap());
    }
    files.ok(&rotate, Some(b"first\r\nsecond\r\n"));
    let new = fs::read(files.path("new")).unwrap();
    assert_ne!(&new[25..41], &old[25..41]);
    assert!(!files.run(&rotate, Some(b"first\nthird")).status.success());
    assert_eq!(fs::read(files.path("new")).unwrap(), new);
    assert_eq!(fs::read(files.path("old")).unwrap(), old);
    assert_eq!(fs::read(files.path("backup")).unwrap(), before);
    let verify = ["verify", "backup", "--key", "new", "--passphrase-stdin"];
    assert!(!files.run(&verify, Some(b"first")).status.success());
    files.ok(
        &["verify", "backup", "--key", "old", "--passphrase-stdin"],
        Some(b"first"),
    );
    files.ok(
        &[
            "decrypt",
            "backup",
            "recovered",
            "--key",
            "new",
            "--passphrase-stdin",
        ],
        Some(b"second"),
    );
    assert_eq!(
        fs::read(files.path("recovered")).unwrap(),
        b"portable backup"
    );
}

#[test]
fn pin_slot_requires_the_user_secret_and_windows_account_context() {
    let files = Files::new("pin");
    fs::write(files.path("clear"), b"local backed-up content").unwrap();
    files.ok(
        &[
            "encrypt-slots",
            "clear",
            "backup",
            "--key",
            "slots",
            "--dpapi-pin-slot-stdin",
        ],
        Some(b"example user secret"),
    );
    let restore = [
        "decrypt-slot",
        "backup",
        "out",
        "--key",
        "slots",
        "--slot",
        "0",
        "--pin-stdin",
    ];
    assert!(!files.run(&restore, Some(b"incorrect")).status.success());
    files.rejects(&restore[..restore.len() - 1]);
    assert!(!files.path("out").try_exists().unwrap());
    files.ok(&restore, Some(b"example user secret"));
    assert_eq!(
        fs::read(files.path("out")).unwrap(),
        b"local backed-up content"
    );
    fs::remove_file(files.path("out")).unwrap();
    let mut slots = fs::read(files.path("slots")).unwrap();
    assert_eq!(slots[33], 6);
    slots[38] ^= 1; // First byte of the PIN salt.
    fs::write(files.path("slots"), slots).unwrap();
    assert!(
        !files
            .run(&restore, Some(b"example user secret"))
            .status
            .success()
    );
    assert!(!files.path("out").try_exists().unwrap());
}

#[test]
fn epoch_rollover_with_padding_and_three_recovery_methods() {
    let files = Files::new("epoch");
    let pass = Some(b"public CLI fixture\r\n".as_slice());
    let clear: Vec<u8> = (0usize..251 * 1024 + 1)
        .map(|i| (i ^ (i >> 7)) as u8)
        .collect();
    fs::write(files.path("input"), &clear).unwrap();
    files.ok(
        &["keygen-xwing", "recipient.public", "recipient.private"],
        None,
    );
    files.ok(
        &[
            "encrypt-epoch",
            "input",
            "backup",
            "--key",
            "envelope",
            "--bucket",
            "256",
            "--recipient",
            "recipient.public",
            "--dpapi-slot",
            "--passphrase-slot-stdin",
        ],
        pass,
    );
    let wire = fs::read(files.path("backup")).unwrap();
    assert_eq!(&wire[..8], b"RSPSTR02");
    assert_eq!(wire.len(), 36 + 1025 * (4 + 73 + 256));
    assert!(
        fs::read(files.path("envelope"))
            .unwrap()
            .starts_with(b"RSPSLT01")
    );
    files.ok(
        &["verify-slot", "backup", "--key-stdin", "--slot", "1"],
        Some(b"envelope\n"),
    );
    files.ok(
        &[
            "verify-slot",
            "backup",
            "--key",
            "envelope",
            "--slot",
            "2",
            "--passphrase-stdin",
        ],
        pass,
    );
    files.ok(
        &[
            "decrypt-slot",
            "backup",
            "restored",
            "--key",
            "envelope",
            "--slot",
            "0",
            "--identity",
            "recipient.private",
        ],
        None,
    );
    assert_eq!(fs::read(files.path("restored")).unwrap(), clear);
    files.rejects(&[
        "decrypt-slot",
        "backup",
        "bad",
        "--key",
        "envelope",
        "--slot",
        "0",
    ]);
    files.rejects(&["verify-slot", "backup", "--key", "envelope", "--slot", "16"]);
    files.rejects(&[
        "verify-slot",
        "backup",
        "--key-stdin",
        "--slot",
        "2",
        "--passphrase-stdin",
    ]);
    assert!(!files.path("bad").exists());
}

#[test]
fn signed_seek_archive_validates_the_signer_and_selected_range() {
    let files = Files::new("seek");
    let clear: Vec<_> = (0usize..150_000).map(|i| (i ^ (i >> 8)) as u8).collect();
    fs::write(files.path("in"), &clear).unwrap();
    files.ok(&["keygen-signing", "sender.public", "sender.private"], None);
    files.ok(
        &[
            "encrypt-seek",
            "in",
            "archive",
            "--key",
            "slots",
            "--sign",
            "sender.private",
            "--dpapi-slot",
        ],
        None,
    );
    files.ok(
        &["verify-signature", "archive", "--signer", "sender.public"],
        None,
    );
    files.ok(
        &[
            "verify-seek",
            "archive",
            "--key",
            "slots",
            "--signer",
            "sender.public",
            "--slot",
            "0",
        ],
        None,
    );
    files.ok(
        &[
            "extract",
            "archive",
            "range",
            "65530",
            "18",
            "--key",
            "slots",
            "--signer",
            "sender.public",
            "--slot",
            "0",
        ],
        None,
    );
    assert_eq!(fs::read(files.path("range")).unwrap(), &clear[65530..65548]);
    files.rejects(&[
        "extract", "archive", "bad", "0", "1", "--key", "slots", "--slot", "0",
    ]);
    files.rejects(&[
        "extract",
        "archive",
        "bad",
        "18446744073709551615",
        "1",
        "--key",
        "slots",
        "--signer",
        "sender.public",
        "--slot",
        "0",
    ]);
    files.ok(
        &["encrypt-seek", "in", "unsigned", "--key", "unsigned.key"],
        None,
    );
    files.rejects(&["verify-seek", "unsigned", "--key", "unsigned.key"]);
    files.ok(
        &[
            "verify-seek",
            "unsigned",
            "--allow-unsigned",
            "--key",
            "unsigned.key",
        ],
        None,
    );
    files.rejects(&[
        "verify-seek",
        "unsigned",
        "--key",
        "unsigned.key",
        "--signer",
        "sender.public",
    ]);
    let mut wire = fs::read(files.path("archive")).unwrap();
    wire[41 + 25] ^= 1;
    fs::write(files.path("archive"), wire).unwrap();
    files.rejects(&["verify-signature", "archive", "--signer", "sender.public"]);
    files.rejects(&[
        "extract",
        "archive",
        "bad",
        "0",
        "1",
        "--key",
        "slots",
        "--signer",
        "sender.public",
        "--slot",
        "0",
    ]);
    assert!(!files.path("bad").exists());
}

#[test]
fn existing_backup_and_default_stream_recover_with_recipient_slots() {
    let files = Files::new("rewrap");
    fs::write(files.path("input"), b"existing portable backup").unwrap();
    let pass = Some(b"public passphrase\n".as_slice());
    files.ok(
        &[
            "encrypt",
            "input",
            "existing",
            "--key",
            "portable",
            "--passphrase-stdin",
        ],
        pass,
    );
    let original = fs::read(files.path("existing")).unwrap();
    files.ok(
        &[
            "rewrap-slots",
            "portable",
            "issued",
            "--source-passphrase-stdin",
            "--dpapi-slot",
        ],
        pass,
    );
    files.ok(
        &[
            "decrypt-slot",
            "existing",
            "restored",
            "--key",
            "issued",
            "--slot",
            "0",
        ],
        None,
    );
    assert_eq!(fs::read(files.path("existing")).unwrap(), original);
    assert_eq!(
        fs::read(files.path("restored")).unwrap(),
        b"existing portable backup"
    );
    files.ok(
        &[
            "encrypt-slots",
            "input",
            "new",
            "--key",
            "envelope",
            "--dpapi-slot",
        ],
        None,
    );
    assert!(
        fs::read(files.path("new"))
            .unwrap()
            .starts_with(b"RSPAFS01")
    );
    files.ok(
        &["verify-slot", "new", "--key", "envelope", "--slot", "0"],
        None,
    );
    files.rejects(&[
        "rewrap-slots",
        "portable",
        "bad",
        "--source-passphrase-stdin",
        "--passphrase-slot-stdin",
    ]);
    files.rejects(&[
        "encrypt-epoch",
        "input",
        "bad",
        "--key",
        "badkey",
        "--bucket",
        "255",
    ]);
    files.rejects(&[
        "encrypt-slots",
        "input",
        "bad",
        "--key",
        "badkey",
        "--passphrase-stdin",
        "secret",
    ]);
    files.rejects(&[
        "encrypt-seek",
        "input",
        "bad",
        "--key",
        "badkey",
        "--bucket",
        "512",
    ]);
    assert!(!files.path("bad").exists() && !files.path("badkey").exists());
}
