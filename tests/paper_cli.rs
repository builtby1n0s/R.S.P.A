use std::{
    fs,
    io::{self, Write},
    path::PathBuf,
    process::{self, Command, Stdio},
};

struct Files(PathBuf);
impl Files {
    fn new(label: &str) -> Self {
        for n in 0.. {
            let path =
                std::env::temp_dir().join(format!("rspa-paper-{label}-{}-{n}", process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("{e}"),
            }
        }
        unreachable!()
    }
    fn invoke(&self, args: &[&str], pass: Option<&[u8]>, success: bool) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rspa-file"))
            .args(args)
            .current_dir(&self.0)
            .stdin(if pass.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(bytes) = pass {
            child.stdin.take().unwrap().write_all(bytes).unwrap();
        }
        let r = child.wait_with_output().unwrap();
        assert_eq!(
            r.status.success(),
            success,
            "{args:?}: {}",
            String::from_utf8_lossy(&r.stderr)
        );
    }
    fn ok(&self, args: &[&str]) {
        self.invoke(args, None, true);
    }
    fn reject(&self, args: &[&str]) {
        self.invoke(args, None, false);
    }
    fn write(&self, p: &str, b: impl AsRef<[u8]>) {
        fs::write(self.0.join(p), b).unwrap();
    }
    fn read(&self, p: &str) -> Vec<u8> {
        fs::read(self.0.join(p)).unwrap()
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
fn all_three_of_five_subsets_match_independent_fixture() {
    let dir = Files::new("fixture");
    let lines: Vec<_> = include_str!("vectors/paper.txt").lines().collect();
    let names = ["a", "b", "c", "d", "e"];
    for (i, name) in names.iter().enumerate() {
        dir.write(
            name,
            format!("{}\r\n{}\r\n", lines[1 + 2 * i], lines[2 + 2 * i]),
        );
    }
    let expected = format!("{}\n", lines[0]);
    dir.write("raw", (0u8..32).collect::<Vec<_>>());
    dir.reject(&["paper-export", "raw", "reference"]);
    dir.ok(&["paper-export", "raw", "reference", "--legacy-raw-key"]);
    assert_eq!(dir.read("reference"), expected.as_bytes());
    for a in 0..3 {
        for b in a + 1..4 {
            for c in b + 1..5 {
                let paths = [names[c], names[a], names[b]];
                dir.ok(&["recover-key", "new.key", paths[0], paths[1], paths[2]]);
                dir.ok(&["paper-export", "new.key", "new.txt"]);
                assert_eq!(dir.read("new.txt"), expected.as_bytes());
                for file in ["new.txt", "new.key"] {
                    fs::remove_file(dir.0.join(file)).unwrap();
                }
            }
        }
    }
    dir.reject(&["recover-key", "new.key", "a", "b"]);
    dir.reject(&["recover-key", "new.key", "a", "b", "b"]);
    dir.write("changed", format!("{}\n{}\n", lines[11], lines[12]));
    dir.reject(&["recover-key", "new.key", "a", "b", "changed"]);
    dir.reject(&["recover-key", "new.key", "a", "b", "c", "changed"]);
    assert!(!dir.0.join("new.key").try_exists().unwrap());
    dir.write("uppercase", lines[0].to_ascii_uppercase());
    dir.ok(&["paper-import", "uppercase", "valid.key"]);
    let mut mixed = lines[0].to_string();
    mixed.replace_range(..1, "R");
    dir.write("mixed", mixed);
    dir.reject(&["paper-import", "mixed", "bad.key"]);
    assert!(!dir.0.join("bad.key").try_exists().unwrap());
}

#[test]
fn threshold_bounds_and_sixteen_of_sixteen_recovery() {
    let dir = Files::new("bounds");
    dir.write("raw", [17; 32]);
    let names: Vec<String> = (1..=17).map(|i| format!("share-{i}")).collect();
    let mut args = vec!["split-key", "raw", "16"];
    args.extend(names[..16].iter().map(String::as_str));
    args.push("--legacy-raw-key");
    dir.ok(&args);
    let mut recover = vec!["recover-key", "new.key"];
    recover.extend(names[..15].iter().map(String::as_str));
    dir.reject(&recover);
    recover.push(&names[15]);
    dir.ok(&recover);
    dir.ok(&["paper-export", "raw", "original", "--legacy-raw-key"]);
    dir.ok(&["paper-export", "new.key", "recovered"]);
    assert_eq!(dir.read("original"), dir.read("recovered"));
    for k in ["0", "1", "3", "17", "255"] {
        dir.reject(&[
            "split-key",
            "raw",
            k,
            "fresh-a",
            "fresh-b",
            "--legacy-raw-key",
        ]);
    }
    args.insert(args.len() - 1, &names[16]);
    dir.reject(&args);
    assert!(!dir.0.join("fresh-a").try_exists().unwrap());
    assert!(!dir.0.join(&names[16]).try_exists().unwrap());
}

#[test]
fn private_shares_and_paper_recover_real_recipient_backup() {
    let dir = Files::new("backup");
    dir.write("input", b"recovery from offline copies");
    dir.ok(&[
        "encrypt-slots",
        "input",
        "backup",
        "--key",
        "slots",
        "--dpapi-slot",
    ]);
    let command = [
        "split-key",
        "slots",
        "3",
        "a",
        "b",
        "c",
        "d",
        "e",
        "--slot",
        "0",
    ];
    dir.ok(&command);
    dir.ok(&[
        "split-key",
        "slots",
        "3",
        "v",
        "w",
        "x",
        "y",
        "z",
        "--slot",
        "0",
    ]);
    dir.reject(&["recover-key", "bad", "a", "b", "x"]);
    dir.reject(&["recover-key", "bad", "a", "b", "c", "x"]);
    let mut edit = dir.read("c");
    edit[20] ^= 1;
    dir.write("typo", edit);
    dir.reject(&["recover-key", "bad", "a", "b", "typo"]);
    assert!(!dir.0.join("bad").try_exists().unwrap());
    dir.write("existing", b"keep");
    dir.reject(&["split-key", "slots", "2", "new", "existing", "--slot", "0"]);
    assert!(!dir.0.join("new").try_exists().unwrap());
    assert_eq!(dir.read("existing"), b"keep");
    dir.invoke(
        &[
            "recover-key",
            "portable",
            "e",
            "a",
            "d",
            "c",
            "b",
            "--passphrase-stdin",
        ],
        Some(b"public test fixture"),
        true,
    );
    dir.invoke(
        &["paper-export", "portable", "paper", "--passphrase-stdin"],
        Some(b"public test fixture"),
        true,
    );
    dir.ok(&["paper-import", "paper", "restored-slot", "--dpapi-slot"]);
    dir.ok(&[
        "decrypt-slot",
        "backup",
        "restored",
        "--key",
        "restored-slot",
        "--slot",
        "0",
    ]);
    assert_eq!(dir.read("input"), dir.read("restored"));
}
