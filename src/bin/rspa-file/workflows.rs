use rspa_record::file::{
    self, archive,
    workflows::{self, Release},
};
use std::{
    ffi::OsString,
    io::{self, IsTerminal, Write},
    path::Path,
    process::ExitCode,
};

pub(super) const USAGE: &str = "rspa-file inspect FILE
rspa-file encrypt INPUT|- OUTPUT|- --key NEW_KEY [--aad TEXT] [--passphrase-stdin]
rspa-file decrypt INPUT|- OUTPUT|- --key KEY [--aad TEXT] [--release whole|chunks] [UNLOCK]
rspa-file verify INPUT|- --key KEY [--aad TEXT] [UNLOCK]
rspa-file encrypt-dir DIRECTORY OUTPUT|- --key NEW_KEY [--aad TEXT] [--passphrase-stdin]
rspa-file decrypt-dir INPUT|- NEW_DIRECTORY --key KEY [--aad TEXT] [UNLOCK]
rspa-file verify-dir INPUT|- --key KEY [--aad TEXT] [UNLOCK]
UNLOCK is --passphrase-stdin or --legacy-raw-key. --key-stdin reads a key path.
Use --aad=TEXT for an empty value or text beginning with --.\nOnly one input may use stdin. Binary '-' endpoints require redirection.
Whole-file stdout waits for authenticated EOF. --release chunks can emit a verified prefix on failure.";

fn usage() -> io::Result<ExitCode> {
    writeln!(
        io::stderr().lock(),
        "Invalid workflow arguments. See rspa-file --help."
    )?;
    Ok(ExitCode::from(2))
}

pub(super) fn run(args: &[OsString]) -> Option<io::Result<ExitCode>> {
    let cmd = args.first()?.to_str()?;
    if !matches!(
        cmd,
        "inspect" | "encrypt" | "decrypt" | "verify" | "encrypt-dir" | "decrypt-dir" | "verify-dir"
    ) {
        return None;
    }
    Some(execute(cmd, &args[1..]))
}

fn execute(cmd: &str, args: &[OsString]) -> io::Result<ExitCode> {
    if cmd == "inspect" {
        let [path] = args else { return usage() };
        workflows::inspect(Path::new(path), &mut io::stdout().lock())?;
        return Ok(ExitCode::SUCCESS);
    }
    let verify = matches!(cmd, "verify" | "verify-dir");
    let writing = matches!(cmd, "encrypt" | "encrypt-dir");
    let count = if verify { 1 } else { 2 };
    let Some((paths, options)) = args.split_at_checked(count) else {
        return usage();
    };
    if paths
        .iter()
        .any(|p| p.is_empty() || p.as_encoded_bytes().starts_with(b"--"))
    {
        return usage();
    }
    let src = (paths[0] != "-").then(|| Path::new(&paths[0]));
    let dst = paths.get(1).filter(|p| *p != "-").map(Path::new);
    let mut key = None;
    let (mut key_stdin, mut portable, mut legacy) = (false, false, false);
    let (mut aad, mut release) = (None, None);
    let mut flags = options.iter();
    while let Some(flag) = flags.next() {
        match flag.to_str() {
            Some("--key") if key.is_none() => {
                let Some(value) = flags.next() else {
                    return usage();
                };
                if value.is_empty() || value == "-" || value.as_encoded_bytes().starts_with(b"--") {
                    return usage();
                }
                key = Some(value.clone());
            }
            Some("--key-stdin") if !key_stdin => key_stdin = true,
            Some("--legacy-raw-key") if !legacy && !writing => legacy = true,
            Some("--passphrase-stdin") if !portable => portable = true,
            Some("--aad") if aad.is_none() => {
                let Some(value) = flags.next().and_then(|v| v.to_str()) else {
                    return usage();
                };
                if value.starts_with("--") {
                    return usage();
                }
                aad = Some(value);
            }
            Some(option) if option.starts_with("--aad=") && aad.is_none() => {
                aad = option.strip_prefix("--aad=");
            }
            Some("--release") if cmd == "decrypt" && dst.is_none() && release.is_none() => {
                release = match flags.next().and_then(|x| x.to_str()) {
                    Some("chunks") => Some(Release::Chunks),
                    Some("whole") => Some(Release::Whole),
                    _ => return usage(),
                };
            }
            _ => return usage(),
        }
    }
    if key.is_some() == key_stdin
        || (portable && (legacy || key_stdin))
        || (src.is_none()
            && (portable || key_stdin || cmd == "encrypt-dir" || io::stdin().is_terminal()))
        || (!verify && dst.is_none() && (cmd == "decrypt-dir" || io::stdout().is_terminal()))
    {
        return usage();
    }
    let key = if key_stdin {
        super::key_path_from_stdin()?
    } else {
        key.unwrap()
    };
    let key = Path::new(&key);
    let pass = portable.then(file::Passphrase::from_stdin).transpose()?;
    if writing {
        if cmd == "encrypt-dir" {
            archive::encrypt(src.expect("directory checked"), dst, key, pass, aad)?;
        } else if let (Some(src), Some(dst), None) = (src, dst, aad) {
            file::encrypt_with_recovery(src, dst, key, pass)?;
        } else {
            workflows::encrypt(src, dst, key, pass, aad)?;
        }
    } else {
        let unlock = if legacy {
            file::Unlock::LegacyRaw
        } else {
            file::Unlock::Key(pass)
        };
        match cmd {
            "decrypt" => workflows::decrypt(
                src,
                dst,
                key,
                unlock,
                aad,
                release.unwrap_or(Release::Whole),
            )?,
            "verify" => workflows::verify(src, key, unlock, aad)?,
            "verify-dir" => archive::verify(src, key, unlock, aad)?,
            "decrypt-dir" => {
                archive::decrypt(src, dst.expect("destination checked"), key, unlock, aad)?
            }
            _ => unreachable!(),
        }
    }
    // Binary output must never be interleaved with status text.
    if verify {
        let _ = writeln!(
            io::stdout().lock(),
            "Verified {}",
            file::terminal_path(Path::new(&paths[0]))
        );
    } else if let Some(path) = dst {
        let _ = writeln!(io::stdout().lock(), "Wrote {}", file::terminal_path(path));
    }
    Ok(ExitCode::SUCCESS)
}
