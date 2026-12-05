use rspa_record::file;
#[path = "rspa-file/paper.rs"]
mod paper;
#[path = "rspa-file/profiles.rs"]
mod profiles;
#[path = "rspa-file/workflows.rs"]
mod workflows;
use std::{
    env,
    ffi::OsString,
    io::{self, BufRead, Read, Write},
    path::Path,
    process::ExitCode,
};

const USAGE: &str =
    "rspa-file rewrap-key OLD_KEY NEW_PORTABLE_KEY [--legacy-raw-key] --passphrase-stdin
rspa-file rotate-passphrase OLD_PORTABLE_KEY NEW_PORTABLE_KEY --passphrases-stdin
rspa-file migrate-file-key OLD_DPAPI BACKUP NEW_KEY [--directory] [--aad TEXT] | [--signer PUBLIC | --allow-unsigned]
rspa-file backup-identity LOCAL_ID PORTABLE_ID --passphrase-stdin [--public TRUSTED_PUBLIC]
rspa-file restore-identity PORTABLE_ID LOCAL_ID --passphrase-stdin
Default recovery uses the current Windows profile. Use a portable passphrase for an independent backup.
Rotation keeps the same file master. Old envelopes still work with the old passphrase.
Passphrase stdin reads exact bytes. Use UTF-8 without a BOM and avoid shell echo or trailing spaces.";

fn harden_process() -> io::Result<()> {
    unsafe extern "C" {
        fn rspa_harden_process() -> u32;
    }
    // SAFETY: process-local Win32 policy update with no borrowed pointers.
    let error = unsafe { rspa_harden_process() };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    Ok(())
}

fn key_path_from_stdin() -> io::Result<OsString> {
    let mut path = String::new();
    // 32,767 UTF-16 units fit within this UTF-8 byte bound.
    let bound = 4 * 32_767 + 3;
    io::stdin().lock().take(bound).read_line(&mut path)?;
    let value = path.trim_end_matches(['\r', '\n']);
    if value.is_empty() || path.len() as u64 == bound || value.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid key file path on stdin",
        ));
    }
    Ok(value.into())
}

fn run() -> io::Result<ExitCode> {
    harden_process()?;
    let args: Vec<_> = env::args_os().skip(1).collect();
    if matches!(args.as_slice(), [flag] | [_, flag] if flag == "--help" || flag == "-h") {
        writeln!(
            io::stdout().lock(),
            "{USAGE}\n\n{}\n\n{}\n\n{}",
            workflows::USAGE,
            profiles::USAGE,
            paper::USAGE
        )?;
        return Ok(ExitCode::SUCCESS);
    }
    match args.as_slice() {
        [op, old, new, rest @ ..] if op == "backup-identity" || op == "restore-identity" => {
            let public = match rest {
                [pass] if pass == "--passphrase-stdin" => None,
                [pass, flag, path] if pass == "--passphrase-stdin" && flag == "--public" => {
                    Some(profiles::name(path)?)
                }
                [flag, path, pass] if pass == "--passphrase-stdin" && flag == "--public" => {
                    Some(profiles::name(path)?)
                }
                _ => return Err(io::ErrorKind::InvalidInput.into()),
            };
            file::transfer_identity(
                profiles::name(old)?,
                profiles::name(new)?,
                file::Passphrase::from_stdin()?,
                op == "restore-identity",
                public,
            )?;
            return Ok(ExitCode::SUCCESS);
        }
        [op, old, backup, new, rest @ ..] if op == "migrate-file-key" => {
            let mut directory = false;
            let mut aad = None;
            let mut signer = None;
            let mut flags = rest.iter();
            while let Some(flag) = flags.next() {
                match flag.to_str() {
                    Some("--directory") if !directory => directory = true,
                    Some("--aad") if aad.is_none() => {
                        aad = Some(
                            flags
                                .next()
                                .and_then(|v| v.to_str())
                                .filter(|s| !s.starts_with("--"))
                                .ok_or(io::ErrorKind::InvalidInput)?,
                        )
                    }
                    Some(s) if aad.is_none() && s.starts_with("--aad=") => {
                        aad = s.strip_prefix("--aad=")
                    }
                    Some("--signer") if signer.is_none() => {
                        signer = Some(Some(profiles::name(
                            flags.next().ok_or(io::ErrorKind::InvalidInput)?,
                        )?))
                    }
                    Some("--allow-unsigned") if signer.is_none() => signer = Some(None),
                    _ => return Err(io::ErrorKind::InvalidInput.into()),
                }
            }
            let evidence = match (signer, directory, aad) {
                (Some(trusted_signer), false, None) => {
                    file::MigrationBackup::Seek { trusted_signer }
                }
                (None, true, aad) => file::MigrationBackup::Directory(aad),
                (None, false, aad) => file::MigrationBackup::File(aad),
                _ => return Err(io::ErrorKind::InvalidInput.into()),
            };
            file::migrate_file_key(
                profiles::name(old)?,
                profiles::name(backup)?,
                profiles::name(new)?,
                evidence,
            )?;
            return Ok(ExitCode::SUCCESS);
        }
        _ => (),
    }
    if let Some(result) = workflows::run(&args) {
        return result;
    }
    if let Some(result) = paper::run(&args) {
        result?;
        return Ok(ExitCode::SUCCESS);
    }
    if let [mode, old, new, flag] = args.as_slice()
        && mode == "rotate-passphrase"
        && flag == "--passphrases-stdin"
    {
        let (previous, next) = file::Passphrase::pair_from_stdin()?;
        file::rotate_passphrase(Path::new(old), previous, Path::new(new), next)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(result) = profiles::run(&args) {
        result?;
        return Ok(ExitCode::SUCCESS);
    }
    if let [mode, old, new, flags @ ..] = args.as_slice()
        && mode == "rewrap-key"
        && flags.iter().filter(|s| *s == "--passphrase-stdin").count() == 1
        && flags.iter().filter(|s| *s == "--legacy-raw-key").count() <= 1
        && flags
            .iter()
            .all(|s| s == "--passphrase-stdin" || s == "--legacy-raw-key")
    {
        let credential = if flags.iter().any(|s| s == "--legacy-raw-key") {
            file::Unlock::LegacyRaw
        } else {
            file::Unlock::Key(None)
        };
        file::rewrap_key_with(
            profiles::name(old)?,
            credential,
            profiles::name(new)?,
            file::Passphrase::from_stdin()?,
        )?;
        let _ = writeln!(
            io::stdout().lock(),
            "Wrote {}",
            file::terminal_path(Path::new(new))
        );
        return Ok(ExitCode::SUCCESS);
    }
    let _ = writeln!(io::stderr().lock(), "{USAGE}");
    Ok(ExitCode::from(2))
}

fn main() -> ExitCode {
    run().unwrap_or_else(|error| {
        let _ = writeln!(io::stderr().lock(), "rspa-file: {error}");
        ExitCode::FAILURE
    })
}
