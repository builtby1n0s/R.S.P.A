use super::profiles::{name, number, recovery, unlock};
use rspa_record::file::paper;
use std::{ffi::OsString, io, path::Path};

pub(super) const USAGE: &str = "Paper and threshold recovery
rspa-file paper-export KEY NEW_PAPER [UNLOCK]
rspa-file paper-import PAPER NEW_KEY [RECOVERY]
rspa-file split-key KEY THRESHOLD NEW_SHARE... [UNLOCK]
rspa-file recover-key NEW_KEY SHARE... [RECOVERY]

Use 2 to 16 distinct share paths. Paper keys and shares are secret.
Put credentials after the paths. UNLOCK and RECOVERY match the file-profile commands.";

fn paths(args: &[OsString]) -> io::Result<(Vec<&Path>, &[OsString])> {
    let n = args
        .iter()
        .position(|s| s.as_encoded_bytes().starts_with(b"--"))
        .unwrap_or(args.len());
    if !(2..=paper::MAX_SHARES).contains(&n) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected 2 to 16 share paths",
        ));
    }
    Ok((
        args[..n]
            .iter()
            .map(|s| name(s))
            .collect::<io::Result<_>>()?,
        &args[n..],
    ))
}

fn execute(cmd: &str, args: &[OsString]) -> io::Result<()> {
    match (cmd, args) {
        ("paper-export", [key, paper, opts @ ..]) => {
            paper::export(name(key)?, name(paper)?, unlock(opts)?)
        }
        ("paper-import", [paper, key, opts @ ..]) => {
            paper::import(name(paper)?, name(key)?, recovery(opts)?)
        }
        ("split-key", [key, threshold, rest @ ..]) => {
            let (outputs, opts) = paths(rest)?;
            let threshold = u8::try_from(number(threshold)?).map_err(io::Error::other)?;
            paper::split(name(key)?, threshold, &outputs, unlock(opts)?)
        }
        ("recover-key", [key, rest @ ..]) => {
            let (inputs, opts) = paths(rest)?;
            paper::recover(&inputs, name(key)?, recovery(opts)?)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid paper recovery arguments (see rspa-file --help)",
        )),
    }
}

pub(super) fn run(args: &[OsString]) -> Option<io::Result<()>> {
    let (cmd, rest) = args.split_first()?;
    let cmd = cmd.to_str()?;
    matches!(
        cmd,
        "paper-export" | "paper-import" | "split-key" | "recover-key"
    )
    .then(|| execute(cmd, rest))
}
