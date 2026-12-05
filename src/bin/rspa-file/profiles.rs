use rspa_record::file::{
    self, FileProfile, Passphrase, Recovery, Unlock, seek,
    slots::{self, Credential, Recipient},
};
use std::{
    ffi::{OsStr, OsString},
    io::{self, Error, ErrorKind},
    path::{Path, PathBuf},
};

pub(super) const USAGE: &str = "Opt-in file profiles
rspa-file keygen-xwing PUBLIC PRIVATE
rspa-file keygen-signing PUBLIC PRIVATE
rspa-file keygen-tpm NAME
rspa-file encrypt-epoch INPUT OUTPUT --key NEW_KEY [--bucket BYTES] [RECOVERY]
rspa-file encrypt-slots INPUT OUTPUT --key NEW_KEY SLOTS
rspa-file rewrap-slots OLD_KEY NEW_KEY [--source-passphrase-stdin | --legacy-raw-key] SLOTS
rspa-file verify-slot INPUT --key KEY --slot INDEX [CREDENTIAL]
rspa-file decrypt-slot INPUT OUTPUT --key KEY --slot INDEX [CREDENTIAL]
rspa-file encrypt-seek INPUT OUTPUT --key NEW_KEY [--sign PRIVATE] [RECOVERY]
rspa-file verify-seek INPUT --key KEY (--signer PUBLIC | --allow-unsigned) [UNLOCK]
rspa-file extract INPUT OUTPUT OFFSET LENGTH --key KEY (--signer PUBLIC | --allow-unsigned) [UNLOCK]
rspa-file verify-signature INPUT --signer PUBLIC

RECOVERY is --passphrase-stdin or SLOTS. Omit it for current-user DPAPI.
SLOTS are 1 to 16 ordered entries: --recipient PUBLIC, --tpm-slot NAME, --dpapi-slot,
--dpapi-pin-slot-stdin or --passphrase-slot-stdin.
UNLOCK is --passphrase-stdin, --legacy-raw-key, or --slot INDEX [CREDENTIAL]. Slots start at 0.
CREDENTIAL is --identity PRIVATE, --tpm NAME, --pin-stdin or --passphrase-stdin. Omit it for a DPAPI slot.
Use --key-stdin instead of --key PATH only when no passphrase uses stdin.";

fn usage() -> Error {
    Error::new(
        ErrorKind::InvalidInput,
        "invalid file profile arguments (see rspa-file --help)",
    )
}

type Args<'a> = &'a [OsString];

pub(super) fn name(arg: &OsStr) -> io::Result<&Path> {
    if arg.is_empty() || arg.as_encoded_bytes().starts_with(b"--") {
        return Err(usage());
    }
    Ok(Path::new(arg))
}

// Consume one named option and its value. Optional flags are ordered so an
// unexpected flag always reaches a parser that rejects it.
fn value<'a>(args: &mut Args<'a>, flag: &str) -> io::Result<Option<&'a OsStr>> {
    if args.first().is_none_or(|v| v != flag) {
        return Ok(None);
    }
    let [_, arg, rest @ ..] = *args else {
        return Err(usage());
    };
    name(arg)?;
    *args = rest;
    Ok(Some(arg))
}

pub(super) fn number(arg: &OsStr) -> io::Result<u64> {
    let s = arg.to_str().ok_or_else(usage)?;
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(usage());
    }
    s.parse().map_err(|_| usage())
}

fn needs_secret_stdin(arg: &OsStr) -> bool {
    matches!(
        arg.to_str(),
        Some(
            "--passphrase-stdin"
                | "--passphrase-slot-stdin"
                | "--pin-stdin"
                | "--dpapi-pin-slot-stdin"
        )
    )
}

fn key(args: &mut Args<'_>) -> io::Result<PathBuf> {
    if let Some(path) = value(args, "--key")? {
        return Ok(PathBuf::from(path));
    }
    if let [flag, rest @ ..] = *args
        && flag == "--key-stdin"
        && !rest.iter().any(|v| needs_secret_stdin(v))
    {
        *args = rest;
        return super::key_path_from_stdin().map(PathBuf::from);
    }
    Err(usage())
}

fn recipients(mut args: Args<'_>) -> io::Result<Vec<Recipient>> {
    enum Kind<'a> {
        XWing(&'a Path),
        Dpapi,
        Pin,
        Tpm(&'a str),
        Passphrase,
    }
    let mut kinds = Vec::new();
    let mut uses_stdin = false;
    while let Some((flag, rest)) = args.split_first() {
        if kinds.len() == slots::MAX_SLOTS {
            return Err(usage());
        }
        let kind = if flag == "--recipient" || flag == "--tpm-slot" {
            let (path, tail) = rest.split_first().ok_or_else(usage)?;
            args = tail;
            if flag == "--recipient" {
                Kind::XWing(name(path)?)
            } else {
                Kind::Tpm(path.to_str().ok_or_else(usage)?)
            }
        } else {
            args = rest;
            if flag == "--dpapi-slot" {
                Kind::Dpapi
            } else if (flag == "--passphrase-slot-stdin" || flag == "--dpapi-pin-slot-stdin")
                && !uses_stdin
            {
                uses_stdin = true;
                if flag == "--passphrase-slot-stdin" {
                    Kind::Passphrase
                } else {
                    Kind::Pin
                }
            } else {
                return Err(usage());
            }
        };
        kinds.push(kind);
    }
    if kinds.is_empty() {
        return Err(usage());
    }
    if matches!(kinds.as_slice(), [Kind::Tpm(_)]) {
        eprintln!(
            "Recovery depends on this TPM. Add a separate recovery slot to survive device loss."
        );
    }
    kinds
        .into_iter()
        .map(|kind| {
            Ok(match kind {
                Kind::XWing(p) => Recipient::XWing(p.to_owned()),
                Kind::Dpapi => Recipient::Dpapi,
                Kind::Pin => Recipient::DpapiPin(Passphrase::from_stdin()?),
                Kind::Tpm(alias) => Recipient::Tpm(alias.to_owned()),
                Kind::Passphrase => Recipient::Passphrase(Passphrase::from_stdin()?),
            })
        })
        .collect()
}

pub(super) fn recovery(args: Args<'_>) -> io::Result<Recovery> {
    match args {
        [] => Ok(Recovery::Key(None)),
        [flag] if flag == "--passphrase-stdin" => {
            Ok(Recovery::Key(Some(Passphrase::from_stdin()?)))
        }
        slots => Ok(Recovery::Slots(recipients(slots)?)),
    }
}

fn slot(mut args: Args<'_>) -> io::Result<Unlock> {
    let index = number(value(&mut args, "--slot")?.ok_or_else(usage)?)?;
    if index >= slots::MAX_SLOTS as u64 {
        return Err(usage());
    }
    let credential = match args {
        [] => Credential::Dpapi,
        [flag] if flag == "--passphrase-stdin" => Credential::Passphrase(Passphrase::from_stdin()?),
        [flag, private] if flag == "--identity" => Credential::XWing(name(private)?.to_owned()),
        [flag] if flag == "--pin-stdin" => Credential::DpapiPin(Passphrase::from_stdin()?),
        [flag, alias] if flag == "--tpm" => {
            Credential::Tpm(alias.to_str().ok_or_else(usage)?.to_owned())
        }
        _ => return Err(usage()),
    };
    Ok(Unlock::Slot {
        index: index as usize,
        credential,
    })
}

pub(super) fn unlock(args: Args<'_>) -> io::Result<Unlock> {
    match args {
        [] => Ok(Unlock::Key(None)),
        [flag] if flag == "--legacy-raw-key" => Ok(Unlock::LegacyRaw),
        [flag] if flag == "--passphrase-stdin" => Ok(Unlock::Key(Some(Passphrase::from_stdin()?))),
        args => slot(args),
    }
}

pub(super) fn run(args: &[OsString]) -> Option<io::Result<()>> {
    let (command, args) = args.split_first()?;
    let cmd = command.to_str()?;
    Some(match cmd {
        "keygen-xwing" | "keygen-signing" | "keygen-tpm" | "encrypt-epoch" | "encrypt-slots"
        | "rewrap-slots" | "verify-slot" | "decrypt-slot" | "encrypt-seek" | "verify-seek"
        | "extract" | "verify-signature" => execute(cmd, args),
        _ => return None,
    })
}

fn signer_policy<'a>(options: &mut Args<'a>) -> io::Result<Option<&'a Path>> {
    if let [flag, rest @ ..] = *options
        && flag == "--allow-unsigned"
    {
        *options = rest;
        return Ok(None);
    }
    value(options, "--signer")?.map(Path::new).map(Some).ok_or_else(|| Error::new(
        ErrorKind::InvalidInput, "supply --signer PUBLIC to authenticate the sender or explicitly select --allow-unsigned"))
}

// Keep recipient ordering (the slot index is part of the wire format) while
// accepting common file options wherever they occur after the positionals.
fn order_options(cmd: &str, args: Args<'_>) -> io::Result<Vec<OsString>> {
    let count = match cmd {
        "verify-seek" | "verify-slot" => 1,
        "extract" => 4,
        "encrypt-epoch" | "encrypt-slots" | "encrypt-seek" | "decrypt-slot" | "rewrap-slots" => 2,
        _ => return Ok(args.to_vec()),
    };
    let (paths, opts) = args.split_at_checked(count).ok_or_else(usage)?;
    let mut groups = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    let mut it = opts.iter();
    while let Some(flag) = it.next() {
        let s = flag.to_str().ok_or_else(usage)?;
        let rank = match s {
            "--key" | "--key-stdin" | "--source-passphrase-stdin" => 0,
            "--legacy-raw-key" if cmd == "rewrap-slots" => 0,
            "--bucket" | "--sign" | "--signer" | "--allow-unsigned" => 1,
            "--slot" => 2,
            _ => 3,
        };
        groups[rank].push(flag.clone());
        if matches!(
            s,
            "--key"
                | "--sign"
                | "--signer"
                | "--slot"
                | "--bucket"
                | "--tpm-slot"
                | "--identity"
                | "--tpm"
                | "--recipient"
        ) {
            let arg = it.next().ok_or_else(usage)?;
            name(arg)?;
            groups[rank].push(arg.clone());
        }
    }
    let mut sorted = paths.to_vec();
    sorted.extend(groups.into_iter().flatten());
    Ok(sorted)
}

fn execute(cmd: &str, args: Args<'_>) -> io::Result<()> {
    let ordered = order_options(cmd, args)?;
    let args = ordered.as_slice();
    match (cmd, args) {
        ("keygen-tpm", [alias]) => slots::generate_tpm_key(alias.to_str().ok_or_else(usage)?),
        ("keygen-xwing", [public, private]) => slots::generate_recipient_pair(file::KeyPairPaths {
            public: name(public)?,
            private: name(private)?,
        }),
        ("keygen-signing", [public, private]) => seek::generate_signing_pair(file::KeyPairPaths {
            public: name(public)?,
            private: name(private)?,
        }),
        ("verify-signature", [input, flag, public]) if flag == "--signer" => {
            seek::verify_signature(name(input)?, name(public)?)
        }
        ("rewrap-slots", [old, new, rest @ ..]) => {
            let (old, new) = (name(old)?, name(new)?);
            let (source, rest) = match rest {
                [flag, tail @ ..] if flag == "--source-passphrase-stdin" => {
                    if tail.iter().any(|v| needs_secret_stdin(v)) {
                        return Err(usage());
                    }
                    (Unlock::Key(Some(Passphrase::from_stdin()?)), tail)
                }
                [flag, tail @ ..] if flag == "--legacy-raw-key" => (Unlock::LegacyRaw, tail),
                _ => (Unlock::Key(None), rest),
            };
            slots::rewrap(old, source, new, &recipients(rest)?)
        }
        ("encrypt-epoch" | "encrypt-slots" | "encrypt-seek", [input, output, mut_args @ ..]) => {
            let (input, output) = (name(input)?, name(output)?);
            let mut options = mut_args;
            let key = key(&mut options)?;
            match cmd {
                "encrypt-epoch" => {
                    let bucket = value(&mut options, "--bucket")?
                        .map(number)
                        .transpose()?
                        .unwrap_or(0);
                    let bucket = u32::try_from(bucket).map_err(|_| usage())?;
                    file::encrypt_profile(
                        input,
                        output,
                        &key,
                        FileProfile::Epoch { bucket },
                        recovery(options)?,
                    )
                }
                "encrypt-slots" => file::encrypt_profile(
                    input,
                    output,
                    &key,
                    FileProfile::Stream,
                    Recovery::Slots(recipients(options)?),
                ),
                _ => {
                    let signer = value(&mut options, "--sign")?.map(Path::new);
                    seek::encrypt(input, output, &key, recovery(options)?, signer)
                }
            }
        }
        ("verify-slot", [input, rest @ ..]) => {
            let mut options = rest;
            file::verify_with_recovery(name(input)?, &key(&mut options)?, slot(options)?)
        }
        ("decrypt-slot", [input, output, rest @ ..]) => {
            let mut options = rest;
            file::decrypt_with_recovery(
                name(input)?,
                name(output)?,
                &key(&mut options)?,
                slot(options)?,
            )
        }
        ("verify-seek", [input, rest @ ..]) => {
            let mut options = rest;
            let key = key(&mut options)?;
            let signer = signer_policy(&mut options)?;
            seek::verify(name(input)?, &key, unlock(options)?, signer)
        }
        ("extract", [input, output, offset, length, rest @ ..]) => {
            let mut options = rest;
            let key = key(&mut options)?;
            let signer = signer_policy(&mut options)?;
            let (offset, length) = (number(offset)?, number(length)?);
            seek::extract(
                name(input)?,
                name(output)?,
                &key,
                unlock(options)?,
                signer,
                offset,
                length,
            )
        }
        _ => Err(usage()),
    }
}
