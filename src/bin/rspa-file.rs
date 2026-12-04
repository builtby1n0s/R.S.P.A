use rspa_record::file;
use std::{
    env,
    ffi::OsString,
    io::{self, BufRead, Read, Write},
    path::Path,
    process::ExitCode,
};

const USAGE: &str = "rspa-file encrypt INPUT ENCRYPTED_OUTPUT --key NEW_KEY_FILE
rspa-file decrypt ENCRYPTED_INPUT RESTORED_OUTPUT --key KEY_FILE

Use --key-stdin in place of --key PATH to read a UTF-8 key file path from standard input.
Encrypts one file up to 65,536 bytes. Use new output filenames.
Keep the generated key file private. You need it to decrypt.";

fn harden_process() -> io::Result<()> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetErrorMode() -> u32;
        fn SetErrorMode(mode: u32) -> u32;
        fn SetDefaultDllDirectories(flags: u32) -> i32;
    }
    // SAFETY: process-local settings take scalar flags. Restrict subsequent DLL
    // searches to System32 and suppress interactive critical-error/WER dialogs.
    unsafe {
        SetErrorMode(GetErrorMode() | 0x0001 | 0x0002);
        if SetDefaultDllDirectories(0x0800) == 0 {
            return Err(io::Error::last_os_error());
        }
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
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        writeln!(io::stdout().lock(), "{USAGE}")?;
        return Ok(ExitCode::SUCCESS);
    }
    let (mode, input, output, key) = match args.as_slice() {
        [mode, input, output, flag, key] if flag == "--key" => (mode, input, output, key.clone()),
        [mode, input, output, flag] if flag == "--key-stdin" => {
            (mode, input, output, key_path_from_stdin()?)
        }
        _ => {
            let _ = writeln!(io::stderr().lock(), "{USAGE}");
            return Ok(ExitCode::from(2));
        }
    };
    if mode == "encrypt" {
        file::encrypt(Path::new(input), Path::new(output), Path::new(&key))?;
    } else if mode == "decrypt" {
        file::decrypt(Path::new(input), Path::new(output), Path::new(&key))?;
    } else {
        let _ = writeln!(io::stderr().lock(), "{USAGE}");
        return Ok(ExitCode::from(2));
    }
    // Both files are already committed. A closed status pipe cannot undo the operation.
    let _ = writeln!(io::stdout().lock(), "Wrote {}", output.to_string_lossy());
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    run().unwrap_or_else(|error| {
        let _ = writeln!(io::stderr().lock(), "rspa-file: {error}");
        ExitCode::FAILURE
    })
}
