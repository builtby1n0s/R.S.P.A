//! Deterministic, bounded directory archives inside a domain-separated RSPAFS01 stream.
use super::{
    Passphrase, Unlock, check_eof, disk_file, load_opener, ordinary_name, reader, workflows,
};
use crate::ffi::{
    FileMode,
    archive_io::{self, Kind},
};
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};
use workflows::{copy_private, invalid};

const MAGIC: &[u8; 8] = b"RSPDIR01";
const MAX_ENTRIES: usize = 4096;
const MAX_DEPTH: usize = 32;
const MAX_PATH_BYTES: usize = 1024;
const MAX_LEAF: usize = 255;
const MAX_CLEAR: u64 = super::MAX_FILE_PLAINTEXT;
const END: u8 = 0;
const DIRECTORY: u8 = 1;
const FILE: u8 = 2;

mod names;
use names::{NameArena, PrivatePath, WindowsName};

fn check_name(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name.len() > MAX_LEAF
        || !ordinary_name(OsStr::new(name))
        || name
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return Err(invalid("unsupported archive member name"));
    }
    Ok(())
}

fn pack_dir(
    dir: &File,
    relative: &PrivatePath,
    arena: &mut NameArena,
    depth: usize,
    total: &mut usize,
    out: &mut dyn Write,
) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(invalid("archive directory nesting limit"));
    }
    let mut entries = BTreeMap::new();
    let mut names = std::collections::BTreeSet::new();
    while let Some((name, attrs)) = archive_io::next(dir)? {
        if name == "." || name == ".." {
            continue;
        }
        if attrs & (0x400 | 0x40) != 0 {
            return Err(invalid("archive source contains a reparse point or device"));
        }
        let name = name
            .into_string()
            .map_err(|_| invalid("archive names must be valid Unicode"))?;
        let mut text = name;
        let name = check_name(&text).and_then(|_| arena.insert(&text));
        crate::ffi::wipe_text(&mut text);
        let name = name?;
        if !names.insert(WindowsName(name.clone())) {
            return Err(invalid("case-insensitive archive name collision"));
        }
        *total += 1;
        if *total > MAX_ENTRIES {
            return Err(invalid("archive entry limit"));
        }
        if entries.insert(name, attrs & 0x10 != 0).is_some() {
            return Err(invalid("duplicate archive entry"));
        }
    }
    for (name, directory) in entries {
        let child = arena.join(relative, &name)?;
        let kind = if directory {
            Kind::SourceDirectory
        } else {
            Kind::SourceFile
        };
        let mut handle = name.with(|s| archive_io::open(dir, Path::new(s), kind))?;
        out.write_all(&[if directory { DIRECTORY } else { FILE }])?;
        name.with(|s| {
            out.write_all(&(s.len() as u16).to_be_bytes())?;
            out.write_all(s.as_bytes())
        })?;
        if directory {
            pack_dir(&handle, &child, arena, depth + 1, total, out)?;
        } else {
            let size = handle.metadata()?.len();
            super::check_file_capacity(size)?;
            out.write_all(&size.to_be_bytes())?;
            let copied = copy_private(&mut (&mut handle).take(size), out)?;
            if copied != size {
                return Err(invalid("source file shortened"));
            }
            check_eof(&mut handle)?;
        }
    }
    out.write_all(&[END])
}

fn pack(root: &File, out: &mut dyn Write) -> io::Result<()> {
    out.write_all(MAGIC)?;
    let mut arena = NameArena::default();
    let empty = arena.insert("")?;
    pack_dir(root, &empty, &mut arena, 0, &mut 0, out)
}

pub fn encrypt(
    root: &Path,
    output: Option<&Path>,
    key: &Path,
    pass: Option<Passphrase>,
    aad: Option<&str>,
) -> io::Result<()> {
    archive_io::reserve_name_memory();
    let root = disk_file(root, FileMode::ReadDirectory)?;
    workflows::encrypt_with(output, key, pass, &workflows::context(aad, true)?, |out| {
        pack(&root, out)
    })
}

struct Entry {
    path: PrivatePath,
    range: Option<(u64, u64)>,
}

// Parse the complete authenticated spool before creating any destination entries.
fn manifest(input: &mut (impl Read + Seek)) -> io::Result<Vec<Entry>> {
    let size = input.seek(SeekFrom::End(0))?;
    input.rewind()?;
    if size > MAX_CLEAR {
        return Err(invalid("directory archive exceeds capacity"));
    }
    let mut magic = [0; 8];
    input.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(invalid("invalid directory archive"));
    }
    let mut list = Vec::new();
    let mut arena = NameArena::default();
    let empty = arena.insert("")?;
    let mut levels = vec![(
        empty.clone(),
        empty.clone(),
        std::collections::BTreeSet::new(),
    )];
    while let Some((parent, previous, names)) = levels.last_mut() {
        let mut tag = [0];
        input.read_exact(&mut tag)?;
        if tag[0] == END {
            levels.pop();
            continue;
        }
        if !matches!(tag[0], DIRECTORY | FILE) || list.len() >= MAX_ENTRIES {
            return Err(invalid("invalid archive entry"));
        }
        let mut n = [0; 2];
        input.read_exact(&mut n)?;
        let n = u16::from_be_bytes(n) as usize;
        if n == 0 || n > MAX_LEAF {
            return Err(invalid("invalid archive name length"));
        }
        let mut bytes = [0; MAX_LEAF];
        let name = input.read_exact(&mut bytes[..n]).and_then(|()| {
            let text = std::str::from_utf8(&bytes[..n])
                .map_err(|_| invalid("archive name is not UTF-8"))?;
            check_name(text)?;
            arena.insert(text)
        });
        crate::ffi::erase(&mut bytes);
        let name = name?;
        let path = arena.join(parent, &name)?;
        if *previous >= name || !names.insert(WindowsName(name.clone())) {
            return Err(invalid("duplicate or unsorted archive name"));
        }
        *previous = name;
        let range = if tag[0] == DIRECTORY {
            if levels.len() > MAX_DEPTH {
                return Err(invalid("archive directory nesting limit"));
            }
            levels.push((
                path.clone(),
                empty.clone(),
                std::collections::BTreeSet::new(),
            ));
            None
        } else {
            let mut len = [0; 8];
            input.read_exact(&mut len)?;
            let length = u64::from_be_bytes(len);
            let offset = input.stream_position()?;
            if length > size - offset {
                return Err(invalid("archive member exceeds input"));
            }
            input.seek(SeekFrom::Start(offset + length))?;
            Some((offset, length))
        };
        list.push(Entry { path, range });
    }
    check_eof(input)?;
    Ok(list)
}

fn extract(mut spool: impl Read + Seek, output: &Path) -> io::Result<()> {
    let entries = manifest(&mut spool)?;
    let transaction = archive_io::TreeTransaction::new(output)?;
    for entry in &entries {
        let child = entry
            .path
            .with(|name| transaction.create(Path::new(name), entry.range.is_none()))?;
        if let (Some(mut child), Some((offset, len))) = (child, entry.range) {
            spool.seek(SeekFrom::Start(offset))?;
            if copy_private(&mut (&mut spool).take(len), &mut child)? != len {
                return Err(invalid("short archive member"));
            }
            child.sync_all()?;
        }
    }
    transaction.commit()
}

pub fn decrypt(
    source: Option<&Path>,
    output: &Path,
    key: &Path,
    unlock: Unlock,
    aad: Option<&str>,
) -> io::Result<()> {
    match std::fs::symlink_metadata(output) {
        Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    archive_io::reserve_name_memory();
    let opener = load_opener(key, unlock)?;
    let ctx = workflows::context(aad, true)?;
    let stage = reader::authenticate_reader(
        &mut workflows::input(source)?,
        &opener,
        &ctx,
        super::spool::Writer::new()?,
    )?;
    extract(stage.rewind_stage()?, output)
}

pub fn verify(
    source: Option<&Path>,
    key: &Path,
    unlock: Unlock,
    aad: Option<&str>,
) -> io::Result<()> {
    archive_io::reserve_name_memory();
    let opener = load_opener(key, unlock)?;
    let complete = reader::authenticate_reader(
        &mut workflows::input(source)?,
        &opener,
        &workflows::context(aad, true)?,
        super::spool::Writer::new()?,
    )?;
    manifest(&mut complete.rewind_stage()?).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn encoded(tag: u8, name: &str) -> Vec<u8> {
        let mut data = vec![tag];
        data.extend_from_slice(&(name.len() as u16).to_be_bytes());
        data.extend_from_slice(name.as_bytes());
        if tag == FILE {
            data.extend_from_slice(&0u64.to_be_bytes());
        }
        data
    }

    #[test]
    fn transaction_rolls_back_when_child_exits_without_running_destructors() {
        let marker = "RSPA_TEST_TXF_PRIVATE_TREE";
        if let Some(path) = std::env::var_os(marker) {
            let tree = archive_io::TreeTransaction::new(Path::new(&path)).unwrap();
            tree.create(Path::new("sub"), true).unwrap();
            let mut child = tree
                .create(Path::new("sub/member"), false)
                .unwrap()
                .unwrap();
            child.write_all(b"synthetic private fixture").unwrap();
            child.sync_all().unwrap();
            std::process::exit(73);
        }
        let parent = std::env::temp_dir().join(workflows::fresh_name());
        fs::create_dir(&parent).unwrap();
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", std::thread::current().name().unwrap()])
            .env(marker, parent.join("output"))
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(73), "{result:?}");
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);
        fs::remove_dir(parent).unwrap();
    }

    #[test]
    fn verify_dir_checks_the_authenticated_manifest() {
        archive_io::reserve_name_memory();
        let parent = std::env::temp_dir().join(workflows::fresh_name());
        fs::create_dir(&parent).unwrap();
        let (wire, key) = (parent.join("wire"), parent.join("key"));
        let ctx = workflows::context(None, true).unwrap();
        workflows::encrypt_with(Some(&wire), &key, None, &ctx, |out| {
            out.write_all(MAGIC)?;
            out.write_all(&encoded(FILE, "A"))?;
            out.write_all(&encoded(FILE, "a"))?;
            out.write_all(&[END])
        })
        .unwrap();
        assert!(verify(Some(&wire), &key, Unlock::Key(None), None).is_err());
        let out = parent.join("output");
        assert!(decrypt(Some(&wire), &out, &key, Unlock::Key(None), None).is_err());
        assert!(!out.exists());
        fs::remove_file(wire).unwrap();
        fs::remove_file(key).unwrap();
        fs::remove_dir(parent).unwrap();
    }

    fn spool_with(body: &[u8]) -> File {
        let mut file = workflows::spool().unwrap();
        file.write_all(MAGIC).unwrap();
        file.write_all(body).unwrap();
        file.rewind().unwrap();
        file
    }

    #[test]
    fn deterministic_wire_bytes_for_different_creation_orders() {
        let mut expected = MAGIC.to_vec();
        expected.extend(encoded(DIRECTORY, "a"));
        expected.push(END);
        expected.extend(encoded(FILE, "z"));
        expected.push(END);
        for reverse in [false, true] {
            let root = std::env::temp_dir().join(workflows::fresh_name());
            fs::create_dir(&root).unwrap();
            if reverse {
                fs::write(root.join("z"), []).unwrap();
            }
            fs::create_dir(root.join("a")).unwrap();
            if !reverse {
                fs::write(root.join("z"), []).unwrap();
            }
            let mut actual = Vec::new();
            pack(
                &disk_file(&root, FileMode::ReadDirectory).unwrap(),
                &mut actual,
            )
            .unwrap();
            assert_eq!(actual, expected);
            fs::remove_file(root.join("z")).unwrap();
            fs::remove_dir(root.join("a")).unwrap();
            fs::remove_dir(root).unwrap();
        }
    }

    #[test]
    fn archive_names_order_sizes_and_depth_are_bounded_before_publication() {
        let parent = std::env::temp_dir().join(workflows::fresh_name());
        fs::create_dir(&parent).unwrap();
        let output = parent.join("restore");
        for name in [
            "..",
            ".",
            "a/b",
            "a\\b",
            "x:y",
            "NUL.txt",
            "CON",
            "a. ",
            "\\server",
            "C:\\file",
            "bad\0name",
            "x*",
        ] {
            let mut body = encoded(FILE, name);
            body.push(END);
            assert!(extract(spool_with(&body), &output).is_err(), "{name}");
        }
        for names in [["a", "a"], ["z", "a"], ["A", "a"]] {
            let body = [encoded(FILE, names[0]), encoded(FILE, names[1]), vec![END]].concat();
            assert!(extract(spool_with(&body), &output).is_err());
        }
        let mut too_large = encoded(FILE, "file");
        let end = too_large.len();
        too_large[end - 8..].fill(0xff);
        let deep = encoded(DIRECTORY, "d").repeat(MAX_DEPTH + 1);
        let mut too_many = Vec::new();
        for i in 0..=MAX_ENTRIES {
            too_many.extend(encoded(FILE, &format!("{i:04}")));
        }
        for body in [
            deep,
            too_large,
            too_many,
            vec![END, END],
            vec![3],
            vec![FILE, 0xff, 0xff],
        ] {
            assert!(extract(spool_with(&body), &output).is_err());
        }
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);
        fs::remove_dir(parent).unwrap();
    }
}
