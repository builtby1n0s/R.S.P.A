# Windows file and directory workflows

Run `rspa-file inspect backup.rspa` to read public metadata without a key. The command labels its output **unauthenticated**. For framed streams it reports the record format, frame count, encoded size range and fixed overhead. For seekable files it reports declared block count, payload length and overhead. For key envelopes it reports the recognizable encoding. Any otherwise unrecognized 32-byte value could be a legacy key. A changed authentication tag can produce exactly the same inspection report. Use `verify` with the key to check authenticity.

## Associated data

```powershell
rspa-file encrypt notes.txt notes.rspa --key notes.key --aad "payroll-2026"
rspa-file verify notes.rspa --key notes.key --aad "payroll-2026"
rspa-file decrypt notes.rspa restored.txt --key notes.key --aad "payroll-2026"
```

Supply the same text at each step. Use `--aad=` for an empty value in Windows PowerShell and `--aad=--literal` for a value beginning with two hyphens. The writer encodes the exact UTF-8 bytes without normalization and includes the context in both record authenticators through the RSPSTR01 AAD. A missing option is distinct from an explicitly empty string. The text travels separately from the encrypted file and can be visible in process arguments. Existing file commands with no custom AAD keep their historical wire context.

The ordinary no-option context is the ASCII string `rspa/file/v2`. For custom file AAD the context is `ASCII("rspa/file/v2/aad") || 0x01 || BE32(byte_length) || UTF8(text)`. Directory commands use `rspa/dir/v1` followed by the same presence byte, length and text. For a directory without custom AAD, the presence and length fields are zero. The complete context must fit the RSPSTR01 limit of 4,023 bytes. Legacy single-record and epoch files retain their existing associated data. [Record and stream format](spec-v2.md)

## Binary pipelines

The following examples use **cmd.exe** binary redirection. Supply a new filename for the recovery key. Use a redirected file or pipe for each `-` endpoint. When stdin carries file bytes, specify a key path on the command line. Passphrase-stdin and key-path-stdin each require sole use of stdin.

```bat
rspa-file encrypt - - --key notes.key < notes.txt > notes.rspa
rspa-file decrypt - - --key notes.key < notes.rspa > restored.txt
rspa-file verify - --key notes.key < notes.rspa
```

Encryption to stdout completes a ciphertext spool before publishing the synced recovery key and copying the stream to stdout. A reported pipe failure re-arms deletion on the key. Forced termination between key publication and delivery can leave the key beside an incomplete stream. Each fresh key can encode at most **1,048,576 × 65,531 user bytes = 64 GiB minus 5 MiB** using full unpadded chunks. The last chunk carries the final marker. The writer accepts empty input and uses a single final frame for an exact one-chunk input.

| Decryption destination | Earliest release | Failure behavior |
| --- | --- | --- |
| New disk file | After final authentication, physical EOF and successful sync | The requested path is never published on an authentication failure. |
| Stdout, default or `--release whole` | After final authentication and physical EOF, by re-authenticating the saved encrypted input | An authentication or staging error produces zero stdout bytes. The shell may already have created or truncated its redirection target. A later output error can leave a prefix of the already verified file. |
| Stdout with `--release chunks` | After each individual chunk authenticates | A later error returns a failing exit status. Bytes already sent to the consumer remain visible, potentially including all payload bytes if only trailing garbage was added. |

Whole-file stdout spools ciphertext. Directory verify and restore re-encrypt authenticated archive bytes into a private, delete-on-close temporary file under a fresh process-local key. The extractor needs additional space on the destination volume. A process compromise can disclose keys and plaintext in use. Knowing one file master permits decryption and forgery for that file. Independently keyed files remain protected while their recovery material stays secret.

## Directory archives

```powershell
rspa-file encrypt-dir reports reports.rspa --key reports.key
rspa-file verify-dir reports.rspa --key reports.key
rspa-file decrypt-dir reports.rspa restored-reports --key reports.key
```

Use a new restore directory. Keep the ciphertext and key outputs outside the source tree. `verify-dir` authenticates the stream through physical EOF and checks every archive entry, including case-insensitive sibling collisions. `decrypt-dir` applies the same checks before extraction. The directory AAD domain prevents substituting an ordinary file stream.

The clear archive begins with the eight ASCII bytes `RSPDIR01`. Each directory emits its immediate children in increasing unsigned UTF-8 byte order. A one-byte kind of 1 opens a directory, 2 starts a file and 0 closes the current directory. Kinds 1 and 2 carry a BE16 name-byte count followed by one UTF-8 component. A file then carries a BE64 byte count and exactly those bytes. The root has an implicit opening and an explicit final close, followed by EOF. Empty directories and zero-byte files round-trip. Names and default data streams determine the packed bytes. Fresh keys, stream IDs and nonces randomize the encrypted output.

An archive admits 4,096 entries, 32 nested directory levels, 255 UTF-8 bytes per name and 1,024 UTF-8 bytes per relative path. Archive framing and names count against the stream payload limit. The format carries file content and names. Source timestamps, ACLs, alternate streams and filesystem-specific metadata are omitted. Input reparse points, multiply linked files, path separators, reserved device names, trailing dots or spaces, control characters and invalid UTF-8 are rejected. A stable source tree is needed for a point-in-time backup.

Extraction pins the local NTFS destination ancestors, creates a fresh owner-only tree inside a Windows filesystem transaction, syncs each member and commits the tree as one unit. An existing destination is rejected. Closing the uncommitted transaction on process termination lets Windows roll back the tree. A destination that does not support transactions cannot be used for this operation. Restored plaintext and names are visible to authorized users after commit. NTFS and the storage device can retain data independently of the application. [Windows transactional NTFS](https://learn.microsoft.com/en-us/windows/win32/fileio/transactional-ntfs-portal)
