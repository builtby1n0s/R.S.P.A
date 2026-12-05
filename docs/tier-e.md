# Record and seekable-file performance

These measurements used the Windows x64 release build on a 12-core AMD Ryzen 9 7900X running Windows 11 build 26300. Rates describe this machine, its locked-memory quota and local NTFS storage.

## 9.1 · Provider initialization

The production Ada provider keeps the pre-clear of `Combined`. An alternate implementation moved the clear to the path where the provider returned an error or reported a length different from `Combined'Length`. At 64-byte messages, the alternate implementation took 4.40% longer at the median. Its 0.46% median improvement at the maximum size was smaller than the variation between pairs.

| Message bytes | Calls per sample | Median change in elapsed time with failure-only clear | Pairs faster |
| ---: | ---: | ---: | ---: |
| 64 | 300,000 | +4.40% | 1 of 7 |
| 4,096 | 32,768 | +0.22% | 3 of 7 |
| 65,536 | 2,048 | −0.46% | 4 of 7 |

The benchmark builds both implementations from private copies and alternates their run order. It times the actual Ada `Sodium_Provider.Encrypt` call, including its stack clear, against the source-built libsodium archive with SHA-256 `703c380fa91b05f49c914ea2bb37614859ce97d3a535765f0e6a7dba645fde98`. Both receive the same fixed public test inputs. [Benchmark driver](../tools/bench-encrypt-clear.ps1) · [Ada probe](../benches/encrypt_clear/probe.adb)

For an admissible message, pinned libsodium's combined-mode encrypt writes the ciphertext with the ChaCha20 XOR call and finalizes the 16-byte Poly1305 tag immediately after it. The existing Ada pre-clear defines every output byte before C can write a partial result. The candidate required a clear on **both** failure and unexpected count before Ada could copy out its unconstrained array. A test-only C provider wrote one byte and reported an error, a short success or an oversized success count. Both implementations passed checks on the entire result, including a slice with a nondefault lower bound. The caller erases the complete wire buffer on any failed seal. The native body remains a trusted SPARK boundary. The seal contract specifies the exact encryption result on a correctly sized success. [Provider contract](../ada/sodium_provider.ads) · [Seal checks](../ada/records.adb) · [Partial-write probe](../benches/encrypt_clear/fault.c)

## 9.2 · Repeated opens

`OpenWorkspace::new(capacity)` reserves page-locked, WER-excluded space for up to 65,536 plaintext bytes. Borrow it mutably for each call. Concurrent callers can share the same `Opener` with a separate workspace per active call.

```rust
use rspa_record::{OpenError, OpenWorkspace, Opener};

fn read_records(
    opener: &Opener, records: &[Vec<u8>], mut consume: impl FnMut(&[u8])
) -> Result<(), OpenError> {
    let mut workspace = OpenWorkspace::new(4096)?;
    let mut output = [0; 4096];
    for record in records {
        let used = opener.open_record_with_workspace(b"ctx", record, &mut output, &mut workspace)?;
        consume(&output[..used]);
    }
    Ok(())
}
```

The FFI checks that the whole workspace is disjoint from the caller's destination. Only the used prefix can receive plaintext. The SPARK open checks the outer MAC, checks the inner AEAD and length, copies the authenticated prefix and erases that scratch prefix. Early Rust rejections and initialization errors leave the previously zeroed scratch intact. Dropping the lease erases the complete page run. The existing allocating caller-buffer method authenticates the outer tag before requesting guarded memory. A preallocated workspace can go directly to the proved open. Both methods preserve the whole destination on error and its suffix on success. [Rust open path](../src/ffi.rs) · [SPARK open](../ada/records.adb) · [Reuse and erasure tests](../src/ffi/tests/workspace.rs)

| Message bytes | Concurrent callers | Allocating open, records/s | Reused workspace, records/s |
| ---: | ---: | ---: | ---: |
| 64 | 1 | 156,179 | 315,327 |
| 64 | 4 | 523,940 | 1,118,391 |
| 65,536 | 1 | 3,255 | 5,648 |
| 65,536 | 4 | 10,235 | 17,300 |

Each cell is the median of five measured rounds after one warm-up. Each round opened 12,000 small records or 512 maximum-size records. Threads used the same immutable record and opener with distinct output buffers. The benchmark process requested an 8 MiB minimum working set so four 64 KiB workspaces fit simultaneously. Under this machine's default quota, the four-thread maximum-size allocating case returned `ResourcesUnavailable`.

## 9.3 · RSPASK01 block writer

`rspa-file encrypt-seek` and `file::seek::encrypt` use the processor parallelism available to the process, capped at four workers. Fewer than eight blocks use the sequential path. The writer reserves at most one guarded plaintext buffer per worker. When fewer buffers fit the Windows locked-memory allowance, it uses the number available. A caller can select a ceiling from one through four with `file::seek::encrypt_with_workers`. Its return value gives the actual parallelism on success, with zero for an empty file.

One coordinator reads and reserves in ascending block order. Each job consumes a unique usage slot and authenticates the block index and file header. Each worker seals its block, clears its input, hashes the record and returns the result. The coordinator writes ciphertext and digests in submission order, checks EOF, then authenticates the ordered digest table with the next usage slot. The final signature and two-file publication use the existing format and completion checks. An I/O, worker or reservation error closes the channels, joins outstanding work and leaves the incomplete outputs staged for deletion. [Writer](../src/file/seek.rs) · [Worker implementation](../src/file/seek/workers.rs) · [Wire format](seek.md)

The end-to-end comparison encrypts a 32 MiB file with a fresh DPAPI key. Timing covers wrapping, block encryption, hashing, disk writes, flushes and publication. The benchmark verifies each complete backup outside the timed interval. It reports the median of five rounds following one warm-up and alternates the one- and four-worker limits. The signed-archive tests read a parallel archive in reverse order, detect swapped records and open an independently generated historical fixture. Additional tests inject an incomplete source, a full destination and an exhausted budget during outstanding work. [Seek tests and benchmark](../tests/seek.rs)

With its default locked-memory allowance, this process used two workers under the four-worker ceiling. Median throughput was **247.43 MiB/s**, compared with **151.17 MiB/s** for the sequential writer. The isolated signed-archive test provisions sufficient working set and requires four actual workers.

## Reproduction

```powershell
. .\tools\env.ps1
.\tools\bench-encrypt-clear.ps1
& $env:RSPA_CARGO test --offline --locked --release --lib --test seek
& $env:RSPA_CARGO test --offline --locked --release --lib measure_reused_workspace -- --ignored --nocapture
& $env:RSPA_CARGO test --offline --locked --release --test seek measure_seek_worker_limits -- --ignored --nocapture
```

The provider benchmark saves every timing sample under `target/tier-e/clear-*/samples.csv`. The native vectors passed XChaCha20-Poly1305 encryption, decryption and rejection, the RFC 4231 HMAC cases, and valid-outer/invalid-inner rejection. A fresh level-2 GNATprove run discharged all 644 checks (56 by flow and 588 by provers), with zero justified or unproved checks. These contracts cover the SPARK code. The worker scheduler and Rust workspace API have executable tests. [Verification script](../tools/verify.ps1)
