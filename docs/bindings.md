# Windows record library and ABI v1

The single Rust crate exposes the format `0x03` record API in every build. The default enables the complete Windows file CLI and its recovery methods. The C ABI is an opt-in library artifact. Both interfaces use the same authenticated open, guarded key storage and per-key seal budget.

## Choose Rust features

| Cargo feature | Adds | Enables |
| --- | --- | --- |
| No default features | `Sealer`, `Opener`, record framing, guarded allocation and the application-owned `UsageStore` trait | Record core |
| `stream` | Ordered records, padding and authenticated finalization | Record core |
| `file` | NTFS file profiles, seek archives, explicit legacy reads, TPM slots, paper keys and `DurableUsageStore` | `stream` |
| `dpapi` | Windows account recovery, protected signing identities and DPAPI slots | `file` |
| `password` | Argon2id portable recovery and passphrase slots | `file` |
| `kem` | X-Wing recipient files and encapsulation | `dpapi`, which protects the stored identity |
| `cli` (default) | `rspa-file` and the command workflows | All file recovery features |
| `c-abi` | Eight exported v1 C functions when built as a DLL | Record core |

Select `file,password` for portable recovery without the account or KEM backends. In reduced builds, a request for default Windows account recovery returns `ErrorKind::Unsupported` when DPAPI is disabled. Recipient variants follow the selected features. A reader still validates the framing of every slot type in a mixed envelope before authenticating the chosen slot and the table.

```powershell
. .\tools\env.ps1
cargo test --locked --offline --no-default-features
cargo test --locked --offline --no-default-features --features stream
cargo test --locked --offline --no-default-features --features password
```

### Freestanding feasibility

The current record API needs a heap for records, shared key ownership and application error objects. Guarded allocations share process-wide slabs behind a mutex. Their initialization, page locking, page protection and crash-dump exclusions call Windows. The native adapter initializes GNAT and the pinned libsodium provider, including its platform entropy source. Turning off the Rust feature layers keeps these runtime dependencies. A freestanding implementation would need a defined allocator or caller-owned storage, synchronization, entropy, secure erasure, key protection and a qualified native runtime for its target. No `no_std` target has been qualified.

## Build and load the DLL

Use the same pinned Windows x64 toolchain as the CLI. Build a library specifically for external callers with Cargo's crate-type override.

```powershell
. .\tools\env.ps1
cargo rustc --locked --offline --release --lib --no-default-features --features c-abi --crate-type cdylib
```

The outputs are `target/release/rspa_record.dll` and the MinGW import library `target/release/librspa_record.dll.a`. A custom Cargo target directory changes the output directory. Build C or C++ with the header and import library, and deploy the DLL alongside the trusted application. Python can load it by absolute path. The DLL statically links the native record adapter and provider. Keep it loaded until every handle from that instance has been freed.

## Call the record API

Check the version with `rspa_v1_abi_version()`. Initialization is automatic. An application may call `rspa_v1_initialize()` before constructing a handle to check availability. Generate one sender per direction with `rspa_v1_sealer_generate`. Supply writable storage for the 32-byte fresh master. Provision a receiver by transporting that secret through the application's key-management channel and calling `rspa_v1_opener_import`. Erase the caller-owned copy after provisioning. Importing a receiver grants access to records encrypted under the key. Sealing with an imported master and a durable application counter is available through Rust's `Sealer::from_persistent_key`.

For a plaintext of `n` bytes, seal into at least `n + 73` bytes. For an input record between 73 and 65,609 bytes, open into at least `record_size - 73` bytes. Supply identical binary AAD at both ends. On success the DLL writes the result prefix and sets the count. On every returned error it preserves the output and count. Empty byte ranges accept a null pointer, including a zero-capacity output on a valid empty record. Callers serialize each sender and can share an opener across readers. Only the matching DLL free function may release a handle. The complete pointer and concurrency requirements are in the public header. [C header](../include/rspa.h)

| Status | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Invalid argument, length or overlapping caller buffers |
| 2 | Invalid record framing or authentication |
| 3 | Insufficient output capacity |
| 4 | Initialization or guarded memory unavailable |
| 5 | Sender budget exhausted or unavailable |
| 6 | Encryption provider failure |

## Language callers

| Language | Use |
| --- | --- |
| C | Include `rspa.h` and link the import library. The independent caller tests output preservation, binary inputs, suffixes, null empty ranges, handle lifetime and tampering. [Caller](../tests/bindings/caller.c) |
| C++20 | Include `rspa.hpp` with `include` and `bindings/cpp` on the include path. `rspa::sealer` and `rspa::opener` are move-only RAII handles. [Binding](../bindings/cpp/rspa.hpp) · [Caller](../tests/bindings/caller.cpp) |
| Python | Import `Library` from `rspa.py`. Use `with lib.sealer(master)` and `with lib.opener(master)` with a 32-byte `bytearray`. `open` returns a writable `bytearray`. [Binding](../bindings/python/rspa.py) · [Caller and historical wire fixture](../tests/bindings/caller.py) |
| C# | Include `Rspa.cs`, place the DLL beside the assembly and dispose the handles with `using`. Both handles use `SafeHandle`. [Binding](../bindings/csharp/Rspa.cs) · [Caller](../tests/bindings/csharp/Program.cs) |
| Go | Use the local `bindings/go` module with Windows amd64 and cgo. Give the linker the release directory through `CGO_LDFLAGS` and deploy the DLL beside the executable. Call `Close` on each acquired handle. [Binding](../bindings/go/record_windows.go) · [Caller](../bindings/go/record_windows_test.go) |

Plaintext and exported master buffers in language runtimes belong to the caller and follow that runtime's memory handling. The record library wipes its own guarded allocations. Keep scope and copies of caller secrets small.

Run the complete external-caller check on Windows x64 with Python 3, the .NET 10 SDK, Go with cgo, and the repository's pinned native tools. The script builds the release DLL and import library, compiles the C, C++, C# and Go callers, and runs them and Python in separate processes. Only the public header or ABI declarations are shared with each caller. [Verification script](../tools/verify-bindings.ps1)

```powershell
.\tools\verify-bindings.ps1
```

## Caller buffers and stream completion

Use `rspa_v1_memzero(buffer, length)` to erase caller-owned bytes after use. A zero length permits a null buffer. The header specifies AAD before the message, disjoint storage, exclusive sealer access, replay and ordering responsibilities, and exact length leakage. The exported ABI cannot establish pointer provenance or detect a stale handle. Rust callers can run `Opener::check_buffers` for public size diagnostics before authenticating. For complete ordered streams use `StreamReceiver::receive_all`, report physical EOF from the reader, and stage the callback's output until the call succeeds. Dropping a low-level receiver has no completion semantics.
