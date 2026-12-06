# R.S.P.A — Rust / SPARK Authenticated Records

   A Windows x64 authenticated encryption library (`rspa-record`), C ABI (`rspa_record.dll`), and standalone file/directory encryption CLI (`rspa-file.exe`) implementing **[record format
    `0x03`](rust-spark-aead-design.md)**.

  R.S.P.A combines **Safe Rust** (`#![deny(unsafe_code)]` public API) for key ownership and OS I/O, **SPARK Ada** for formally verified record framing and plaintext release, and a **pinned, source-built
    `libsodium 1.0.22`** for standard cryptographic primitives. The shipping Rust crate has **zero third-party Cargo dependencies**.
    
   **Status:** Research prototype (Windows 10 1703+ x64, local NTFS) · **Format:** `0x03` (`XChaCha20-Poly1305` + outer `HMAC-SHA-512-256`) · **SPARK:** `657 / 657` checks proved · **Wycheproof:** `612 /
    612` vectors passed · **License:** [Apache-2.0](LICENSE)

 > [!WARNING] 
 **AI-Assisted & Unaudited (Use at Your Own Risk)**
    
 **R.S.P.A** was developed with AI assistance and has **not** undergone an independent third-party human security audit. While its record framing and plaintext-release logic are machine-checked by
    GNATprove SPARK (`657/657` proved), CryptoVerif, C2SP Wycheproof (`612/612`), and 100M differential fuzz cases, automated verification does not replace expert human review. Do not rely on this tool as
    the sole copy of critical or irreversible data without separate verified backups.

  ---
<img width="752" height="341" alt="RSPAMenu" src="https://github.com/user-attachments/assets/162d01cf-bf3a-415b-bcf2-4299ce7cbb06" />


   ## Highlights & Capabilities

   ### File & Directory CLI (`rspa-file.exe`)
   - **Single files & whole directories:** `encrypt`, `verify`, `decrypt`, `encrypt-dir`, `verify-dir`, `decrypt-dir`. Verification authenticates every chunk and manifest without writing plaintext to disk.
    - **Multiple key custody & recovery modes:**
      - **Portable passphrase** (`RSPKEY02` using Argon2id, 256 MiB) — works across machines and OS reinstalls.
      - **Windows account DPAPI** (default local-machine mode) with optional PIN binding.
      - **Hardware TPM 2.0** non-exportable CNG keys (`keygen-tpm`).
      - **Multi-recipient & hybrid post-quantum slots** (`RSPSLT01`, up to 16 slots including **X-Wing** = ML-KEM-768 + X25519).
      - **Offline & threshold recovery:** checksummed Bech32m paper keys (`paper-export`/`paper-import`) and M-of-N Shamir secret sharing (`split-key`/`recover-key`).
      - **Key rotation:** `rewrap-key`, `rotate-passphrase`, and `migrate-file-key`.
    - **Advanced archive profiles:**
      - Streaming files (`RSPAFS01`, up to 64 GiB minus 5 MiB per fresh key).
      - Epoch-rekeyed streams with power-of-two length padding (`encrypt-epoch --bucket`).
      - Seekable archives with detached **Ed25519** signatures and authenticated range extraction (`encrypt-seek`, `verify-signature`, `extract`).
    - **Pipeline & scripting support:** `inspect` (unauthenticated metadata), custom `--aad` context binding, and `-` binary stdin/stdout with explicit whole-file vs `--release chunks` rules.

   ### Library & Language Bindings
  - **Safe Rust crate** (`rspa-record`) with feature flags (`stream`, `file`, `dpapi`, `password`, `kem`, `cli`, `c-abi`) and `DurableUsageStore` for cross-process monotonic seal counters.
  - **Versioned C ABI** ([`include/rspa.h`](include/rspa.h)), verified against **C, C++20, Python, C#, and Go** caller tests ([`docs/bindings.md`](docs/bindings.md)).

    ---

    ### Cryptographic Stack (Transparency Breakdown)
    - **Standard primitives (all from pinned `libsodium 1.0.22` + Windows CNG/DPAPI):** `XChaCha20-Poly1305`, `HMAC-SHA-512-256`, `BLAKE2b`, `Argon2id`, `SHA-256`, `Ed25519`, and `X-Wing`.
    - **Custom record & file formats:** Record format `0x03` (`XChaCha20-Poly1305` wrapped by outer `HMAC-SHA-512-256` over length-prefixed framing with `RSPNON04` single-pass nonce derivation), `RSPAFS01`,
    `RSPSTR02`, `RSPKEY02`, `RSPSLT01`, `RSPASK01`, and `RSPDIR01`.
    - **One custom primitive:** Shamir Secret Sharing over `GF(256)` + Bech32m encoding in `src/file/paper.rs` (used only for optional paper/threshold recovery commands; constant-time `GF(256)`
    multiplication checked with Triton).

    ---

    ## Verification & Evidence Summary

    All checks below are automated or internal. Independent human review remains outstanding.

    | Area | Evidence / Result | Reference |
    | --- | --- | --- |
    | **Formal Verification (SPARK / GNATprove)** | **657 / 657 checks proved** (`0` unproved, `0` justified, `0` `pragma Assume`). Proves outer-before-inner order, exact plaintext release only on auth
    success, untouched caller output on failure, scratch erasure, and stream state transitions. | [`docs/formal-assurance.md`](docs/formal-assurance.md) |
    | **Proof Mutation Testing** | **15 / 15** injected proof breaks caught by GNATprove in isolated copies. | [`docs/formal-assurance.md`](docs/formal-assurance.md) |
    | **Symbolic Protocol Proofs (CryptoVerif)** | `IND-CCA`, `INT-CTXT`, and `CMT-4` reductions checked for the record `0x03` construction under stated primitive assumptions. |
    [`docs/formal-assurance.md`](docs/formal-assurance.md) |
    | **Project Wycheproof (C2SP)** | **612 / 612 vectors passed** (pinned `C2SP/wycheproof` commit `c0cfeee`): **XChaCha20-Poly1305** (`315/315`), **Ed25519** via `sign::verify` (`210/210` — 8/8
    `SmallOrderPublicKey` rejected, 21/21 `MixedOrderPublicKey` accepted per RFC 8032), **HMAC-SHA-512-256** (`87/87` 256-bit truncated vectors). Zero-dependency harness. |
    [`src/ffi/tests/wycheproof.rs`](src/ffi/tests/wycheproof.rs) |
    | **Rust Unit & Integration Tests** | **111** debug & release tests passing from the triage remediation run, plus **3** Wycheproof suites (`0` warnings across debug, release, and
    `--no-default-features`). | [`docs/triage-remediation.md`](docs/triage-remediation.md) |
    | **Differential Fuzzing** | **100 million** seeded cases comparing all native record entry points and stream parser against an independent RustCrypto oracle. |
    [`docs/windows-tiers-a-e.md`](docs/windows-tiers-a-e.md) |
    | **Dynamic & Memory Hygiene** | ASan/UBSan across Rust/C/Ada boundary; live DbgHelp dump scan; pooled page-locked, read-only, WER-excluded key slabs. |
    [`docs/windows-hardening.md`](docs/windows-hardening.md) |
    | **Windows Binary Hardening** | Reproducible zero-timestamp UCRT builds; `GUARD_CF`, high-entropy ASLR, DEP, System32-only dependent loads (`0x0800`), strict process mitigation policies, SSP + CFG on
    source-built `libsodium`. | [`docs/windows-hardening.md`](docs/windows-hardening.md) |
    | **Internal Security Triage** | **25 / 25** triaged findings (`0` Critical, `0` High, `2` Medium, `14` Low, `9` Info) addressed and verified, including hardware AMD TPM recovery and crash-rollback
    tests. | [`docs/triage-remediation.md`](docs/triage-remediation.md) |

    ---

    ## Quick Start (Windows PowerShell)

    ### 1. Build from source
    Requires Windows 10 (1703+) x64, `rustup`, PowerShell, and `tar.exe`.

    ```powershell
    rustup toolchain install 1.97.1-x86_64-pc-windows-gnullvm --profile minimal --no-self-update
    .\tools\setup.ps1
    .\tools\verify.ps1
    ```

    To build only the release CLI (after `tools\setup.ps1`):

    ```powershell
    . .\tools\env.ps1
    & $env:RSPA_CARGO build --release --locked --offline --bin rspa-file
    ```

    To run the Wycheproof vector suite:

    ```powershell
    . .\tools\env.ps1
    & $env:RSPA_CARGO test --lib wycheproof -- --nocapture
    ```

    ### 2. Optional: Make `rspa-file` runnable from any folder
    `target\release\rspa-file.exe` is a single standalone executable (no extra DLLs needed):

    ```powershell
    $bin = Join-Path $HOME "bin"
    New-Item -ItemType Directory -Force -Path $bin | Out-Null
    Copy-Item ".\target\release\rspa-file.exe" $bin -Force
    ```

    Add `$HOME\bin` to your Windows User `PATH` and open a new PowerShell window.

    ### 3. Encrypt, verify, and decrypt a file
    Run inside any **local NTFS** folder (for example `C:\Backups`):

    ```powershell
    # Portable passphrase mode (recommended for backups)
    "my-strong-passphrase" | rspa-file encrypt notes.txt notes.rspa --key notes.key --passphrase-stdin
    "my-strong-passphrase" | rspa-file verify  notes.rspa --key notes.key --passphrase-stdin
    "my-strong-passphrase" | rspa-file decrypt notes.rspa notes-restored.txt --key notes.key --passphrase-stdin

    # Windows-account DPAPI mode (local PC/account only, no passphrase)
    rspa-file encrypt notes.txt notes.rspa --key notes.key
    rspa-file verify  notes.rspa --key notes.key
    rspa-file decrypt notes.rspa notes-restored.txt --key notes.key
    ```

    > [!NOTE]
    > - Output and key filenames must not already exist (`rspa-file` refuses to overwrite).
    > - Keep both the `.rspa` file and `.key` file (plus your passphrase in portable mode).
    > - Run `rspa-file --help` for all 28 subcommands.

    ### 4. Rust API Example

    ```rust
    use rspa_record::Sealer;

    fn example() -> Result<(), Box<dyn std::error::Error>> {
        let mut sealer = Sealer::generate()?;
        let opener = sealer.opener();

        let record = sealer.seal(b"document/v1", b"hello")?;

        // Owned plaintext (wiped on Drop)
        let clear = opener.open(b"document/v1", record.as_bytes())?;
        assert_eq!(clear.as_bytes(), b"hello");

        // Caller-buffer API (untouched on error, suffix preserved on success)
        let mut output = [0xa5; 8];
        let written = opener.open_record(b"document/v1", record.as_bytes(), &mut output)?;
        assert_eq!(&output[..written], b"hello");
        assert_eq!(&output[written..], &[0xa5; 3]);
        Ok(())
    }
    ```

    ---

    ## Known Limitations & Trade-Offs

    - **Windows-only:** Current builds target `x86_64-pc-windows-gnullvm` and local NTFS. Linux and macOS are not yet implemented.
    - **Directory restore requires Transactional NTFS (TxF):** `decrypt-dir` uses TxF (`ktmw32.dll`) for atomic crash rollback on local NTFS. Microsoft flags [TxF's future availability as
    uncertain](https://learn.microsoft.com/en-us/windows/win32/fileio/transactional-ntfs-portal).
    - **No cloud/reparse folders:** `rspa-file` pins the local NTFS volume root with reparse traversal disabled; OneDrive cloud folders, junctions, UNC paths, and alternate data streams are deliberately
    rejected.
    - **Timing resistance scope:** Positional timing diagnostics and Triton checks cover targeted routines and builds, not whole-program constant-time execution.
    - **Static key custody:** Anyone who compromises a file master key (or its unlock credential + key file) can decrypt all backups under that master; static recovery credentials provide no forward secrecy.
    - **Unsigned binaries:** Release executables are not Authenticode-signed, so Windows SmartScreen may prompt until signed.
    - **No independent audit:** See the warning banner above and [`docs/triage-remediation.md`](docs/triage-remediation.md).

    ---

    ## Roadmap Status (`46 / 48` Complete)

    | Phase | Scope | Status |
    | --- | --- | --- |
    | **Pillars 1–4** | Streaming, epochs/padding, X-Wing & multi-slot envelopes, seekable Ed25519 archives, Argon2id/DPAPI/TPM/Shamir/paper recovery, SPARK & CryptoVerif assurance, Windows
    binary/memory/NTFS hardening | **Complete** |
    | **Windows Tiers A–E** | `inspect`, `--aad`, stdin/stdout pipes, directory archives, C ABI + 5 language bindings, 100M differential campaign, ASan/UBSan + dump scans, reproducible builds, parallel seek
    workers | **Complete** |
    | **Security Triage & Wycheproof** | All 25 triaged audit items remediated; C2SP Wycheproof primitive harness (`612 / 612` passing) | **Complete** |
    | **Tier F (Item 5.1)** | Linux & macOS port (safe path traversal, atomic publication, OS key storage, CI) | **Open** |
    | **Tier G (Item 8.4)** | Independent third-party human security audit | **Open** |

    ---

    ## Documentation

    | Topic | Document |
    | --- | --- |
    | Record `0x03` cryptographic design | [`rust-spark-aead-design.md`](rust-spark-aead-design.md) |
    | File & key wire specification (`v2`) | [`docs/spec-v2.md`](docs/spec-v2.md) · [`docs/test-vectors-v2.md`](docs/test-vectors-v2.md) |
    | CLI workflows (`inspect`, `--aad`, pipes, dirs) | [`docs/cli-workflows.md`](docs/cli-workflows.md) |
    | File profiles (epochs, slots, X-Wing, signed seek) | [`docs/pillar-cli.md`](docs/pillar-cli.md) |
    | Key custody, TPM 2.0, paper & Shamir recovery | [`docs/key-custody.md`](docs/key-custody.md) · [`docs/tpm.md`](docs/tpm.md) · [`docs/recovery-paper.md`](docs/recovery-paper.md) |
    | Durable usage counters | [`docs/usage-store.md`](docs/usage-store.md) |
    | Public C ABI & language bindings | [`docs/bindings.md`](docs/bindings.md) |
    | Formal verification & CryptoVerif scope | [`docs/formal-assurance.md`](docs/formal-assurance.md) |
    | Windows hardening & binary checks | [`docs/windows-hardening.md`](docs/windows-hardening.md) |
    | Triage remediation & Tier A–E reports | [`docs/triage-remediation.md`](docs/triage-remediation.md) · [`docs/windows-tiers-a-e.md`](docs/windows-tiers-a-e.md) |
    | Cipher evaluations & isolated Noise experiment | [`docs/cipher-evaluation.md`](docs/cipher-evaluation.md) · [`experiments/noise/README.md`](experiments/noise/README.md) |

    ---

    ## License & Notices

    Licensed under the **Apache License, Version 2.0** — see [`LICENSE`](LICENSE), [`NOTICE`](NOTICE), and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
