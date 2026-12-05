//! Official C2SP Project Wycheproof test vectors against R.S.P.A's pinned primitives
//! and Rust FFI wrappers (C2SP/wycheproof commit c0cfeee0654850a5f407628a00381e6e685227cd).

use crate::ffi::initialize;
use std::{
    ffi::c_int,
    fs,
    path::{Path, PathBuf},
};

#[repr(C, align(8))]
struct HmacSha512256State([u8; 416]);

unsafe extern "C" {
    fn crypto_aead_xchacha20poly1305_ietf_encrypt(
        c: *mut u8,
        clen_p: *mut u64,
        m: *const u8,
        mlen: u64,
        ad: *const u8,
        adlen: u64,
        nsec: *const u8,
        npub: *const u8,
        k: *const u8,
    ) -> c_int;
    fn crypto_aead_xchacha20poly1305_ietf_decrypt(
        m: *mut u8,
        mlen_p: *mut u64,
        nsec: *mut u8,
        c: *const u8,
        clen: u64,
        ad: *const u8,
        adlen: u64,
        npub: *const u8,
        k: *const u8,
    ) -> c_int;
    fn crypto_auth_hmacsha512256_init(
        state: *mut HmacSha512256State,
        key: *const u8,
        keylen: usize,
    ) -> c_int;
    fn crypto_auth_hmacsha512256_update(
        state: *mut HmacSha512256State,
        input: *const u8,
        inlen: u64,
    ) -> c_int;
    fn crypto_auth_hmacsha512256_final(state: *mut HmacSha512256State, out: *mut u8) -> c_int;
    fn crypto_verify_32(x: *const u8, y: *const u8) -> c_int;
}

fn non_null_ptr(bytes: &[u8]) -> *const u8 {
    if bytes.is_empty() {
        b"\0".as_ptr()
    } else {
        bytes.as_ptr()
    }
}

fn vector_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("vectors")
        .join("wycheproof")
        .join(name)
}

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd hex length: {}", s.len());
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for pair in b.chunks_exact(2) {
        let hi = hex_nibble(pair[0]);
        let lo = hex_nibble(pair[1]);
        out.push((hi << 4) | lo);
    }
    out
}

fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("invalid hex byte: {c}"),
    }
}

#[derive(Debug)]
enum Json {
    Null,
    Bool,
    Int(i64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> &Json {
        match self {
            Json::Obj(fields) => fields
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v)
                .unwrap_or_else(|| panic!("missing JSON field `{key}`")),
            _ => panic!("expected JSON object for `{key}`"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            _ => panic!("expected JSON string"),
        }
    }

    fn as_i64(&self) -> i64 {
        match self {
            Json::Int(n) => *n,
            _ => panic!("expected JSON integer"),
        }
    }

    fn as_arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            _ => panic!("expected JSON array"),
        }
    }
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn parse(input: &'a str) -> Json {
        let mut p = Self {
            src: input.as_bytes(),
            pos: 0,
        };
        let value = p.value();
        p.skip_ws();
        assert_eq!(p.pos, p.src.len(), "trailing JSON bytes at {}", p.pos);
        value
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len()
            && matches!(self.src[self.pos], b' ' | b'\n' | b'\r' | b'\t')
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> u8 {
        self.skip_ws();
        self.src[self.pos]
    }

    fn value(&mut self) -> Json {
        match self.peek() {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Json::Str(self.string()),
            b't' => {
                assert_eq!(&self.src[self.pos..self.pos + 4], b"true");
                self.pos += 4;
                Json::Bool
            }
            b'f' => {
                assert_eq!(&self.src[self.pos..self.pos + 5], b"false");
                self.pos += 5;
                Json::Bool
            }
            b'n' => {
                assert_eq!(&self.src[self.pos..self.pos + 4], b"null");
                self.pos += 4;
                Json::Null
            }
            b'-' | b'0'..=b'9' => Json::Int(self.integer()),
            other => panic!("unexpected JSON byte `{}` at {}", other as char, self.pos),
        }
    }

    fn object(&mut self) -> Json {
        self.pos += 1; // '{'
        let mut fields = Vec::new();
        if self.peek() == b'}' {
            self.pos += 1;
            return Json::Obj(fields);
        }
        loop {
            assert_eq!(self.peek(), b'"', "expected object key at {}", self.pos);
            let key = self.string();
            assert_eq!(self.peek(), b':', "expected ':' at {}", self.pos);
            self.pos += 1;
            let val = self.value();
            fields.push((key, val));
            match self.peek() {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Json::Obj(fields);
                }
                other => panic!("expected ',' or '}}' at {}, got {}", self.pos, other as char),
            }
        }
    }

    fn array(&mut self) -> Json {
        self.pos += 1; // '['
        let mut items = Vec::new();
        if self.peek() == b']' {
            self.pos += 1;
            return Json::Arr(items);
        }
        loop {
            items.push(self.value());
            match self.peek() {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Json::Arr(items);
                }
                other => panic!("expected ',' or ']' at {}, got {}", self.pos, other as char),
            }
        }
    }

    fn string(&mut self) -> String {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.pos += 1;
            match b {
                b'"' => return out,
                b'\\' => {
                    let esc = self.src[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.hex_u16();
                            if (0xD800..=0xDBFF).contains(&code) {
                                assert_eq!(&self.src[self.pos..self.pos + 2], b"\\u");
                                self.pos += 2;
                                let low = self.hex_u16();
                                let scalar = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                out.push(char::from_u32(scalar).unwrap());
                            } else {
                                out.push(char::from_u32(code as u32).unwrap());
                            }
                        }
                        other => panic!("unsupported JSON escape `\\{}`", other as char),
                    }
                }
                _ if b < 0x80 => out.push(b as char),
                _ => {
                    let start = self.pos - 1;
                    let width = if b & 0xE0 == 0xC0 {
                        2
                    } else if b & 0xF0 == 0xE0 {
                        3
                    } else {
                        4
                    };
                    let s = std::str::from_utf8(&self.src[start..start + width]).unwrap();
                    out.push_str(s);
                    self.pos = start + width;
                }
            }
        }
        panic!("unterminated JSON string");
    }

    fn hex_u16(&mut self) -> u16 {
        let s = std::str::from_utf8(&self.src[self.pos..self.pos + 4]).unwrap();
        self.pos += 4;
        u16::from_str_radix(s, 16).unwrap()
    }

    fn integer(&mut self) -> i64 {
        let start = self.pos;
        if self.src[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.src[start..self.pos]).unwrap();
        s.parse::<i64>().unwrap()
    }
}

#[test]
fn wycheproof_xchacha20_poly1305() {
    initialize().expect("sodium init");
    let raw = fs::read_to_string(vector_path("xchacha20_poly1305_test.json")).unwrap();
    let root = Parser::parse(&raw);
    let expected_total = root.get("numberOfTests").as_i64() as usize;

    let (mut total, mut valid, mut invalid, mut invalid_size, mut acceptable) = (0, 0, 0, 0, 0);
    for group in root.get("testGroups").as_arr() {
        for tc in group.get("tests").as_arr() {
            total += 1;
            let tc_id = tc.get("tcId").as_i64();
            let result = tc.get("result").as_str();
            let key = decode_hex(tc.get("key").as_str());
            let iv = decode_hex(tc.get("iv").as_str());
            let aad = decode_hex(tc.get("aad").as_str());
            let msg = decode_hex(tc.get("msg").as_str());
            let ct = decode_hex(tc.get("ct").as_str());
            let tag = decode_hex(tc.get("tag").as_str());

            if key.len() != 32 || iv.len() != 24 || tag.len() != 16 {
                assert_eq!(
                    result, "invalid",
                    "XChaCha20-Poly1305 tcId={tc_id}: unexpected non-invalid bad-size vector"
                );
                invalid_size += 1;
                continue;
            }

            let mut combined = Vec::with_capacity(ct.len() + tag.len());
            combined.extend_from_slice(&ct);
            combined.extend_from_slice(&tag);

            let mut decrypted = vec![0u8; ct.len()];
            let mut dec_len: u64 = 0;
            let mut dummy = 0u8;
            let dec_out = if decrypted.is_empty() {
                &mut dummy as *mut u8
            } else {
                decrypted.as_mut_ptr()
            };
            // SAFETY: libsodium is initialized; key (32), iv (24), combined (>= 16), aad, and dec_out are valid.
            let dec_rc = unsafe {
                crypto_aead_xchacha20poly1305_ietf_decrypt(
                    dec_out,
                    &mut dec_len,
                    std::ptr::null_mut(),
                    combined.as_ptr(),
                    combined.len() as u64,
                    non_null_ptr(&aad),
                    aad.len() as u64,
                    iv.as_ptr(),
                    key.as_ptr(),
                )
            };

            match result {
                "valid" => {
                    assert_eq!(dec_rc, 0, "XChaCha20-Poly1305 tcId={tc_id}: decrypt failed");
                    assert_eq!(dec_len as usize, msg.len());
                    assert_eq!(decrypted, msg, "XChaCha20-Poly1305 tcId={tc_id}: plaintext mismatch");

                    let mut encrypted = vec![0u8; msg.len() + 16];
                    let mut enc_len: u64 = 0;
                    // SAFETY: libsodium is initialized; buffers match required sizes.
                    let enc_rc = unsafe {
                        crypto_aead_xchacha20poly1305_ietf_encrypt(
                            encrypted.as_mut_ptr(),
                            &mut enc_len,
                            non_null_ptr(&msg),
                            msg.len() as u64,
                            non_null_ptr(&aad),
                            aad.len() as u64,
                            std::ptr::null(),
                            iv.as_ptr(),
                            key.as_ptr(),
                        )
                    };
                    assert_eq!(enc_rc, 0, "XChaCha20-Poly1305 tcId={tc_id}: encrypt failed");
                    assert_eq!(enc_len as usize, combined.len());
                    assert_eq!(encrypted, combined, "XChaCha20-Poly1305 tcId={tc_id}: ct+tag mismatch");
                    valid += 1;
                }
                "invalid" => {
                    assert_ne!(
                        dec_rc, 0,
                        "XChaCha20-Poly1305 tcId={tc_id}: invalid vector was accepted!"
                    );
                    invalid += 1;
                }
                "acceptable" => {
                    acceptable += 1;
                }
                other => panic!("unknown Wycheproof result `{other}`"),
            }
        }
    }

    assert_eq!(total, expected_total);
    eprintln!(
        "[Wycheproof XChaCha20-Poly1305] total={total} passed: valid={valid}, invalid_rejected={invalid}, invalid_param_size={invalid_size}, acceptable={acceptable}"
    );
}

#[cfg(feature = "file")]
#[test]
fn wycheproof_ed25519() {
    use crate::ffi::sign;

    let raw = fs::read_to_string(vector_path("ed25519_test.json")).unwrap();
    let root = Parser::parse(&raw);
    let expected_total = root.get("numberOfTests").as_i64() as usize;

    let (mut total, mut valid, mut invalid, mut invalid_size) = (0, 0, 0, 0);
    let (mut acceptable_accepted, mut acceptable_rejected) = (0, 0);
    let mut acceptable_details: Vec<String> = Vec::new();

    for group in root.get("testGroups").as_arr() {
        let pk_bytes = decode_hex(group.get("publicKey").get("pk").as_str());
        for tc in group.get("tests").as_arr() {
            total += 1;
            let tc_id = tc.get("tcId").as_i64();
            let result = tc.get("result").as_str();
            let msg = decode_hex(tc.get("msg").as_str());
            let sig_bytes = decode_hex(tc.get("sig").as_str());
            let flags: Vec<&str> = tc.get("flags").as_arr().iter().map(Json::as_str).collect();

            let (Ok(pk), Ok(sig)) = (
                <[u8; 32]>::try_from(pk_bytes.as_slice()),
                <[u8; 64]>::try_from(sig_bytes.as_slice()),
            ) else {
                assert_eq!(
                    result, "invalid",
                    "Ed25519 tcId={tc_id}: wrong-length key/sig not marked invalid"
                );
                invalid_size += 1;
                continue;
            };

            let verdict = sign::verify(&pk, &msg, &sig);
            match result {
                "valid" => {
                    assert!(
                        verdict.is_ok(),
                        "Ed25519 tcId={tc_id} ({flags:?}): valid signature rejected!"
                    );
                    valid += 1;
                }
                "invalid" => {
                    assert!(
                        verdict.is_err(),
                        "Ed25519 tcId={tc_id} ({flags:?}): invalid signature ACCEPTED!"
                    );
                    invalid += 1;
                }
                "acceptable" => {
                    if verdict.is_ok() {
                        acceptable_accepted += 1;
                        acceptable_details.push(format!("tcId={tc_id} ACCEPTED {flags:?}"));
                    } else {
                        acceptable_rejected += 1;
                        acceptable_details.push(format!("tcId={tc_id} REJECTED {flags:?}"));
                    }
                }
                other => panic!("unknown Wycheproof result `{other}`"),
            }
        }
    }

    assert_eq!(total, expected_total);
    eprintln!(
        "[Wycheproof Ed25519 via rspa::ffi::sign::verify] total={total} passed: valid={valid}, invalid_rejected={invalid}, invalid_size={invalid_size}, acceptable_accepted={acceptable_accepted}, acceptable_rejected={acceptable_rejected}"
    );
    for detail in &acceptable_details {
        eprintln!("  acceptable policy: {detail}");
    }
}

#[test]
fn wycheproof_hmac_sha512_256() {
    initialize().expect("sodium init");
    let raw = fs::read_to_string(vector_path("hmac_sha512_test.json")).unwrap();
    let root = Parser::parse(&raw);
    let expected_total = root.get("numberOfTests").as_i64() as usize;

    let (mut total, mut tested, mut valid, mut invalid, mut skipped_512) = (0, 0, 0, 0, 0);
    for group in root.get("testGroups").as_arr() {
        let tag_bits = group.get("tagSize").as_i64();
        for tc in group.get("tests").as_arr() {
            total += 1;
            if tag_bits != 256 {
                skipped_512 += 1;
                continue;
            }
            tested += 1;
            let tc_id = tc.get("tcId").as_i64();
            let result = tc.get("result").as_str();
            let key = decode_hex(tc.get("key").as_str());
            let msg = decode_hex(tc.get("msg").as_str());
            let tag = decode_hex(tc.get("tag").as_str());

            let mut state = HmacSha512256State([0u8; 416]);
            let mut computed = [0u8; 32];
            // SAFETY: libsodium initialized; state matches native/frame_mac.c static assertions.
            unsafe {
                assert_eq!(
                    crypto_auth_hmacsha512256_init(&mut state, non_null_ptr(&key), key.len()),
                    0
                );
                assert_eq!(
                    crypto_auth_hmacsha512256_update(&mut state, non_null_ptr(&msg), msg.len() as u64),
                    0
                );
                assert_eq!(
                    crypto_auth_hmacsha512256_final(&mut state, computed.as_mut_ptr()),
                    0
                );
            }

            let matched = tag.len() == 32
                && unsafe { crypto_verify_32(computed.as_ptr(), tag.as_ptr()) } == 0;
            match result {
                "valid" => {
                    assert!(matched, "HMAC-SHA-512-256 tcId={tc_id}: valid MAC rejected!");
                    valid += 1;
                }
                "invalid" => {
                    assert!(!matched, "HMAC-SHA-512-256 tcId={tc_id}: invalid MAC accepted!");
                    invalid += 1;
                }
                other => panic!("unknown Wycheproof result `{other}`"),
            }
        }
    }

    assert_eq!(total, expected_total);
    eprintln!(
        "[Wycheproof HMAC-SHA-512 (256-bit truncated)] total_in_file={total}, tested_256bit={tested} passed: valid={valid}, invalid_rejected={invalid} (skipped_512bit={skipped_512})"
    );
}
