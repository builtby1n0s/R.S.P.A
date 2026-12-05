pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

pub fn master() -> [u8; 32] {
    std::array::from_fn(|i| i as u8)
}

// The complete 78-byte record from rust-spark-aead-design.md.
pub fn fixture() -> Vec<u8> {
    hex(concat!(
        "03",
        "000102030405060708090a0b0c0d0e0f1011121314151617",
        "e8d9eb2727",
        "f5a6808d51ab5c53828e28540904de06",
        "be6d1bd25f4a5ff77a440d65a2aa0a22b1e034b619691f30d362102064105f6a"
    ))
}

pub fn bad_inner() -> Vec<u8> {
    let mut wire = fixture();
    wire[30] ^= 1;
    // Independently recomputed over the corrupted inner tag using Python
    // hashlib.blake2b and hmac.digest(..., "sha512")[:32].
    wire[46..].copy_from_slice(&hex(
        "d27bbc88ead9a15fdc67f3ec668b52abbe42564a7e171f7d6bc250ff0007184d",
    ));
    wire
}
