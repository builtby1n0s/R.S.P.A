"""Offline AES-256-GCM-SIV evaluation using public RFC 8452 Appendix C.2 inputs."""

import platform

import cryptography
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends.openssl import backend
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV


KEY = bytes.fromhex("01" + "00" * 31)
NONCE = bytes.fromhex("03" + "00" * 11)
# (plaintext, associated data, ciphertext followed by the 16-byte tag)
VECTORS = (
    ("", "", "07f5f4169bbf55a8400cd47ea6fd400f"),
    ("0100000000000000", "", "c2ef328e5c71c83b843122130f7364b761e0b97427e3df28"),
    (
        "02000000000000000000000000000000",
        "01",
        "c91545823cc24f17dbb0e9e807d5ec17b292d28ff61189e8e49f3875ef91aff7",
    ),
)


def flip(data, index):
    changed = bytearray(data)
    changed[index] ^= 1
    return bytes(changed)


def evaluate():
    print(f"Python {platform.python_version()}, cryptography {cryptography.__version__}, "
          f"{backend.openssl_version_text()}")
    cipher = AESGCMSIV(KEY)
    for plain_hex, aad_hex, expected_hex in VECTORS:
        plaintext, aad, expected = map(bytes.fromhex, (plain_hex, aad_hex, expected_hex))
        if cipher.encrypt(NONCE, plaintext, aad) != expected:
            raise RuntimeError("seal disagrees with RFC 8452 C.2")
        if cipher.decrypt(NONCE, expected, aad) != plaintext:
            raise RuntimeError("open disagrees with RFC 8452 C.2")
    print("PASS 3 RFC 8452 C.2 vectors, seal and open")

    plaintext, aad, sealed = map(bytes.fromhex, VECTORS[-1])
    for field, key, nonce, data, context in (
        ("key", flip(KEY, 0), NONCE, sealed, aad),
        ("nonce", KEY, flip(NONCE, 0), sealed, aad),
        ("AAD", KEY, NONCE, sealed, flip(aad, 0)),
        ("ciphertext", KEY, NONCE, flip(sealed, 0), aad),
        ("tag", KEY, NONCE, flip(sealed, -1), aad),
    ):
        try:
            AESGCMSIV(key).decrypt(nonce, data, context)
        except InvalidTag:
            continue
        raise RuntimeError(f"unexpected acceptance with changed {field}")
    print("PASS changed key, nonce, AAD, ciphertext and tag each rejected")

    # Reuse deliberately demonstrates the residual equality signal.
    repeat = cipher.encrypt(NONCE, plaintext, aad)
    distinct = cipher.encrypt(NONCE, flip(plaintext, 0), aad)
    if repeat != sealed or distinct == sealed:
        raise RuntimeError("unexpected repeated-nonce result for public fixtures")
    print("PASS repeated key/nonce/AAD/plaintext gives equal output; changed fixture differs")


if __name__ == "__main__":
    evaluate()
