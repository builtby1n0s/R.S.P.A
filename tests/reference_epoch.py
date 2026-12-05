"""Check the public RSPSTR02 decoder and epoch-key fixtures independently."""
import hmac
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from reference_v2 import be32, frame, hchacha20, kdf


def epoch_key(role, epoch):
    base = kdf(bytes(range(32)), b"RSPKAE03", role)
    return kdf(base, b"RSPEPC02", epoch)


def public_file():
    header = b"RSPSTR02" + bytes(range(24)) + be32(0)
    aad = header + bytes(4 + 2 + 32)  # epoch 0, slot 0, initial chain
    nonce = bytes(range(0xa0, 0xb8))
    record_header = frame(b"\x03", nonce, aad)
    msg = b"example"
    payload = b"\x01" + be32(len(msg)) + msg
    aead = ChaCha20Poly1305(hchacha20(epoch_key(1, 0), nonce[:16]))
    inner = aead.encrypt(bytes(4) + nonce[16:], payload, record_header)
    outer = hmac.digest(epoch_key(2, 0), frame(record_header, inner[:-16], inner[-16:]), "sha512")[:32]
    return header + frame(b"\x03" + nonce + inner + outer)


if __name__ == "__main__":
    reference = {
        "wire": public_file(),
        "epoch1_enc": epoch_key(1, 1),
        "last_epoch_mac": epoch_key(2, 0xffffffff),
    }
    doc = Path(__file__).resolve().parents[1] / "docs" / "epoch-stream.md"
    lines = doc.read_text(encoding="utf-8").splitlines()
    for key, value in reference.items():
        if lines.count(key + "=" + value.hex()) != 1:
            raise SystemExit("epoch fixture mismatch for " + key)
    print("RSPSTR02 wire and epoch-key fixtures match.")
