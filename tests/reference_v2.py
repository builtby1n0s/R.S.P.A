"""Generate the public RSPA v2 known answers using Python cryptography and hashlib."""
import hashlib
import hmac
import struct
import argparse
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

SINGLE_PASS = True


def kdf(master, context, slot):
    return hashlib.blake2b(key=master, salt=struct.pack("<Q", slot), person=context,
                           digest_size=32).digest()


def be32(n):
    return struct.pack(">I", n)


def frame(*fields):
    return b"".join(be32(len(f)) + f for f in fields)


def hchacha20(key, nonce16):
    state = list(struct.unpack("<16I", b"expand 32-byte k" + key + nonce16))

    def quarter(a, b, c, d):
        for left, right, turn in [(a, d, 16), (c, b, 12), (a, d, 8), (c, b, 7)]:
            addend = b if left == a else d
            state[left] = (state[left] + state[addend]) & 0xffffffff
            x = state[right] ^ state[left]
            state[right] = ((x << turn) | (x >> (32 - turn))) & 0xffffffff

    for _ in range(10):
        for i in range(4):
            quarter(i, 4+i, 8+i, 12+i)
        for i in range(4):
            quarter(i, 4+(i+1)%4, 8+(i+2)%4, 12+(i+3)%4)
    return struct.pack("<8I", *state[:4], *state[12:])


def record(master, aad, msg, slot, random, stream=False):
    enc, mac, nk = [kdf(master, b"RSPKAE03", i) for i in (1, 2, 3)]
    if stream:
        enc, mac = [kdf(k, b"RSPSTR01", 1) for k in (enc, mac)]

    def digest(data, length):
        return hashlib.blake2b(data, key=nk, digest_size=length).digest()

    if SINGLE_PASS:
        nonce = digest(frame(b"RSPNON04", struct.pack(">Q", slot), random, aad, msg), 24)
    else:
        nonce = digest(b"RSPNON03" + struct.pack(">Q", slot) + random + digest(aad, 32) + digest(msg, 32), 24)
    header = frame(b"\x03", nonce, aad)
    inner = ChaCha20Poly1305(hchacha20(enc, nonce[:16])).encrypt(
        bytes(4) + nonce[16:], msg, header)
    tag = hmac.digest(mac, frame(header, inner[:-16], inner[-16:]), "sha512")[:32]
    return b"\x03" + nonce + inner + tag


def vectors(memory_mib=64):
    master = bytes(range(32))
    stream_id = bytes(range(24))
    parts = (b"first\0", b"last\xff")
    plain = b"".join(parts)
    wire = b"RSPAFS01" + stream_id
    previous = bytes(32)
    for i, chunk in enumerate(parts):
        aad = b"RSPSTR01\x01" + stream_id + struct.pack(">Q", i) + previous + b"rspa/file/v2"
        payload = bytes([i]) + be32(len(chunk)) + chunk
        r = record(master, aad, payload, i, bytes([i+1])*24, stream=True)
        wire += frame(r)
        previous = r[-32:]
    salt = bytes(range(16))
    password = b"public test passphrase"
    header = b"RSPKEY02\x02" + struct.pack(">QQ", 3, memory_mib << 20) + salt
    wrapping = Argon2id(salt=salt, length=32, iterations=3, lanes=1,
                        memory_cost=memory_mib*1024).derive(password)
    return {
        "master": master, "plaintext": plain, "passphrase": password,
        "v1": record(master, b"rspa/file/v1", plain, 0, bytes([3])*24),
        "v2": wire,
        "key02": header + record(wrapping, b"rspa/keywrap/v2"+header, master, 0, bytes([4])*24),
        "truncated": wire[:-1], "trailing": wire + b"\0",
        "wrong_passphrase": password + b"!", "header_tamper": wire[:8]+bytes([wire[8]^1])+wire[9:],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare the committed fixtures without rewriting them")
    args = parser.parse_args()
    header = """# Public v2 test vectors

All values below are hexadecimal. These are public fixtures. Reproduce with
`python tests/reference_v2.py` using Python cryptography with Argon2id support.
Use `python tests/reference_v2.py --check` to compare the fixtures without writing.
The independent generator uses hashlib, HMAC, HChaCha20 and IETF ChaCha20-Poly1305.
Record random draws are 24 copies of 03 for v1, 01 then 02 for v2, and 04 for
the wrapped key. Stream ID and salt count up from zero. The two chunks carry
six and five user bytes. The four negative cases must fail verification and
decryption, with no published plaintext. Use the valid portable envelope and
v2 file for the wrong-passphrase case and the raw master for damaged containers.
The first set preserves RSPNON03 sender compatibility.

```text
"""
    SINGLE_PASS = False
    output = header + "".join(f"{name}={data.hex()}\n" for name, data in vectors().items()) + "```\n"
    SINGLE_PASS = True
    current = vectors()
    output += "\nRSPNON04 with the same inputs and the historical 64 MiB wrapping cost:\n\n```text\n"
    for name in ["v1", "v2", "key02"]:
        output += f"{name}_nonce04={current[name].hex()}\n"
    output += "```\n"
    output += "\nThe current portable writer uses 256 MiB.\n\n```text\n"
    output += "key02_256m=" + vectors(256)["key02"].hex() + "\n```\n"
    path = Path(__file__).resolve().parents[1] / "docs/test-vectors-v2.md"
    if args.check:
        if path.read_text(encoding="utf-8") != output:
            raise SystemExit("v2 fixtures differ")
        print("All v2 fixture bytes match the independent generator.")
    else:
        path.write_bytes(output.encode())
