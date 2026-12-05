"""Reproduce the public passphrase-slot and signed seekable format vectors."""
import argparse
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import reference_v2 as ref


def slot_vector():
    ref.SINGLE_PASS = True
    example = ref.vectors()
    capsule = example["key02"]
    slot_secret = example["master"]
    file_master = bytes(range(32, 64))
    header = b"RSPSLT01" + bytes(range(24)) + b"\x01"
    capsule_hash = hashlib.blake2b(capsule, digest_size=32).digest()
    aad = b"rspa/slot/v1" + header + b"\x00\x02" + capsule_hash
    wrap_key = ref.kdf(slot_secret, b"RSPSWR01", 0)
    record = ref.record(wrap_key, aad, file_master, 0, bytes([5]) * 24)
    table = header + b"\x02" + ref.be32(len(capsule)) + capsule + record
    tag_key = ref.kdf(file_master, b"RSPSMAC1", 0)
    return table + hashlib.blake2b(table, key=tag_key, digest_size=32).digest()


def signed_seek_vector():
    # Historical sender formula. The current reader must still accept this wire.
    ref.SINGLE_PASS = False
    master = bytes(range(32))
    header = b"RSPASK01" + bytes(range(24)) + b"\x01" + (5).to_bytes(8, "big")
    block = ref.record(master, b"rspa/seek/block/v1" + header + bytes(8),
                       b"hello", 0, bytes([0x11]) * 24)
    table = hashlib.sha256(block).digest()
    root = hashlib.sha256(table).digest()
    seal = ref.record(master, b"rspa/seek/index/v1" + header + root, b"", 1,
                      bytes([0x22]) * 24)
    signer = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
    signature = signer.sign(b"rspa/seek/ed25519/v1" + header + root + seal)
    return header + block + table + seal + signature


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare without writing")
    args = parser.parse_args()
    directory = Path(__file__).resolve().parent / "vectors"
    for name, wire in (("passphrase-slot.bin", slot_vector()),
                       ("signed-seek.bin", signed_seek_vector())):
        path = directory / name
        if args.check:
            if path.read_bytes() != wire:
                raise SystemExit(f"{name} differs from the independent generator")
            print(f"{name}: {len(wire)} bytes match")
        else:
            directory.mkdir(exist_ok=True)
            path.write_bytes(wire)
