"""Independent public GF(256) and Bech32m fixtures. Uses only Python's stdlib."""

import argparse
from hashlib import blake2b
from pathlib import Path


def bech(hrp, data):
    bits = "".join(format(b, "08b") for b in data)
    bits += "0" * (-len(bits) % 5)
    words = [int(bits[i:i + 5], 2) for i in range(0, len(bits), 5)]
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    generators = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    chk = 1
    for w in expanded + words + [0] * 6:
        top = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ w
        for i, gen in enumerate(generators):
            if (top >> i) & 1:
                chk ^= gen
    chk ^= 0x2bc830a3
    words += [(chk >> i) & 31 for i in range(25, -1, -5)]
    return hrp + "1" + "".join("qpzry9x8gf2tvdw0s3jn54khce6mua7l"[w] for w in words)


def multiply(x, y):
    # Unreduced carryless product followed by binary polynomial long division.
    product = 0
    for i in range(8):
        if x & (1 << i):
            product ^= y << i
    while product.bit_length() > 8:
        product ^= 0x11b << (product.bit_length() - 9)
    return product


def vector():
    key = bytes(range(32))
    meta = bytes([1, 3, 5]) + bytes(range(0xa0, 0xb0))
    check_key = blake2b(key=key, person=b"RSPSHR01", digest_size=32).digest()
    secret = key + blake2b(meta, key=check_key, digest_size=16).digest()
    lines = [bech("rspk", bytes([1]) + key)]
    for x in range(1, 6):
        f = bytes(s ^ multiply(j+1, x) ^ multiply(0x80+j, multiply(x,x))
                  for j, s in enumerate(secret))
        lines.extend([bech("rsph", meta + bytes([x]) + f[32:]),
                      bech("rsps", meta[3:] + bytes([x]) + f[:32])])
    # Threshold share 5 with one altered field element and a recomputed
    # Bech32m checksum. This must fail even though both lines parse.
    lines.extend([lines[-2], bech("rsps", meta[3:] + b"\x05" + bytes([f[0] ^ 1]) + f[1:32])])
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    fixture = Path(__file__).parent / "vectors" / "paper.txt"
    expected = vector()
    assert bech("a", b"") == "a1lqfn3a"
    assert multiply(0x57,0x83) == 0xc1
    if args.check:
        if fixture.read_text("ascii") != expected:
            raise SystemExit("paper fixtures differ")
        print("Paper master and five 3-of-5 share fixtures match.")
    else:
        fixture.write_bytes(expected.encode("ascii"))
