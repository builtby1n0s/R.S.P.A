import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "bindings/python"))
from rspa import Library, RecordError

lib = Library(sys.argv[1])
master = bytearray(32)
with lib.sealer(master) as sender, lib.opener(master) as receiver:
    master[:] = bytes(32)
    for clear in (b"", b"binary\0data", bytes(65536)):
        wire = sender.seal(b"c\0x", clear)
        assert len(wire) == len(clear) + 73 and wire[0] == 3
        assert receiver.open(b"c\0x", wire) == clear
        try:
            receiver.open(b"bad", wire)
        except RecordError as error:
            assert error.status == 2
        else:
            raise AssertionError("wrong AAD accepted")
fixture = bytes.fromhex(
    "03000102030405060708090a0b0c0d0e0f1011121314151617e8d9eb2727"
    "f5a6808d51ab5c53828e28540904de06be6d1bd25f4a5ff77a440d65a2aa"
    "0a22b1e034b619691f30d362102064105f6a")
with lib.opener(bytearray(range(32))) as receiver:
    assert receiver.open(b"ctx", fixture) == b"hello"
print("Python ABI contract passed")
