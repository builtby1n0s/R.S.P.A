"""ctypes bindings for Windows x64 R.S.P.A ABI v1. No third-party packages."""
import ctypes as C
from pathlib import Path
from threading import Lock

_BYTE = C.POINTER(C.c_uint8)
_SIZE = C.c_size_t
_HANDLE = C.c_void_p


class RecordError(Exception):
    def __init__(self, status):
        self.status = status
        super().__init__(f"R.S.P.A status {status}")


def _check(status):
    if status:
        raise RecordError(status)


def _writable(data):
    return (C.c_uint8 * len(data)).from_buffer(data)


class Library:
    def __init__(self, path):
        dll = C.CDLL(str(Path(path).resolve(strict=True)))
        self.dll = dll
        signatures = {
            "abi_version": (C.c_uint32, []),
            "initialize": (C.c_int32, []),
            "sealer_generate": (C.c_int32, [C.POINTER(_HANDLE), _BYTE, _SIZE]),
            "opener_import": (C.c_int32, [C.POINTER(_HANDLE), _BYTE, _SIZE]),
            "sealer_free": (None, [_HANDLE]),
            "opener_free": (None, [_HANDLE]),
        }
        for op in ("seal", "open"):
            signatures[op] = (C.c_int32, [_HANDLE, C.c_char_p, _SIZE, C.c_char_p,
                                          _SIZE, _BYTE, _SIZE, C.POINTER(_SIZE)])
        for name, (result, args) in signatures.items():
            fn = getattr(dll, "rspa_v1_" + name)
            fn.argtypes, fn.restype = args, result
        if dll.rspa_v1_abi_version() != 1:
            raise RuntimeError("incompatible R.S.P.A ABI")
        _check(dll.rspa_v1_initialize())

    def sealer(self, master: bytearray):
        """Generate a sender and write its fresh secret into a 32-byte bytearray."""
        return Sealer(self, master)

    def opener(self, master: bytearray):
        return Opener(self, master)


class _Handle:
    def __init__(self, lib, master, create, release):
        if len(master) != 32:
            raise ValueError("master must be 32 bytes")
        self._lock = Lock()
        self._lib = lib
        self._release = release
        self._handle = _HANDLE()
        _check(create(C.byref(self._handle), _writable(master), len(master)))

    def __copy__(self):
        raise TypeError("record handles cannot be copied")

    def __deepcopy__(self, memo):
        return self.__copy__()

    def close(self):
        with self._lock:
            if self._handle:
                self._release(self._handle)
                self._handle = _HANDLE()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def __del__(self):
        if getattr(self, "_handle", None):
            self.close()

    def _call(self, fn, aad, data, length):
        if not isinstance(aad, bytes) or not isinstance(data, bytes):
            raise TypeError("aad and input must be bytes")
        out = bytearray(length)
        written = _SIZE()
        with self._lock:
            if not self._handle:
                raise ValueError("handle is closed")
            _check(fn(self._handle, aad, len(aad), data, len(data),
                      _writable(out), len(out), C.byref(written)))
        return out


class Sealer(_Handle):
    def __init__(self, lib, master):
        super().__init__(lib, master, lib.dll.rspa_v1_sealer_generate, lib.dll.rspa_v1_sealer_free)

    def seal(self, aad: bytes, plaintext: bytes) -> bytes:
        if len(plaintext) > 65536 or len(aad) > 4096:
            raise RecordError(1)
        return bytes(self._call(self._lib.dll.rspa_v1_seal, aad, plaintext, len(plaintext) + 73))


class Opener(_Handle):
    def __init__(self, lib, master):
        super().__init__(lib, master, lib.dll.rspa_v1_opener_import, lib.dll.rspa_v1_opener_free)

    def open(self, aad: bytes, record: bytes) -> bytearray:
        if not 73 <= len(record) <= 65609:
            raise RecordError(2)
        return self._call(self._lib.dll.rspa_v1_open, aad, record, len(record) - 73)
