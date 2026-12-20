"""GGUF metadata reader (llama.cpp's file format), written against the spec, without the `gguf` package.

Layout: magic `GGUF`, uint32 version (2 or 3; lengths and counts are uint64), uint64 tensor count, uint64 key/value
count, then the key/value pairs. A key is a string; a value is a uint32 type and its data. Strings are a uint64
length and UTF-8 bytes. Arrays are a uint32 element type, a uint64 count and the elements. Files may be big-endian
(the version reads as a huge number in little-endian).

Every length is checked against what is left of the file and against the limits below before anything is read or
allocated, so a hostile header cannot make the reader allocate or fetch more than the limits allow. String arrays
(the vocabulary) must be read element by element; numeric arrays are skipped with a seek unless asked for.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import BinaryIO

MAGIC = b"GGUF"

UINT8, INT8, UINT16, INT16, UINT32, INT32, FLOAT32, BOOL, STRING, ARRAY, UINT64, INT64, FLOAT64 = range(13)
SCALAR = {UINT8: "B", INT8: "b", UINT16: "H", INT16: "h", UINT32: "I", INT32: "i", FLOAT32: "f", BOOL: "?",
          UINT64: "Q", INT64: "q", FLOAT64: "d"}

MAX_KEYS = 10_000
MAX_STRING = 64 * 1024 * 1024
MAX_KEY_LEN = 64 * 1024
MAX_TOTAL = 256 * 1024 * 1024
MAX_ARRAY_ITEMS = 50_000_000
MAX_DEPTH = 4
# Numeric arrays worth keeping in memory (the rest are skipped): token types tell control tokens apart.
KEEP_NUMERIC = {"tokenizer.ggml.token_type"}


class GGUFError(Exception):
    pass


@dataclass
class GGUFInfo:
    version: int
    tensor_count: int
    big_endian: bool
    metadata: dict = field(default_factory=dict)
    bytes_read: int = 0

    def strings(self, skip: tuple[str, ...] = ("tokenizer.ggml.tokens", "tokenizer.ggml.merges")) -> dict[str, str]:
        """Every string value (array items as `key[i]`), except the vocabulary: what M2/M3 scan."""
        out = {}
        for k, v in self.metadata.items():
            if k in skip:
                continue
            if isinstance(v, str):
                out[k] = v
            elif isinstance(v, list):
                for i, item in enumerate(v):
                    if isinstance(item, str):
                        out[f"{k}[{i}]"] = item
        return out


class _Reader:
    def __init__(self, f: BinaryIO, size: int, max_total: int):
        self.f, self.size, self.max_total = f, size, max_total
        self.pos = f.tell()
        self.read_total = 0
        self.e = "<"

    def left(self) -> int:
        return self.size - self.pos

    def take(self, n: int) -> bytes:
        if n < 0 or n > self.left():
            raise GGUFError(f"past end of file: {n} bytes requested, {self.left()} left (offset {self.pos})")
        if self.read_total + n > self.max_total:
            raise GGUFError(f"metadata read limit ({self.max_total} bytes) exceeded")
        data = self.f.read(n)
        if len(data) != n:
            raise GGUFError("file shorter than expected")
        self.pos += n
        self.read_total += n
        return data

    def skip(self, n: int) -> None:
        if n < 0 or n > self.left():
            raise GGUFError(f"past end of file: {n} bytes to skip, {self.left()} left")
        self.f.seek(n, 1)
        self.pos += n

    def unpack(self, fmt: str):
        size = struct.calcsize(fmt)
        return struct.unpack(self.e + fmt, self.take(size))[0]

    def string(self, limit: int = MAX_STRING) -> str:
        n = self.unpack("Q")
        if n > limit:
            raise GGUFError(f"string of {n} bytes exceeds the limit ({limit})")
        return self.take(n).decode("utf-8", errors="replace")


def _value(r: _Reader, vtype: int, key: str, depth: int = 0):
    if vtype in SCALAR:
        return r.unpack(SCALAR[vtype])
    if vtype == STRING:
        return r.string()
    if vtype == ARRAY:
        if depth >= MAX_DEPTH:
            raise GGUFError(f"{key}: nested array depth limit exceeded")
        etype = r.unpack("I")
        count = r.unpack("Q")
        if count > MAX_ARRAY_ITEMS:
            raise GGUFError(f"{key}: array of {count} items exceeds the limit")
        if etype in SCALAR:
            width = struct.calcsize(SCALAR[etype])
            if count * width > r.left():
                raise GGUFError(f"{key}: array runs past end of file")
            if key in KEEP_NUMERIC:
                data = r.take(count * width)
                return list(struct.unpack(f"{r.e}{count}{SCALAR[etype]}", data))
            r.skip(count * width)
            return f"<numeric array of {count} items skipped>"
        if etype in (STRING, ARRAY):
            # Each string needs at least its 8-byte length: a count larger than that is a lie.
            if count * 8 > r.left():
                raise GGUFError(f"{key}: array of {count} items does not fit in the file")
            return [_value(r, etype, key, depth + 1) for _ in range(count)]
        raise GGUFError(f"{key}: unknown array item type {etype}")
    raise GGUFError(f"{key}: unknown value type {vtype}")


def read_gguf(f: BinaryIO, size: int, max_total: int = MAX_TOTAL) -> GGUFInfo:
    r = _Reader(f, size, max_total)
    if r.take(4) != MAGIC:
        raise GGUFError("no GGUF magic")
    raw_version = r.take(4)
    version = struct.unpack("<I", raw_version)[0]
    big = False
    if version not in (2, 3) and struct.unpack(">I", raw_version)[0] in (2, 3):
        version, big, r.e = struct.unpack(">I", raw_version)[0], True, ">"
    if version not in (2, 3):
        raise GGUFError(f"unsupported GGUF version {version}")
    tensors = r.unpack("Q")
    kv_count = r.unpack("Q")
    if kv_count > MAX_KEYS:
        raise GGUFError(f"{kv_count} keys, limit {MAX_KEYS}")
    info = GGUFInfo(version, tensors, big)
    for _ in range(kv_count):
        key = r.string(MAX_KEY_LEN)
        vtype = r.unpack("I")
        info.metadata[key] = _value(r, vtype, key)
    info.bytes_read = r.read_total
    return info
