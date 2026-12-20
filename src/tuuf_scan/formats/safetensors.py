"""safetensors header reader: the 8-byte little-endian header length, then a JSON header, then tensor bytes.

Only the header is read. It is checked the way a loader relies on it: every tensor's byte range lies inside the data
area, matches its dtype and shape, and the ranges neither overlap nor leave gaps. `__metadata__` is a flat str→str
map that loaders ignore, so text can be parked there; it is handed to the text scanners.
"""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass, field
from math import prod
from typing import BinaryIO

HEADER_BOMB = 100 * 1024 * 1024  # the safetensors library itself refuses larger headers
DTYPE_BITS = {
    "BOOL": 8, "U8": 8, "I8": 8, "F8_E5M2": 8, "F8_E4M3": 8, "F8_E8M0": 8, "U16": 16, "I16": 16, "F16": 16,
    "BF16": 16, "U32": 32, "I32": 32, "F32": 32, "U64": 64, "I64": 64, "F64": 64, "C64": 64, "F4": 4, "F6_E2M3": 6,
    "F6_E3M2": 6, "F8_E4M3FN": 8, "F8_E5M2FNUZ": 8, "F8_E4M3FNUZ": 8, "I4": 4, "U4": 4,
}


class SafetensorsError(Exception):
    pass


@dataclass
class SafetensorsInfo:
    header_size: int
    tensors: int = 0
    metadata: dict = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)  # inconsistencies: offsets, sizes, dtypes
    bomb: bool = False
    beyond_file: bool = False  # the declared header length is larger than the whole file
    unread: bool = False  # header larger than the read limit (but under the bomb limit): not inspected


def read_safetensors(f: BinaryIO, size: int, max_read: int = 64 * 1024 * 1024) -> SafetensorsInfo:
    head = f.read(8)
    if len(head) != 8:
        raise SafetensorsError("file shorter than 8 bytes")
    n = struct.unpack("<Q", head)[0]
    info = SafetensorsInfo(n)
    if n > HEADER_BOMB:
        info.bomb = True
        info.beyond_file = n > size - 8
        info.problems.append(f"header length {n} bytes (limit {HEADER_BOMB}); not read")
        return info
    if n > size - 8:
        raise SafetensorsError(f"header length {n} bytes, file {size} bytes")
    if n > max_read:
        info.unread = True
        info.problems.append(f"header {n} bytes, read limit {max_read}; not inspected")
        return info
    raw = f.read(n)
    if len(raw) != n:
        raise SafetensorsError("header could not be read")
    try:
        header = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as err:
        raise SafetensorsError(f"header is not JSON: {err}") from err
    if not isinstance(header, dict):
        raise SafetensorsError("header is not a JSON object")
    meta = header.pop("__metadata__", None)
    if meta is not None:
        if isinstance(meta, dict):
            info.metadata = {str(k): v for k, v in meta.items()}
            bad = [k for k, v in meta.items() if not isinstance(v, str)]
            if bad:
                info.problems.append(f"non-string values in __metadata__: {bad[:5]}")
        else:
            info.problems.append("__metadata__ is not an object")
    data_size = size - 8 - n
    ranges = []
    for name, t in header.items():
        if not isinstance(t, dict):
            info.problems.append(f"{name}: tensor entry is not an object")
            continue
        dtype, shape, offs = t.get("dtype"), t.get("shape"), t.get("data_offsets")
        if dtype not in DTYPE_BITS:
            info.problems.append(f"{name}: unknown dtype {dtype!r}")
            continue
        if not (isinstance(shape, list) and all(isinstance(d, int) and d >= 0 for d in shape)):
            info.problems.append(f"{name}: invalid shape {shape!r}")
            continue
        if not (isinstance(offs, list) and len(offs) == 2 and all(isinstance(o, int) for o in offs)):
            info.problems.append(f"{name}: invalid data_offsets {offs!r}")
            continue
        begin, end = offs
        if not 0 <= begin <= end <= data_size:
            info.problems.append(f"{name}: offsets [{begin}, {end}] outside the data area ({data_size} bytes)")
            continue
        expected = (prod(shape) * DTYPE_BITS[dtype] + 7) // 8
        if end - begin != expected:
            info.problems.append(f"{name}: {end - begin} bytes, {dtype}{shape} needs {expected}")
        ranges.append((begin, end, name))
    info.tensors = len(ranges)
    ranges.sort()
    cursor = 0
    for begin, end, name in ranges:
        if begin < cursor:
            info.problems.append(f"{name}: overlaps another tensor")
        elif begin > cursor:
            info.problems.append(f"{name}: gap of {begin - cursor} bytes before it")
        cursor = max(cursor, end)
    if ranges and cursor != data_size:
        info.problems.append(f"data area {data_size} bytes, tensors end at {cursor} bytes "
                             f"({data_size - cursor} bytes unaccounted for)")
    return info
