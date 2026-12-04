"""GGUF and safetensors header readers, on files written at test time."""

import io
import json
import struct

import pytest

from tuuf_scan.formats.gguf import GGUFError, read_gguf
from tuuf_scan.formats.safetensors import read_safetensors


def write_gguf(path, template="{{ messages[0]['content'] }}", name="test model"):
    gguf = pytest.importorskip("gguf")
    np = pytest.importorskip("numpy")
    w = gguf.GGUFWriter(str(path), "llama")
    w.add_name(name)
    w.add_token_list(["<unk>", "<s>", "</s>", "hello"])
    w.add_token_types([2, 3, 3, 1])
    w.add_bos_token_id(1)
    w.add_eos_token_id(2)
    w.add_chat_template(template)
    w.add_tensor("x", np.zeros((4,), dtype=np.float32))
    w.write_header_to_file()
    w.write_kv_data_to_file()
    w.write_tensors_to_file()
    w.close()
    return path


def test_gguf_roundtrip(tmp_path):
    p = write_gguf(tmp_path / "m.gguf", template="TPL")
    info = read_gguf(open(p, "rb"), p.stat().st_size)
    assert info.version == 3 and info.tensor_count == 1
    assert info.metadata["tokenizer.chat_template"] == "TPL"
    assert info.metadata["tokenizer.ggml.token_type"] == [2, 3, 3, 1]
    assert "general.name" in info.strings() and "tokenizer.ggml.tokens[0]" not in info.strings()


def _header(kv: bytes, count: int, version: int = 3) -> bytes:
    return b"GGUF" + struct.pack("<IQQ", version, 0, count) + kv


def _str(s: bytes) -> bytes:
    return struct.pack("<Q", len(s)) + s


def test_gguf_lying_string_length_is_refused():
    data = _header(_str(b"general.name") + struct.pack("<I", 8) + struct.pack("<Q", 10**12) + b"abc", 1)
    with pytest.raises(GGUFError):
        read_gguf(io.BytesIO(data), len(data))


def test_gguf_too_many_keys_is_refused():
    data = _header(b"", 10**9)
    with pytest.raises(GGUFError):
        read_gguf(io.BytesIO(data), len(data))


def test_gguf_lying_array_count_is_refused():
    kv = _str(b"tokenizer.ggml.tokens") + struct.pack("<I", 9) + struct.pack("<IQ", 8, 10**7)
    data = _header(kv, 1)
    with pytest.raises(GGUFError):
        read_gguf(io.BytesIO(data), len(data))


def test_gguf_big_endian():
    be = b"GGUF" + struct.pack(">IQQ", 3, 0, 1) + struct.pack(">Q", 12) + b"general.name" + struct.pack(">I", 8) + \
        struct.pack(">Q", 2) + b"hi"
    info = read_gguf(io.BytesIO(be), len(be))
    assert info.big_endian and info.metadata["general.name"] == "hi"


def _safetensors(header: dict, data_len: int) -> bytes:
    raw = json.dumps(header).encode()
    return struct.pack("<Q", len(raw)) + raw + b"\0" * data_len


def test_safetensors_valid():
    h = {"__metadata__": {"format": "pt"}, "a": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]},
         "b": {"dtype": "BF16", "shape": [4], "data_offsets": [16, 24]}}
    data = _safetensors(h, 24)
    info = read_safetensors(io.BytesIO(data), len(data))
    assert info.tensors == 2 and info.problems == [] and info.metadata == {"format": "pt"}


def test_safetensors_inconsistent_offsets():
    h = {"a": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]},
         "b": {"dtype": "F32", "shape": [2], "data_offsets": [8, 16]}}
    data = _safetensors(h, 16)
    info = read_safetensors(io.BytesIO(data), len(data))
    assert any("örtüşüyor" in p for p in info.problems)


def test_safetensors_header_bomb_is_not_read():
    data = struct.pack("<Q", 200 * 1024 * 1024) + b"{}"
    info = read_safetensors(io.BytesIO(data), 10**10)
    assert info.bomb
