"""Pickle scanning. The malicious pickles are produced with pickle.dumps (which runs nothing) and only disassembled."""

import collections
import io
import os
import pickle
import zipfile

from tuuf_scan.findings import Severity
from tuuf_scan.scanners import pickles


class Evil:
    def __reduce__(self):
        return (os.system, ("echo pwned",))


def scan_bytes(data: bytes, name="x.bin"):
    return pickles.scan_file(io.BytesIO(data), len(data), name)


def severities(result):
    return {f.rule: f.severity for f in pickles.findings_for(result, "x.bin")}


def test_os_system_is_critical_on_any_platform():
    data = pickle.dumps(Evil(), protocol=2)  # GLOBAL nt.system on Windows, posix.system elsewhere
    r = scan_bytes(data)
    assert {i.module for i in r.imports} & {"nt", "posix", "os"}
    assert severities(r)["pickle.code-exec"] == Severity.CRITICAL


def test_stack_global_with_memo_is_resolved():
    data = pickle.dumps(Evil(), protocol=4)  # STACK_GLOBAL with memoized strings
    r = scan_bytes(data)
    assert r.unresolved == [] and severities(r)["pickle.code-exec"] == Severity.CRITICAL


def test_eval_through_builtins_is_critical():
    class E:
        def __reduce__(self):
            return (eval, ("1+1",))
    assert severities(scan_bytes(pickle.dumps(E(), protocol=4)))["pickle.code-exec"] == Severity.CRITICAL


def test_benign_state_dict_like_pickle():
    data = pickle.dumps(collections.OrderedDict(a=1, b=[1, 2]), protocol=2)
    s = severities(scan_bytes(data))
    assert max(s.values()) == Severity.INFO


def test_unresolved_stack_global_is_reported():
    # PROTO 4, SHORT_BINBYTES b'os', SHORT_BINUNICODE 'system', STACK_GLOBAL, STOP
    data = b"\x80\x04" + b"C\x02os" + b"\x8c\x06system" + b"\x93" + b"."
    r = scan_bytes(data)
    assert r.unresolved and severities(r)["pickle.unresolved-import"] == Severity.MEDIUM


def test_pytorch_zip_member_is_scanned(tmp_path):
    p = tmp_path / "pytorch_model.bin"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("archive/data.pkl", pickle.dumps(Evil(), protocol=2))
        z.writestr("archive/version", "3\n")
    r = pickles.scan_file(open(p, "rb"), p.stat().st_size, "pytorch_model.bin")
    assert severities(r)["pickle.code-exec"] == Severity.CRITICAL


def test_second_pickle_after_stop_is_scanned():
    data = pickle.dumps({"a": 1}, protocol=2) + pickle.dumps(Evil(), protocol=2)
    r = scan_bytes(data)
    assert r.pickles == 2 and "pickle.code-exec" in severities(r)


def test_dotted_and_dunder_names():
    assert pickles.classify("transformers", "AutoModel.from_pretrained") == Severity.MEDIUM
    assert pickles.classify("collections", "OrderedDict.__init__.__globals__") == Severity.CRITICAL
    assert pickles.classify("transformers.dynamic_module_utils", "get_class_from_dynamic_module") == Severity.CRITICAL
    assert pickles.classify("transformers.training_args", "TrainingArguments") == Severity.LOW
    assert pickles.classify("torch._utils", "_rebuild_tensor_v2") == Severity.INFO
    assert pickles.classify("torch", "BFloat16Storage") == Severity.INFO
    assert pickles.classify("torch.storage", "_load_from_bytes") == Severity.HIGH
    assert pickles.classify("numpy.testing._private.utils", "runstring") == Severity.CRITICAL
    assert pickles.classify("mypkg", "Thing") == Severity.MEDIUM


def test_npy_with_object_dtype(tmp_path):
    header = "{'descr': '|O', 'fortran_order': False, 'shape': (1,), }"
    header = header + " " * (63 - len(header) % 64) + "\n"
    data = b"\x93NUMPY\x01\x00" + len(header).to_bytes(2, "little") + header.encode() + pickle.dumps([Evil()], protocol=2)
    r = scan_bytes(data, "x.npy")
    assert any("object dtype" in n for n in r.notes)
    assert "pickle.code-exec" in severities(r)


def test_compressed_file_is_an_error_not_a_pass():
    r = scan_bytes(b"\x1f\x8b\x08\x00" + b"\0" * 20, "model.joblib")
    assert r.errors and not r.imports
