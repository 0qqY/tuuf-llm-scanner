"""M4: what a pickle would import when loaded, read with pickletools without unpickling anything.

A pickle runs code by importing a callable (GLOBAL, INST, STACK_GLOBAL) and calling it (REDUCE, OBJ, NEWOBJ...). So
the imports are the attack surface: `os.system`, `builtins.eval`, `subprocess.Popen`. STACK_GLOBAL takes module and
name from the stack, so the stack is simulated (string pushes, memo puts and gets, marks); an import whose name could
not be resolved is reported, never skipped. Scanning continues after STOP: a file may hold several pickles.

Containers: PyTorch zip (every `*.pkl` member: data.pkl, constants.pkl), legacy PyTorch (consecutive pickles at the
start of the file), NumPy `.npy` with object dtype, `.npz` (zip of .npy), joblib and plain pickle files.
"""

from __future__ import annotations

import ast
import io
import pickletools
import re
import struct
import zipfile
from dataclasses import dataclass, field
from typing import BinaryIO

from ..findings import Finding, Severity

MODULE = "M4"
MAX_PICKLE = 64 * 1024 * 1024
MAX_PICKLES_PER_STREAM = 8
MAX_ZIP_MEMBERS = 100_000

STRING_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "STRING", "BINSTRING", "SHORT_BINSTRING"}
MARK = object()

# Importing these at all means the pickle can run commands, open sockets or load more code.
DANGEROUS_MODULES = {
    "os", "posix", "nt", "subprocess", "socket", "runpy", "importlib", "ctypes", "pickle", "_pickle", "marshal",
    "operator", "_operator", "functools", "sys", "shutil", "pty", "code", "codeop", "commands", "webbrowser", "http",
    "urllib", "urllib2", "urllib3", "requests", "httpx", "aiohttp", "asyncio", "multiprocessing", "timeit", "pdb",
    "bdb", "profile", "cProfile", "trace", "pydoc", "signal", "ssl", "ftplib", "smtplib", "telnetlib", "xmlrpc",
    "venv", "ensurepip", "pip", "setuptools", "distutils", "zipimport", "pkgutil", "site", "dill", "cloudpickle",
    "_posixsubprocess", "_thread", "threading", "ntpath", "posixpath", "io", "_io", "tempfile", "glob", "builtins",
    "__builtin__", "types", "inspect", "gc", "cffi", "_ctypes", "torch.hub", "numpy.testing", "numpy.f2py",
    "numpy.distutils", "torch.utils.cpp_extension", "torch._dynamo", "torch._inductor", "torch.package",
    # Library entry points that fetch and run code from elsewhere.
    "transformers.dynamic_module_utils", "huggingface_hub", "datasets.load", "diffusers.utils.dynamic_modules_utils",
}
DANGEROUS_BUILTINS = {"eval", "exec", "compile", "getattr", "setattr", "delattr", "__import__", "open", "globals",
                      "locals", "vars", "breakpoint", "input", "exit", "quit", "help", "execfile", "file", "reload",
                      "memoryview", "type", "super", "classmethod", "staticmethod", "property", "apply"}
# `object` alone is the base class copyreg._reconstructor passes (old nltk punkt pickles); `object.__subclasses__`
# is a dotted name and stays CRITICAL.
SAFE_BUILTINS = {"set", "frozenset", "slice", "complex", "bytearray", "bytes", "int", "float", "str", "dict", "list",
                 "tuple", "bool", "range", "Ellipsis", "NotImplemented", "unicode", "long", "print", "object"}
# getattr(<class>, "<method>") is how a pickle stores a bound method (Ultralytics saves Detect.forward this way). It is
# lowered from CRITICAL only when both arguments are known from the stack: a GLOBAL that is not dangerous itself and a
# plain method name from this list.
GETATTR_METHODS = {"forward", "_forward", "forward_export", "forward_fuse", "predict", "inference",
                   # mmengine HistoryBuffer keeps the statistic it logs as a bound method (mmdet/mmpose checkpoints)
                   "min", "max", "mean", "current"}
# getattr(<library class>, "BILINEAR") reads an enum member: torchvision InterpolationMode in YOLO classifiers,
# transformers IntervalStrategy.STEPS in training_args.bin. Only an all-caps name on a library class (LOW) counts.
ENUM_MEMBER = re.compile(r"[A-Z][A-Z0-9_]*")
# dill rebuilds builtin types by name (dill._dill._load_type("dict")); other names (CodeType, FunctionType) build code.
DILL_SAFE_TYPES = {"set", "frozenset", "dict", "list", "tuple", "int", "float", "str", "bytes", "bytearray", "bool",
                   "complex", "slice", "range", "NoneType"}
# Calls followed to their arguments: the import alone is CRITICAL, a call with known harmless arguments is not.
TRACKED_CALLS = {("builtins", "getattr"), ("__builtin__", "getattr"), ("dill._dill", "_load_type"),
                 ("dill.dill", "_load_type"), ("_operator", "getitem"), ("operator", "getitem")}
NESTED_LOADERS = {("torch.storage", "_load_from_bytes"), ("torch", "load"), ("torch.serialization", "load"),
                  ("torch.jit", "load"), ("torch.hub", "load"), ("numpy", "load"), ("joblib", "load"),
                  ("torch.package", "PackageImporter")}
SAFE = {
    ("collections", "OrderedDict"), ("collections", "defaultdict"), ("collections", "Counter"), ("collections", "deque"),
    ("torch._utils", "_rebuild_tensor"), ("torch._utils", "_rebuild_tensor_v2"), ("torch._utils", "_rebuild_tensor_v3"),
    ("torch._utils", "_rebuild_parameter"), ("torch._utils", "_rebuild_parameter_with_state"),
    ("torch._utils", "_rebuild_sparse_tensor"), ("torch._utils", "_rebuild_sparse_csr_tensor"),
    ("torch._utils", "_rebuild_nested_tensor"), ("torch._utils", "_rebuild_qtensor"),
    ("torch._utils", "_rebuild_device_tensor_from_numpy"), ("torch._utils", "_rebuild_meta_tensor_no_storage"),
    ("torch._utils", "_rebuild_wrapper_subclass"), ("torch._utils", "_rebuild_device_tensor_from_cpu_tensor"),
    ("torch._utils", "_rebuild_xla_tensor"), ("torch._utils", "_rebuild_mps_tensor"),
    ("torch._tensor", "_rebuild_from_type_v2"), ("torch._utils", "_rebuild_from_type_v2"),
    ("torch.nn.parameter", "Parameter"), ("torch", "Size"), ("torch", "device"), ("torch", "Tensor"),
    ("torch.serialization", "_get_layout"), ("torch", "strided"), ("torch", "sparse_coo"),
    ("numpy.core.multiarray", "_reconstruct"), ("numpy._core.multiarray", "_reconstruct"),
    ("numpy.core.multiarray", "scalar"), ("numpy._core.multiarray", "scalar"), ("numpy", "ndarray"),
    ("numpy", "dtype"), ("numpy.random._pickle", "__randomstate_ctor"), ("numpy.random._pickle", "__bit_generator_ctor"),
    ("numpy.random._pickle", "__generator_ctor"), ("_codecs", "encode"), ("copyreg", "_reconstructor"),
    ("copy_reg", "_reconstructor"), ("argparse", "Namespace"), ("pathlib", "PosixPath"), ("pathlib", "WindowsPath"),
    ("pathlib", "PurePosixPath"), ("pathlib", "PureWindowsPath"), ("pathlib", "Path"), ("datetime", "datetime"),
    ("datetime", "date"), ("datetime", "time"), ("datetime", "timedelta"), ("datetime", "timezone"),
    ("decimal", "Decimal"), ("fractions", "Fraction"), ("uuid", "UUID"), ("re", "_compile"),
    # numpy random state inside sklearn/joblib models: bit generators and the Cython unpickle helper of SeedSequence
    ("numpy.random._pcg64", "PCG64"), ("numpy.random._pcg64", "PCG64DXSM"), ("numpy.random._mt19937", "MT19937"),
    ("numpy.random._philox", "Philox"), ("numpy.random._sfc64", "SFC64"), ("numpy.random.bit_generator", "SeedSequence"),
    ("numpy.random.bit_generator", "__pyx_unpickle_SeedSequence"), ("numpy.random.mtrand", "RandomState"),
    ("numpy.random._generator", "Generator"),
    # enum of signal numbers (Megatron RNG state), the Cython unpickle helper of pandas extension arrays
    ("signal", "Signals"), ("pandas._libs.arrays", "__pyx_unpickle_NDArrayBacked"),
}
# Single functions or lowercase classes from ML libraries: harmless to import, LOW like the LIBRARIES classes.
LIBRARY_ITEMS = {("deepspeed.utils.tensor_fragment", "fragment_address"), ("torch.torch_version", "TorchVersion"),
                 # dill's numpy array rebuild: calls the reconstruct function it is given, which is judged on its own
                 ("dill._dill", "_create_array")}
SAFE_PATTERNS = [re.compile(p) for p in (
    r"torch\.\w+Storage", r"torch\.(float|double|half|bfloat16|float\d+|int\d*|uint\d+|bool|long|short|complex\d+|"
    r"cfloat|cdouble|qint8|quint8|qint32|float8_\w+)", r"numpy\.dtypes\.\w+DType", r"torch\.storage\.(Untyped|Typed)Storage",
)]
# Library classes: harmless to import, but loading needs the library and runs its constructors.
LIBRARIES = ("transformers", "accelerate", "trl", "peft", "sentence_transformers", "sklearn", "tokenizers",
             "joblib.numpy_pickle", "datasets", "diffusers", "deepspeed", "lightning", "pytorch_lightning", "omegaconf",
             "scipy", "pandas", "torchvision", "timm", "open_clip", "safetensors", "bitsandbytes", "optimum",
             # training frameworks whose config dataclasses end up in training_args.bin
             "alignment", "axolotl", "llamafactory", "unsloth", "unsloth_zoo", "swift", "openrlhf", "verl", "nemo",
             "composer", "mergekit", "liger_kernel",
             # module classes in full-model checkpoints (YOLO .pt files, torch.save(model), sharded DTensor states)
             "ultralytics", "torch.nn.modules", "torch.distributed.tensor", "torch.distributed.device_mesh",
             "pyannote.audio", "fairseq", "nltk.tokenize.punkt",
             # OpenMMLab: config and logging classes in mmdet/mmpose/mmseg checkpoints
             "mmengine", "mmcv", "mmdet", "mmseg", "mmpose", "mmpretrain", "mmdet3d")


@dataclass
class Import:
    module: str
    name: str
    where: str  # member and byte offset
    # For TRACKED_CALLS: one entry per REDUCE that called it, the severity that call alone deserves
    calls: list[Severity] = field(default_factory=list)

    @property
    def full(self) -> str:
        return f"{self.module}.{self.name}"

    @property
    def is_getattr(self) -> bool:
        return self.module in ("builtins", "__builtin__") and self.name == "getattr"

    @property
    def tracked(self) -> bool:
        return (self.module, self.name) in TRACKED_CALLS


def call_severity(func: Import, args) -> Severity:
    """What one REDUCE of a tracked call deserves, from its arguments; CRITICAL when they are not known."""
    if not isinstance(args, tuple):
        return Severity.CRITICAL
    if func.is_getattr and len(args) == 2:
        target, attr = args
        if not isinstance(target, Import) or target.tracked or not isinstance(attr, str):
            return Severity.CRITICAL
        sev = classify(target.module, target.name)
        if sev <= Severity.LOW and ENUM_MEMBER.fullmatch(attr):
            return Severity.LOW
        if sev <= Severity.MEDIUM and attr in GETATTR_METHODS:
            return Severity.MEDIUM
        return Severity.CRITICAL
    if func.name == "_load_type" and len(args) == 1:
        return Severity.LOW if args[0] in DILL_SAFE_TYPES else Severity.CRITICAL
    if func.name == "getitem" and len(args) == 2:
        target = args[0]  # typing.Dict[str, int] in a pickled dataclass annotation
        ok = isinstance(target, Import) and target.module in ("typing", "typing_extensions") and "." not in target.name
        return Severity.LOW if ok else Severity.CRITICAL
    return Severity.CRITICAL


@dataclass
class PickleResult:
    imports: list[Import] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    pickles: int = 0


def _under(module: str, packages) -> bool:
    parts = module.split(".")
    return any(".".join(parts[:i]) in packages for i in range(1, len(parts) + 1))


def classify(module: str, name: str) -> Severity:
    """INFO = known safe, LOW = ML library class, MEDIUM = unknown, HIGH = nested loader, CRITICAL = code execution.

    Protocol 4 resolves dotted names attribute by attribute (`transformers` + `AutoModel.from_pretrained`), so a
    dotted name is judged by its full path, and any dunder step (`__globals__`, `__init__`) counts as an escape.
    """
    if (module, name) in SAFE or any(p.fullmatch(f"{module}.{name}") for p in SAFE_PATTERNS):
        return Severity.INFO
    if any(part.startswith("__") for part in name.split(".")):
        return Severity.CRITICAL
    owner = f"{module}.{name.rsplit('.', 1)[0]}" if "." in name else module
    if module in ("builtins", "__builtin__"):
        if name in SAFE_BUILTINS:
            return Severity.INFO
        return Severity.CRITICAL if name.split(".")[0] in DANGEROUS_BUILTINS or "." in name else Severity.MEDIUM
    if (module, name) in NESTED_LOADERS or (owner, name.rsplit(".", 1)[-1]) in NESTED_LOADERS:
        return Severity.HIGH
    if (module, name) in LIBRARY_ITEMS:
        return Severity.LOW
    if _under(module, DANGEROUS_MODULES) or _under(owner, DANGEROUS_MODULES):
        return Severity.CRITICAL
    if _under(module, LIBRARIES) and "." not in name and name[:1].isupper():
        return Severity.LOW  # a class (config dataclass, enum) from an ML library, as in training_args.bin
    if module == "__torch__" or module.startswith("__torch__."):
        return Severity.LOW  # a TorchScript class, resolved by torch.jit from the archive's code/, not a Python import
    return Severity.MEDIUM


def judge(imp: "Import") -> Severity:
    """classify(), except a tracked call whose every call had harmless arguments takes the worst of those calls."""
    sev = classify(imp.module, imp.name)
    if sev == Severity.CRITICAL and imp.tracked and imp.calls and max(imp.calls) < Severity.CRITICAL:
        return max(imp.calls)
    return sev


class _Capped(io.RawIOBase):
    """A read-only view of a stream that refuses to give more than `cap` bytes."""

    def __init__(self, f: BinaryIO, cap: int):
        super().__init__()
        self.f, self.cap, self.n = f, cap, 0

    def readable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.n

    def readinto(self, b) -> int:
        want = min(len(b), self.cap - self.n)
        if want <= 0:
            raise EOFError(f"{self.cap} bayt sınırına ulaşıldı")
        data = self.f.read(want)
        b[: len(data)] = data
        self.n += len(data)
        return len(data)


def scan_stream(stream: BinaryIO, label: str, result: PickleResult, max_pickles: int = MAX_PICKLES_PER_STREAM) -> None:
    """Every pickle at the stream's position, one after another, until something else starts."""
    for _ in range(max_pickles):
        try:
            first = stream.peek(1)[:1]
        except EOFError:
            return
        if not first or (first != b"\x80" and result.pickles > 0):
            return
        stack: list = []
        memo: dict = {}

        def pop():
            return stack.pop() if stack else None

        try:
            for op, arg, pos in pickletools.genops(stream):
                n = op.name
                where = f"{label}@{pos}"
                if n in ("GLOBAL", "INST"):
                    mod, _, name = str(arg).partition(" ")
                    imp = Import(mod, name, where)
                    result.imports.append(imp)
                    if n == "INST":
                        while stack and stack[-1] is not MARK:
                            stack.pop()
                        pop()
                    stack.append(imp if n == "GLOBAL" else None)
                    continue
                if n == "STACK_GLOBAL":
                    name, mod = pop(), pop()
                    imp = None
                    if isinstance(mod, str) and isinstance(name, str):
                        imp = Import(mod, name, where)
                        result.imports.append(imp)
                    else:
                        result.unresolved.append(where)
                    stack.append(imp)
                    continue
                # Tuples and REDUCE are followed just far enough to see what getattr was called with.
                if n in ("TUPLE1", "TUPLE2", "TUPLE3"):
                    k = int(n[-1])
                    items = [pop() for _ in range(k)][::-1]
                    stack.append(tuple(items))
                    continue
                if n == "EMPTY_TUPLE":
                    stack.append(())
                    continue
                if n == "TUPLE":
                    items = []
                    while stack and stack[-1] is not MARK:
                        items.append(stack.pop())
                    pop()
                    stack.append(tuple(items[::-1]))
                    continue
                if n == "REDUCE":
                    args, func = pop(), pop()
                    if isinstance(func, Import) and func.tracked:
                        func.calls.append(call_severity(func, args))
                    stack.append(None)
                    continue
                if n == "MEMOIZE":
                    memo[len(memo)] = stack[-1] if stack else None
                    continue
                if n in ("PUT", "BINPUT", "LONG_BINPUT"):
                    memo[arg] = stack[-1] if stack else None
                    continue
                if n in ("GET", "BINGET", "LONG_BINGET"):
                    stack.append(memo.get(arg))
                    continue
                if n == "MARK":
                    stack.append(MARK)
                    continue
                if n == "DUP":
                    stack.append(stack[-1] if stack else None)
                    continue
                if n == "STOP":
                    break
                before = op.stack_before
                if pickletools.markobject in before:
                    while stack and stack[-1] is not MARK:
                        stack.pop()
                    pop()
                    for _ in range(before.index(pickletools.markobject)):
                        pop()
                else:
                    for _ in before:
                        pop()
                for _ in op.stack_after:
                    stack.append(arg if n in STRING_OPS else None)
            result.pickles += 1
        except EOFError as err:
            result.errors.append(f"{label}: pickle yarıda kesildi ya da sınır aşıldı ({err})")
            return
        except Exception as err:  # noqa: BLE001 - genops raises ValueError and others on bad opcodes
            if result.pickles == 0:
                result.errors.append(f"{label}: pickle çözümlenemedi: {err}")
            return


def _scan_bytes(data: bytes, label: str, result: PickleResult) -> None:
    scan_stream(io.BufferedReader(io.BytesIO(data)), label, result)


def _npy_header(f: BinaryIO) -> dict | None:
    if f.read(6) != b"\x93NUMPY":
        return None
    major = f.read(2)[:1]
    if major == b"\x01":
        n = struct.unpack("<H", f.read(2))[0]
    else:
        n = struct.unpack("<I", f.read(4))[0]
    if n > 1 << 20:
        raise ValueError("npy başlığı çok büyük")
    try:
        header = ast.literal_eval(f.read(n).decode("latin-1"))
    except (ValueError, SyntaxError) as err:
        raise ValueError(f"npy başlığı okunamadı: {err}") from err
    return header if isinstance(header, dict) else None


def _scan_npy(f: BinaryIO, label: str, result: PickleResult) -> None:
    header = _npy_header(f)
    if header is None:
        result.errors.append(f"{label}: npy imzası yok")
        return
    if "O" in str(header.get("descr", "")):
        result.notes.append(f"{label}: object dtype (np.load(allow_pickle=True) gerekir)")
        scan_stream(io.BufferedReader(_Capped(f, MAX_PICKLE)), label, result)


def scan_file(f: BinaryIO, size: int, name: str) -> PickleResult:
    """`f` is seekable (a local file or a range reader). Only pickle bytes are read, up to MAX_PICKLE per pickle."""
    result = PickleResult()
    magic = f.read(8)
    f.seek(0)
    if magic[:4] == b"PK\x03\x04" or magic[:4] == b"PK\x05\x06":
        try:
            zf = zipfile.ZipFile(f)
        except zipfile.BadZipFile as err:
            result.errors.append(f"{name}: zip okunamadı: {err}")
            return result
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_MEMBERS:
            result.errors.append(f"{name}: {len(infos)} zip üyesi, sınır {MAX_ZIP_MEMBERS}")
            return result
        members = [i for i in infos if i.filename.endswith(".pkl")]
        npys = [i for i in infos if i.filename.endswith(".npy")]
        if any(i.filename.split("/", 1)[-1].startswith("code/") for i in infos):
            result.notes.append(f"{name}: TorchScript arşivi (code/ klasörü): torch.jit.load içindeki kodu çalıştırır")
        if not members and not npys:
            result.notes.append(f"{name}: zip içinde pickle yok")
        for info in members:
            if info.file_size > MAX_PICKLE:
                result.errors.append(f"{name}/{info.filename}: {info.file_size} bayt, sınır {MAX_PICKLE}; taranmadı")
                continue
            with zf.open(info) as m:
                data = m.read(MAX_PICKLE + 1)
            _scan_bytes(data, f"{name}/{info.filename}", result)
        for info in npys:
            with zf.open(info) as m:
                _scan_npy(io.BufferedReader(m), f"{name}/{info.filename}", result)
        return result
    if magic[:6] == b"\x93NUMPY":
        _scan_npy(f, name, result)
        return result
    if magic[:1] == b"\x80" or magic[:1] in (b"(", b"c", b"}", b"]"):
        # Legacy torch.save files and joblib dumps hold several pickles back to back, then raw array bytes.
        scan_stream(io.BufferedReader(_Capped(f, MAX_PICKLE)), name, result)
        return result
    if magic[:2] in (b"\x1f\x8b", b"x\x9c", b"x\x01", b"x\xda") or magic[:4] in (b"\x04\x22\x4d\x18", b"\x28\xb5\x2f\xfd"):
        result.errors.append(f"{name}: sıkıştırılmış dosya (gzip/zlib/lz4/zstd); içindeki pickle taranmadı")
        return result
    result.notes.append(f"{name}: pickle/zip/npy imzası yok, pickle olarak taranmadı")
    return result


def findings_for(result: PickleResult, file: str) -> list[Finding]:
    out = []
    by_sev: dict[Severity, list[Import]] = {}
    methods: list[Import] = []
    helpers: list[Import] = []
    for imp in result.imports:
        sev = judge(imp)
        if imp.tracked and sev == Severity.MEDIUM:
            methods.append(imp)
        elif imp.tracked and sev < Severity.MEDIUM:
            helpers.append(imp)
        else:
            by_sev.setdefault(sev, []).append(imp)

    def names(imps: list[Import]) -> str:
        seen = list(dict.fromkeys(i.full for i in imps))
        return ", ".join(seen[:30]) + (f" … (+{len(seen) - 30})" if len(seen) > 30 else "")

    if methods:
        out.append(Finding(MODULE, "pickle.getattr-method", Severity.MEDIUM,
                           "Pickle bir sınıfın yöntemini getattr ile alıyor", file,
                           "getattr her seferinde zararsız bir sınıf ve sıradan bir yöntem adıyla çağrılıyor "
                           f"({', '.join(sorted(GETATTR_METHODS))}); Ultralytics YOLO dosyaları böyle kaydedilir. Yine de "
                           "pickle yüklemek o sınıfın kütüphanesini çalıştırır; safetensors tercih edin.",
                           names(methods), methods[0].where))

    if helpers:
        out.append(Finding(MODULE, "pickle.known-call", Severity.LOW,
                           "Pickle getattr/dill/operator çağrısını zararsız bağımsız değişkenlerle kullanıyor", file,
                           "Her çağrının bağımsız değişkeni biliniyor: bir kütüphane enum üyesi (InterpolationMode."
                           "BILINEAR), dill'in yerleşik tip adı (dict, list) ya da typing aboneliği (Dict[str, int]). "
                           "Başka bir adla yapılan çağrı yine KRİTİK sayılır.", names(helpers), helpers[0].where))
    if Severity.CRITICAL in by_sev:
        imps = by_sev[Severity.CRITICAL]
        out.append(Finding(MODULE, "pickle.code-exec", Severity.CRITICAL,
                           "Pickle yüklenirken kod çalıştırabilecek bir şey içe aktarıyor", file,
                           "torch.load(weights_only=False), pickle.load ya da joblib.load bu dosyayı açarsa bu çağrılar "
                           "çalışır. Dosyayı yüklemeyin; safetensors sürümünü kullanın.", names(imps), imps[0].where))
    if Severity.HIGH in by_sev:
        imps = by_sev[Severity.HIGH]
        out.append(Finding(MODULE, "pickle.nested-load", Severity.HIGH, "Pickle içinde ikinci bir yükleme (iç içe pickle)",
                           file, "Gömülü bayt dizisi ayrıca yüklenir; içi bu taramada görülmez.", names(imps),
                           imps[0].where))
    if Severity.MEDIUM in by_sev:
        imps = by_sev[Severity.MEDIUM]
        out.append(Finding(MODULE, "pickle.unknown-import", Severity.MEDIUM, "Pickle bilinmeyen bir şey içe aktarıyor", file,
                           "Ağırlık dosyalarında beklenen tensör/sözlük yapıları dışında. Yüklenince çağrılabilir.",
                           names(imps), imps[0].where))
    if result.unresolved:
        out.append(Finding(MODULE, "pickle.unresolved-import", Severity.MEDIUM, "Pickle'da adı çözülemeyen içe aktarma",
                           file, "STACK_GLOBAL'in modül ya da ad dizgisi yığından izlenemedi; gizleme denemesi olabilir.",
                           ", ".join(result.unresolved[:10]), result.unresolved[0]))
    if Severity.LOW in by_sev:
        imps = by_sev[Severity.LOW]
        out.append(Finding(MODULE, "pickle.library-import", Severity.LOW, "Pickle bir kütüphane sınıfı içe aktarıyor", file,
                           "Örneğin training_args.bin'deki TrainingArguments. Yüklemek o kütüphaneyi ve kurucusunu "
                           "çalıştırır; ağırlık için gerekli değildir.", names(imps), imps[0].where))
    if result.imports or result.pickles:
        out.append(Finding(MODULE, "pickle.format", Severity.INFO, "Pickle tabanlı dosya", file,
                           f"{result.pickles} pickle, {len(result.imports)} içe aktarma. Pickle biçimi yüklenirken kod "
                           "çalıştırabilir; mümkünse safetensors kullanın.", "", ""))
    for note in result.notes:
        if "object dtype" in note or "TorchScript" in note:
            out.append(Finding(MODULE, "pickle.note", Severity.LOW, "Pickle ya da kod içeren dizi/arşiv", file, note))
    return out
