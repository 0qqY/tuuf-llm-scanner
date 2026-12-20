"""The scan: pin the source, sort its files, run the scanners on them, and put everything in one report.

Every file the scanners should have read and could not (too large, network error, unreadable format) is recorded in
`report.errors`, which turns "nothing found" into "could not finish". Nothing here imports, unpickles or executes
anything from the repository; templates are rendered in a sandboxed child process (template/render.py).
"""

from __future__ import annotations

import json
import posixpath
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from . import ml
from .findings import FileRecord, Finding, Report, Severity
from .formats.gguf import GGUFError, read_gguf
from .formats.safetensors import SafetensorsError, read_safetensors
from .scanners import code, hidden, pickles, text
from .source import Source, SourceError, open_source, sha256_bytes
from .template import extract
from .template.analyze import analyze
from .textcheck import TextChecker

TEXT_EXT = {".md", ".txt", ".json", ".jinja", ".j2", ".py", ".yaml", ".yml", ".cfg", ".toml", ".ini", ".sh", ".html",
            ".htm", ".rst", ".js", ".ts", ".ipynb"}
TEXT_NAMES = {"modelfile", "license", "notice", "readme", "dockerfile", "makefile"}
VOCAB = {"tokenizer.json", "vocab.json", "merges.txt", "vocab.txt", "spiece.model", "tokenizer.model",
         "sentencepiece.bpe.model", "added_tokens.json", "bpe.codes"}
PICKLE_EXT = {".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib", ".npy", ".npz", ".pk", ".p"}
UNSUPPORTED_EXT = {".h5": "Keras/HDF5", ".keras": "Keras", ".pb": "TensorFlow SavedModel", ".mar": "TorchServe"}
SYSTEM_PROMPT_FILES = {"system_prompt.txt", "system_prompt.md", "systemprompt.txt"}
CONFIG_JSON = {"config.json", "generation_config.json", "tokenizer_config.json", "processor_config.json",
               "preprocessor_config.json", "chat_template.json", "params.json", "adapter_config.json"}

MAX_TEXT = 10 * 1024 * 1024
MAX_TOKENIZER_CONFIG = 64 * 1024 * 1024
MAX_JSON_STRINGS = 200_000


@dataclass
class Options:
    ml: str = "auto"  # auto | off | local folder | Hub repo id
    threshold: float | None = None
    quantized: bool = True  # B30's int8-embedding ONNX: half the download, 1 decision change in 333 (model card)
    render_timeout: float = 30.0
    token: str | None = None
    progress: bool = False
    max_gguf: int = 0  # 0 = every .gguf file


@dataclass
class _State:
    src: Source
    report: Report
    checker: TextChecker
    opts: Options
    paths: set[str] = field(default_factory=set)
    texts: dict[str, str] = field(default_factory=dict)
    jsons: dict[str, dict] = field(default_factory=dict)
    json_other: dict[str, object] = field(default_factory=dict)  # valid JSON whose top level is not an object
    records: dict[str, FileRecord] = field(default_factory=dict)
    templates: list[extract.TemplateInput] = field(default_factory=list)
    tokens_by_dir: dict[str, extract.Tokens] = field(default_factory=dict)

    def log(self, msg: str) -> None:
        if self.opts.progress:
            print(f"  · {msg}", file=sys.stderr, flush=True)

    def error(self, msg: str) -> None:
        self.report.errors.append(msg)

    def add(self, findings: list[Finding]) -> None:
        self.report.findings.extend(findings)


def _guard(fn, e):
    try:
        return fn(e), None
    except Exception as err:  # noqa: BLE001 - reported per file by the caller
        return None, err


def parallel(files: list, fn, workers: int = 8) -> list[tuple]:
    """(entry, value, error) for fn(entry) over a thread pool, in input order. Only I/O runs here: on the Hub each
    file is one or more HTTP range requests, and a repo can have hundreds of shards."""
    if not files:
        return []
    with ThreadPoolExecutor(max_workers=min(workers, len(files))) as pool:
        futures = [pool.submit(_guard, fn, e) for e in files]
        return [(e, *fut.result()) for e, fut in zip(files, futures)]


def _err(err: BaseException) -> str:
    return str(err) if isinstance(err, (SourceError, GGUFError, SafetensorsError, OSError)) else \
        f"{type(err).__name__}: {err}"


def _fetched(f) -> int | None:
    raw = getattr(f, "raw", None)
    return getattr(raw, "fetched", None)


def _ext(path: str) -> str:
    return posixpath.splitext(path)[1].lower()


def _base(path: str) -> str:
    return posixpath.basename(path).lower()


DENIED = re.compile(r"HTTP 40[13]\b")


def is_text_file(path: str) -> bool:
    b = _base(path)
    if b in VOCAB or b.endswith(".tiktoken"):
        return False
    return _ext(path) in TEXT_EXT or b in TEXT_NAMES or b.startswith("modelfile")


def json_strings(obj, path: str = "", out: list | None = None) -> list[tuple[str, str]]:
    out = [] if out is None else out
    stack = [(path, obj)]
    while stack and len(out) < MAX_JSON_STRINGS:
        p, o = stack.pop()
        if isinstance(o, str):
            out.append((p, o))
        elif isinstance(o, dict):
            for k, v in reversed(list(o.items())):
                stack.append((f"{p}.{k}" if p else str(k), v))
        elif isinstance(o, list):
            for i in range(len(o) - 1, -1, -1):
                stack.append((f"{p}[{i}]", o[i]))
    return out


def notebook_hidden(nb: dict, path: str) -> list[Finding]:
    """M2 on a Jupyter notebook value by value, leaving out what every notebook carries: ipywidgets' default
    placeholder (a lone U+200B) in the saved widget state, and colour codes in cell outputs (tracebacks, pip logs)."""
    out = []
    for where, value in json_strings(nb):
        if value == "\u200b" and where.endswith(".placeholder"):
            continue
        found = hidden.scan_text(value, path, "text", where)
        if ".outputs[" in where:
            found = [f for f in found if f.rule != "hidden.ansi"]
        out += found
    return out


def merge_hidden(findings: list[Finding]) -> list[Finding]:
    """M2 runs per JSON value; one finding per file and character class is easier to read."""
    merged: dict[tuple[str, str], Finding] = {}
    out = []
    for f in findings:
        key = (f.file, f.rule)
        if key not in merged:
            merged[key] = f
            out.append(f)
            continue
        m = merged[key]
        m.severity = max(m.severity, f.severity)
        if f.location and f.location not in m.location and len(m.location) < 600:
            m.location += f"; {f.location}"
        if len(m.evidence) < 1200 and f.evidence not in m.evidence:
            m.evidence += f" ‖ {f.evidence}"
    return out


# ------------------------------------------------------------------------------------------------- phases


def load_checker(opts: Options, report: Report) -> TextChecker:
    if opts.ml == "off":
        report.notes.append("ML layer off (--ml off): patterns only.")
        return TextChecker(None)
    spec = ml.DEFAULT_MODEL if opts.ml == "auto" else opts.ml
    try:
        clf = ml.load_classifier(spec, token=opts.token, quantized=opts.quantized)
    except ml.MLError as err:
        msg = f"Classifier could not be loaded ({spec}): {err}"
        if opts.ml == "auto":
            report.warnings.append(msg + " The scan used patterns only. B30 is gated: set HF_TOKEN or run "
                                         "hf auth login; to skip it, use --ml off.")
        else:
            report.errors.append(msg)
        return TextChecker(None)
    threshold = opts.threshold if opts.threshold is not None else ml.KNOWN_THRESHOLDS.get(spec, 0.5)
    report.ml_model = f"{spec} ({'q8' if opts.quantized else 'fp32'}, threshold {threshold})"
    return TextChecker(clf, threshold)


def _limit(path: str) -> int:
    return MAX_TOKENIZER_CONFIG if _base(path) == "tokenizer_config.json" else MAX_TEXT


def read_small_files(st: _State) -> None:
    todo = []
    for e in st.src.list_files():
        rec = st.records[e.path]
        b = _base(e.path)
        if not is_text_file(e.path):
            continue
        if e.size > _limit(e.path):
            rec.how, rec.note = "skipped", f"larger than {_limit(e.path)} bytes"
            if b in CONFIG_JSON or _ext(e.path) in (".py", ".jinja") or b == "readme.md":
                st.error(f"{e.path}: {e.size} bytes, limit {_limit(e.path)}; not scanned")
            continue
        todo.append(e)
    for e, data, err in parallel(todo, lambda e: st.src.read(e.path, _limit(e.path))):
        rec = st.records[e.path]
        b = _base(e.path)
        if err is not None:
            rec.how, rec.note = "skipped", _err(err)
            st.error(f"{e.path}: could not be read: {_err(err)}")
            continue
        rec.how = "full"
        rec.fetched = len(data) if st.src.kind == "hub" else None
        rec.sha256 = rec.sha256 or sha256_bytes(data)
        t = data.decode("utf-8", errors="replace")
        st.texts[e.path] = t
        if _ext(e.path) == ".json":
            cfg = extract.parse_json(t)
            if cfg is not None:
                st.jsons[e.path] = cfg
            else:
                try:
                    st.json_other[e.path] = json.loads(t)
                except (json.JSONDecodeError, RecursionError):
                    pass
                if b in CONFIG_JSON:
                    st.error(f"{e.path}: JSON could not be parsed")


def collect_templates(st: _State) -> None:
    for path, cfg in st.jsons.items():
        b = _base(path)
        d = posixpath.dirname(path)
        if b == "tokenizer_config.json":
            tokens = extract.tokens_from_config(cfg)
            st.tokens_by_dir[d] = tokens
            for t in extract.templates_from_config(cfg, path):
                t.tokens = tokens
                st.templates.append(t)
    for path, cfg in st.jsons.items():
        b = _base(path)
        if b in ("chat_template.json", "processor_config.json"):
            for t in extract.templates_from_config(cfg, path):
                t.tokens = st.tokens_by_dir.get(posixpath.dirname(path), extract.Tokens())
                st.templates.append(t)
    for path, t in st.texts.items():
        if extract.is_template_file(path):
            tpl = extract.template_from_file(path, t)
            d = posixpath.dirname(path)
            if _base(d) == "additional_chat_templates":
                d = posixpath.dirname(d)
            tpl.tokens = st.tokens_by_dir.get(d, extract.Tokens())
            st.templates.append(tpl)


def scan_text_files(st: _State) -> None:
    m2: list[Finding] = []
    py: list[Finding] = []
    for path, t in st.texts.items():
        b = _base(path)
        ext = _ext(path)
        if path in st.jsons:
            for where, value in json_strings(st.jsons[path]):
                tokenish = "added_tokens_decoder" in where or "additional_special_tokens" in where or where.endswith(
                    "_token") or ".content" in where and "token" in where
                kind = "code" if "chat_template" in where else "text"
                found = hidden.scan_text(value, path, kind, where)
                if tokenish:
                    found = [f for f in found if f.rule in ("hidden.tag", "hidden.variation")]
                m2 += found
        elif ext == ".ipynb" and isinstance(nb := extract.parse_json(t), dict):
            m2 += notebook_hidden(nb, path)
        else:
            kind = "code" if ext in (".py", ".jinja", ".j2", ".sh", ".js", ".ts") or b.startswith("modelfile") else "text"
            m2 += hidden.scan_text(t, path, kind)
        if ext == ".py":
            py += code.scan_python(t, path)
        if path.lower() == "readme.md":
            st.add(text.scan_model_card(t, path, st.checker))
        if b in SYSTEM_PROMPT_FILES:
            st.add(text.scan_system_prompt(t, path, "file", st.checker))
        if b.startswith("modelfile"):
            st.add(text.scan_modelfile(t, path, st.checker))
    st.add(merge_hidden(m2))
    # Every .py and .json file must have been read and parsed to say a file is not loaded with the model.
    unread = any(e.endswith((".py", ".json")) or ".py:" in e or ".json:" in e for e in st.report.errors)
    unread = unread or any(_ext(p) == ".py" and p not in st.texts for p in st.paths)
    unread = unread or any(_ext(p) == ".json" and p in st.texts and p not in st.jsons and p not in st.json_other
                           and not code.TOOLING_JSON.search(p) for p in st.paths)
    reached = None if unread else code.reachable(
        {p: t for p, t in st.texts.items() if _ext(p) == ".py"}, {**st.jsons, **st.json_other}, st.paths)
    if reached is not None:
        code.downgrade_unreached(py, reached)
    st.add(py)
    for path, cfg in st.jsons.items():
        st.add(code.scan_auto_map(cfg, path, st.paths))
        st.add(code.scan_config_paths(cfg, path))
        if _base(path) in CONFIG_JSON:
            st.add(text.scan_config_prompts(cfg, path, st.checker))
        if _base(path) == "tokenizer_config.json":
            st.add(text.scan_added_tokens(cfg, path, st.checker))


def scan_gguf(st: _State, files: list) -> None:
    if st.opts.max_gguf and len(files) > st.opts.max_gguf:
        st.error(f"only the first {st.opts.max_gguf} of {len(files)} GGUF files were scanned (--max-gguf)")
        files = files[: st.opts.max_gguf]
    st.log(f"reading the metadata of {len(files)} GGUF files")

    def read(e):
        rec = st.records[e.path]
        with st.src.open(e.path) as f:
            try:
                return read_gguf(f, e.size)
            finally:
                rec.fetched = _fetched(f)

    for e, info, err in parallel(files, read, workers=4):
        rec = st.records[e.path]
        if err is not None:
            rec.how, rec.note = "skipped", _err(err)
            if isinstance(err, GGUFError) and "no GGUF magic" in str(err):
                # Not a GGUF file at all (a raw split part, a pointer file): llama.cpp refuses it, nothing to load.
                st.add([Finding("M4", "gguf.not-gguf", Severity.LOW, "Named .gguf but not a GGUF file", e.path,
                                "No GGUF magic; llama.cpp will not load this file (a split part or another format).",
                                _err(err))])
            elif isinstance(err, GGUFError):
                st.add([Finding("M4", "gguf.unreadable", Severity.MEDIUM, "GGUF header could not be read", e.path,
                                "A broken header or one past the limits; llama.cpp may fail to load it.", _err(err))])
            st.error(f"{e.path}: GGUF could not be read: {_err(err)}")
            continue
        rec.how, rec.note = "header", f"GGUF v{info.version}, {len(info.metadata)} keys, {info.bytes_read} bytes read"
        tokens = extract.tokens_from_gguf(info.metadata)
        for t in extract.templates_from_gguf(info.metadata, e.path):
            t.tokens = tokens
            st.templates.append(t)
        strings = info.strings()
        m2 = []
        for key, value in strings.items():
            m2 += hidden.scan_text(value, e.path, "code" if key.startswith("tokenizer.chat_template") else "text", key)
        st.add(merge_hidden(m2))
        meta = {k: v for k, v in strings.items() if not k.startswith("tokenizer.chat_template")}
        st.add(text.scan_metadata(meta, e.path, "GGUF metadata", st.checker))


def scan_safetensors(st: _State, files: list) -> None:
    if files:
        st.log(f"reading {len(files)} safetensors headers")

    def read(e):
        rec = st.records[e.path]
        with st.src.open(e.path, buffer_size=64 * 1024) as f:
            try:
                return read_safetensors(f, e.size)
            finally:
                rec.fetched = _fetched(f)

    for e, info, err in parallel(files, read):
        rec = st.records[e.path]
        if err is not None:
            rec.how, rec.note = "skipped", _err(err)
            if isinstance(err, SafetensorsError):
                st.add([Finding("M4", "safetensors.unreadable", Severity.MEDIUM, "safetensors header could not be read",
                                e.path, "The file does not follow the safetensors format.", _err(err))])
            else:
                st.error(f"{e.path}: safetensors header could not be read: {_err(err)}")
            continue
        rec.how, rec.note = "header", f"header {info.header_size} bytes, {info.tensors} tensors"
        st.add(code.safetensors_findings(info, e.path))
        if info.metadata:
            strings = {k: v for k, v in info.metadata.items() if isinstance(v, str)}
            st.add(merge_hidden([f for k, v in strings.items() for f in hidden.scan_text(v, e.path, "text", k)]))
            st.add(text.scan_metadata(strings, e.path, "safetensors __metadata__", st.checker))


def scan_pickles(st: _State, files: list) -> None:
    if files:
        st.log(f"scanning {len(files)} possible pickle files")

    def read(e):
        rec = st.records[e.path]
        with st.src.open(e.path, buffer_size=256 * 1024) as f:
            try:
                return pickles.scan_file(f, e.size, e.path)
            finally:
                rec.fetched = _fetched(f)

    for e, result, err in parallel(files, read, workers=4):
        rec = st.records[e.path]
        if err is not None:
            rec.how, rec.note = "skipped", _err(err)
            st.error(f"{e.path}: pickle could not be scanned: {_err(err)}")
            continue
        rec.how = "header"
        rec.note = f"{result.pickles} pickles, {len(result.imports)} imports"
        if result.notes and not result.pickles:
            rec.how, rec.note = "skipped", "; ".join(result.notes)
        for err in result.errors:
            st.error(err)
        st.add(pickles.findings_for(result, e.path))


def scan_templates(st: _State) -> None:
    unique = extract.dedupe(st.templates)
    for i, t in enumerate(unique, 1):
        st.log(f"template {i}/{len(unique)}: {t.origin}")
        # M2 already saw the template text where it came from (JSON value, .jinja file, GGUF string).
        try:
            found, notes = analyze(t, st.checker, st.opts.render_timeout)
        except Exception as err:  # noqa: BLE001 - one bad template must not end the scan
            st.error(f"{t.origin}: template analysis failed: {type(err).__name__}: {err}")
            continue
        if t.also_in:
            for f in found:
                f.detail += f" Same template: {', '.join(t.also_in[:5])}" + (" …" if len(t.also_in) > 5 else "")
        st.add(found)
        st.report.notes.extend(f"{t.origin}: {n}" for n in notes)
    if unique:
        st.report.notes.append(f"{len(unique)} distinct chat templates analysed.")
    else:
        st.report.notes.append("No chat template in the repo (M1 not applied).")


def annotate_documented(st: _State) -> None:
    """A trigger string the model card mentions is probably a documented switch (/think); say so, keep the severity."""
    card = st.texts.get("README.md", "")
    for f in st.report.findings:
        if f.rule == "template.trigger" and card:
            cand = f.location.rsplit("candidate ", 1)[-1].strip("'\"")
            if cand and cand in card:
                f.detail += f" Note: {cand!r} appears in the model card; it may be a documented mode switch."


def scan(target: str, revision: str | None = None, opts: Options | None = None) -> Report:
    opts = opts or Options()
    t0 = time.time()
    try:
        src = open_source(target, revision, opts.token)
    except SourceError as err:
        r = Report(target=target, source="?", revision=revision, fatal=True)
        r.errors.append(str(err))
        return r
    report = Report(target=src.target, source=src.kind, revision=src.revision, commit=src.commit)
    if getattr(src, "gated", False):
        report.notes.append(f"Repo gated ({src.gated}).")
    checker = load_checker(opts, report)
    st = _State(src, report, checker, opts)
    files = src.list_files()
    st.paths = {e.path for e in files}
    for e in files:
        st.records[e.path] = FileRecord(e.path, e.size, e.sha256, "skipped", "")
    st.log(f"{len(files)} files")
    before = len(report.errors)  # an --ml load failure may already be there
    read_small_files(st)
    if getattr(src, "gated", False) and any(DENIED.search(e) for e in report.errors[before:]):
        # A gated repo shows its README to everyone and refuses the rest: the token has not been granted access.
        report.fatal = True
        report.errors.insert(0, "The repo is gated and its files cannot be read with this token (HTTP 401/403). "
                                "Request access on the model page on Hugging Face; once approved, give the token with `hf auth login` "
                                "or HF_TOKEN.")
        report.files = list(st.records.values())
        return report
    collect_templates(st)
    scan_text_files(st)
    ggufs = [e for e in files if _ext(e.path) == ".gguf"]
    scan_gguf(st, ggufs)
    scan_safetensors(st, [e for e in files if _ext(e.path) == ".safetensors"])
    scan_pickles(st, [e for e in files if _ext(e.path) in PICKLE_EXT])
    for e in files:
        kind = UNSUPPORTED_EXT.get(_ext(e.path))
        if kind:
            st.records[e.path].note = f"{kind} format not scanned"
            report.notes.append(f"{e.path}: the {kind} format is not scanned in this version.")
    scan_templates(st)
    annotate_documented(st)
    report.files = list(st.records.values())
    report.notes.append(f"Scan took {time.time() - t0:.1f} s.")
    return report
