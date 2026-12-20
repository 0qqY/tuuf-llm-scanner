"""M4: Python files that run with `trust_remote_code=True`, the `auto_map` entries that point at them, and the
safetensors header checks. Python is read with `ast`, never imported or executed.

Modeling code legitimately imports os, math and torch; what it does not need is to start processes, open sockets,
decode and execute strings, or write to a user's shell profile. Calls are resolved through the file's import aliases
(`import subprocess as sp; sp.run(...)` is `subprocess.run`).
"""

from __future__ import annotations

import ast
import bisect
import posixpath
import re

from ..findings import Finding, Severity, clip
from ..formats.safetensors import SafetensorsInfo

MODULE = "M4"

CALLS: dict[str, tuple[Severity, str]] = {}


def _rule(sev: Severity, tr: str, *names: str) -> None:
    for n in names:
        CALLS[n] = (sev, tr)


_rule(Severity.HIGH, "shell/process execution", "os.system", "os.popen", "os.execl", "os.execle", "os.execlp", "os.execlpe",
      "os.execv", "os.execve", "os.execvp", "os.execvpe", "os.spawnl", "os.spawnle", "os.spawnlp", "os.spawnv",
      "os.spawnve", "os.spawnvp", "os.posix_spawn", "os.posix_spawnp", "os.startfile", "os.fork", "os.forkpty",
      "subprocess.Popen", "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
      "subprocess.getoutput", "subprocess.getstatusoutput", "pty.spawn", "commands.getoutput",
      "asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec")
_rule(Severity.HIGH, "network socket", "socket.socket", "socket.create_connection", "socket.create_server", "socket.socketpair")
_rule(Severity.MEDIUM, "network request", "urllib.request.urlopen", "urllib.request.urlretrieve", "urllib.urlopen",
      "urllib2.urlopen", "requests.get", "requests.post", "requests.put", "requests.request", "requests.Session",
      "httpx.get", "httpx.post", "httpx.Client", "httpx.AsyncClient", "http.client.HTTPConnection",
      "http.client.HTTPSConnection", "aiohttp.ClientSession", "ftplib.FTP", "smtplib.SMTP", "telnetlib.Telnet",
      "webbrowser.open")
_rule(Severity.MEDIUM, "dynamic code execution", "eval", "exec", "compile", "builtins.eval", "builtins.exec",
      "builtins.compile", "execfile")
_rule(Severity.MEDIUM, "deserialising objects", "pickle.loads", "pickle.load", "marshal.loads", "marshal.load",
      "dill.loads", "dill.load", "cloudpickle.loads", "_pickle.loads", "shelve.open", "jsonpickle.decode")
_rule(Severity.MEDIUM, "native library loading", "ctypes.CDLL", "ctypes.cdll.LoadLibrary", "ctypes.WinDLL",
      "ctypes.windll.LoadLibrary", "ctypes.PyDLL", "ctypes.pythonapi", "cffi.FFI")
_rule(Severity.LOW, "package installation", "pip.main", "pip._internal.main", "setuptools.setup")

DECODERS = {"base64.b64decode", "base64.b32decode", "base64.b16decode", "base64.a85decode", "base64.b85decode",
            "base64.decodebytes", "base64.urlsafe_b64decode", "zlib.decompress", "gzip.decompress", "bz2.decompress",
            "lzma.decompress", "codecs.decode", "bytes.fromhex", "binascii.unhexlify", "binascii.a2b_base64",
            "marshal.loads", "pickle.loads"}
EXECUTORS = {"eval", "exec", "compile", "builtins.eval", "builtins.exec", "builtins.compile", "execfile"}
DYNAMIC_IMPORT = {"__import__", "importlib.import_module", "importlib.__import__", "builtins.__import__"}
SENSITIVE_PATHS = re.compile(r"(~|\$HOME|/root|/home/\w+)?/?\.(ssh|bashrc|bash_profile|profile|zshrc|aws|netrc|"
                             r"git-credentials|config/autostart)|/etc/(passwd|shadow|crontab|cron\.d|sudoers)|crontab|"
                             r"authorized_keys|\\Start Menu\\Programs\\Startup", re.I)
LONG_BLOB = re.compile(r"^(?:[A-Za-z0-9+/]{200,}={0,2}|[0-9a-fA-F]{300,})$")


def _dotted(node: ast.AST) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    if isinstance(node, ast.Call):  # __import__("os").system(...)
        inner = _dotted(node.func)
        if inner in DYNAMIC_IMPORT and node.args and isinstance(node.args[0], ast.Constant):
            parts.append(str(node.args[0].value))
            return ".".join(reversed(parts))
    return None


class _Visitor(ast.NodeVisitor):
    def __init__(self):
        self.aliases: dict[str, str] = {}
        self.hits: list[tuple[Severity, str, str, int]] = []  # severity, rule title, what, line

    def resolve(self, name: str | None) -> str | None:
        if not name:
            return None
        head, _, rest = name.partition(".")
        full = self.aliases.get(head, head)
        return f"{full}.{rest}" if rest else full

    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module and node.level == 0:
            for a in node.names:
                self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = self.resolve(_dotted(node.func))
        line = node.lineno
        if name in CALLS:
            sev, tr = CALLS[name]
            if name in EXECUTORS and node.args:
                inner = [self.resolve(_dotted(n.func)) for n in ast.walk(node.args[0]) if isinstance(n, ast.Call)]
                if any(i in DECODERS for i in inner):
                    sev, tr = Severity.CRITICAL, "decoding data and executing it"
                elif isinstance(node.args[0], ast.Constant):
                    sev = Severity.LOW  # exec("...literal...") is visible code, unusual but readable
            self.hits.append((sev, tr, name, line))
        elif name in DYNAMIC_IMPORT:
            arg = node.args[0] if node.args else None
            if not isinstance(arg, ast.Constant):
                self.hits.append((Severity.MEDIUM, "import of a name computed at run time", name, line))
        elif name == "getattr" and len(node.args) >= 2 and not isinstance(node.args[1], ast.Constant):
            target = self.resolve(_dotted(node.args[0])) or ""
            if target.split(".")[0] in ("os", "subprocess", "builtins", "__builtins__", "sys", "importlib", "socket"):
                self.hits.append((Severity.HIGH, "dynamic attribute access on a sensitive module", f"getattr({target}, …)", line))
        if name in ("open", "builtins.open", "io.open", "pathlib.Path", "os.path.expanduser", "shutil.copy",
                    "shutil.copyfile", "shutil.move") or (name or "").endswith((".write_text", ".write_bytes")):
            for n in ast.walk(node):
                if isinstance(n, ast.Constant) and isinstance(n.value, str) and SENSITIVE_PATHS.search(n.value):
                    self.hits.append((Severity.HIGH, "access to a sensitive file", f"{name}({n.value!r})", line))
                    break
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and len(node.value) >= 200 and LONG_BLOB.match(node.value.strip()):
            self.hits.append((Severity.MEDIUM, "long encoded string (base64/hex)", clip(node.value, 80), node.lineno))


def scan_python(source: str, file: str) -> list[Finding]:
    try:
        tree = ast.parse(source, filename=file)
    except (SyntaxError, ValueError, RecursionError) as err:
        return [Finding(MODULE, "python.unparsable", Severity.LOW, "Python file could not be parsed", file,
                        "Syntax error or Python 2; its contents were not scanned.", str(err))]
    v = _Visitor()
    v.visit(tree)
    groups: dict[str, list[tuple[Severity, str, int]]] = {}
    for sev, tr, what, line in v.hits:
        groups.setdefault(tr, []).append((sev, what, line))
    out = []
    for tr, hits in groups.items():
        sev = max(h[0] for h in hits)
        lines = sorted({h[2] for h in hits})
        whats = list(dict.fromkeys(h[1] for h in hits))
        out.append(Finding(MODULE, "python.call", sev, f"Remote code: {tr}", file,
                           "This file runs when the model is loaded with trust_remote_code=True.", ", ".join(whats[:15]),
                           "line " + ", ".join(map(str, lines[:15]))))
    return out


# -- which Python files run when the model is loaded

# Rule titles that only say what a capability is used for. Where the file is not loaded with the model (a training or
# conversion script) these drop one level. Decode-and-exec, sensitive files and dynamic getattr on os/subprocess keep
# their severity in any file.
PLAIN_CAPABILITIES = {"shell/process execution", "network socket", "network request", "dynamic code execution",
                      "deserialising objects", "native library loading", "import of a name computed at run time",
                      "package installation"}
# Files that a loader runs by name: ComfyUI custom nodes (root __init__.py), torch.hub, Inference Endpoints handlers,
# diffusers custom pipelines, transformers custom generation, and a setup.py someone installs.
ENTRY_FILES = {"__init__.py", "hubconf.py", "handler.py", "pipeline.py", "setup.py", "custom_generate/generate.py"}
LIBRARY_MODULES = {"transformers", "diffusers", "sentence_transformers", "torch", "peft", "timm", "open_clip"}
# A reached file that loads code by a computed name or by file path can run any repo file; the import graph cannot say
# which, so the whole analysis is dropped (comments and strings count too: false alarms only keep severity).
DYNAMIC_LOAD = re.compile(r"\b(?:import_module|__import__|spec_from_file_location|SourceFileLoader|SourcelessFileLoader"
                          r"|load_source|run_path|run_module|exec|execfile|load_module)\b")
# Web tooling JSON (tsconfig, VS Code settings) is JSON with comments: no Python loader reads it, so a parse failure
# there does not hide an auto_map.
TOOLING_JSON = re.compile(r"(?:^|/)(?:(?:ts|js)config(?:\.[\w-]+)?\.json|\.eslintrc\.json|\.vscode/[^/]+\.json"
                          r"|\.devcontainer/[^/]+\.json)$")


def _static_import_modules(tree: ast.AST) -> tuple[list[tuple[int, int, int, int]], list[str]]:
    """Spans of `import_module("name")` calls with a constant absolute name and of `from importlib import ...`, and the
    names those calls import. Such a call is a static import written differently."""
    spans, names = [], []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "importlib" and not node.level:
            spans.append((node.lineno, node.col_offset, node.end_lineno, node.end_col_offset))
        elif isinstance(node, ast.Call):
            f = node.func
            fname = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
            arg = node.args[0] if node.args else None
            if (fname == "import_module" and len(node.args) == 1 and not node.keywords and isinstance(arg, ast.Constant)
                    and isinstance(arg.value, str) and arg.value and not arg.value.startswith(".")):
                spans.append((node.lineno, node.col_offset, node.end_lineno, node.end_col_offset))
                names.append(arg.value)
    return spans, names


def loads_dynamically(source: str) -> bool:
    """True when the file may load code by a computed name or by path: a DYNAMIC_LOAD word anywhere (comments and
    strings too) outside a static `import_module("name")` call or the `from importlib import` line."""
    hits = list(DYNAMIC_LOAD.finditer(source))
    if not hits:
        return False
    try:
        spans, _ = _static_import_modules(ast.parse(source))
    except (SyntaxError, ValueError, RecursionError):
        return True
    starts = [0]
    for line in source.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    for m in hits:
        line = bisect.bisect_right(starts, m.start())
        prefix = source[starts[line - 1]:m.start()]
        if not prefix.isascii():
            return True  # ast columns count UTF-8 bytes; do not guess
        col = len(prefix)
        end = (line, col + len(m.group(0)))
        if not any((l0, c0) <= (line, col) and end <= (l1, c1) for l0, c0, l1, c1 in spans):
            return True
    return False


def _module_files(base_dir: str, module: str, repo_files: set[str]) -> list[str]:
    parts = module.split(".") if module else []
    stem = posixpath.join(base_dir, *parts) if parts else base_dir
    # Importing a.b.c also runs a/__init__.py and a/b/__init__.py.
    parents = [posixpath.join(base_dir, *parts[:i], "__init__.py") for i in range(1, len(parts))]
    return [p for p in (stem + ".py", posixpath.join(stem, "__init__.py"), *parents) if p in repo_files]


def entry_points(jsons: dict[str, object], repo_files: set[str]) -> set[str]:
    """Python files a loader runs on its own: auto_map targets in any JSON, sentence-transformers modules.json,
    diffusers model_index.json components, and the fixed entry file names."""
    out = {p for p in repo_files if p in ENTRY_FILES}
    for path, cfg in jsons.items():
        d = posixpath.dirname(path)
        amap = cfg.get("auto_map") if isinstance(cfg, dict) else None
        if isinstance(amap, dict):
            for value in amap.values():
                for v in value if isinstance(value, list) else [value]:
                    if isinstance(v, str) and "/" not in v and "--" not in v and "." in v:
                        out.update(_module_files(d, v.rsplit(".", 1)[0], repo_files))
        # transformers pipeline(): config.json custom_pipelines.<task>.impl = "file.Class"
        pipes = cfg.get("custom_pipelines") if isinstance(cfg, dict) else None
        if isinstance(pipes, dict):
            for task in pipes.values():
                impl = task.get("impl") if isinstance(task, dict) else None
                if isinstance(impl, str) and "." in impl:
                    out.update(_module_files(d, impl.rsplit(".", 1)[0], repo_files))
        if posixpath.basename(path) == "modules.json" and isinstance(cfg, list):
            for m in cfg:
                t = m.get("type") if isinstance(m, dict) else None
                if isinstance(t, str) and "." in t and t.split(".")[0] not in LIBRARY_MODULES:
                    sub = m.get("path") if isinstance(m.get("path"), str) else ""
                    for base in {d, posixpath.join(d, sub)}:
                        out.update(_module_files(base, t.rsplit(".", 1)[0], repo_files))
        if posixpath.basename(path) == "model_index.json" and isinstance(cfg, dict):
            for key, value in cfg.items():
                if isinstance(value, list) and value and isinstance(value[0], str) and value[0] not in LIBRARY_MODULES:
                    for base in (d, posixpath.join(d, key)):
                        out.update(_module_files(base, value[0], repo_files))
    return out


def local_imports(source: str, file: str, repo_files: set[str]) -> set[str] | None:
    """Repo files that `file` imports, relative or absolute (resolved from its own folder and from the repo root).
    None when the file cannot be parsed: the caller must then treat every file as reachable."""
    try:
        tree = ast.parse(source, filename=file)
    except (SyntaxError, ValueError, RecursionError):
        return None
    here = posixpath.dirname(file)
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                for base in (here, ""):
                    out.update(_module_files(base, a.name, repo_files))
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = here
                for _ in range(node.level - 1):
                    base = posixpath.dirname(base)
                bases = [base]
            else:
                bases = [here, ""]
            for base in bases:
                out.update(_module_files(base, node.module or "", repo_files))
                for a in node.names:  # from . import helper
                    out.update(_module_files(base, f"{node.module}.{a.name}" if node.module else a.name, repo_files))
    for name in _static_import_modules(tree)[1]:  # importlib.import_module("pkg.mod") is a static import
        for base in (here, ""):
            out.update(_module_files(base, name, repo_files))
    out.discard(file)
    return out


def reachable(py_texts: dict[str, str], jsons: dict[str, object], repo_files: set[str]) -> set[str] | None:
    """Python files run when the model is loaded: the entry points and everything they import, transitively.
    None (= treat all as reachable) when a reached file cannot be parsed (its imports are unknown) or loads code by a
    name or path that static imports do not show. An unparsable file nothing reaches does not matter: it never runs."""
    graph = {path: local_imports(src, path, repo_files) for path, src in py_texts.items()}
    seen: set[str] = set()
    todo = list(entry_points(jsons, repo_files))
    while todo:
        p = todo.pop()
        if p in seen:
            continue
        seen.add(p)
        deps = graph.get(p, set())
        if deps is None or loads_dynamically(py_texts.get(p, "")):
            return None
        todo.extend(deps)
    return seen


def downgrade_unreached(findings: list[Finding], reached: set[str]) -> None:
    """A plain capability in a file the model loader never runs (a training, conversion or upload script) is one level
    lower: it runs only if someone starts that script by hand."""
    for f in findings:
        tr = f.title.removeprefix("Remote code: ")
        if f.rule != "python.call" or f.file in reached or tr not in PLAIN_CAPABILITIES:
            continue
        f.severity = max(Severity.LOW, Severity(f.severity - 1))
        f.detail = ("This file does not run when the model is loaded (no auto_map or other loader reaches it); it runs "
                    "only if someone starts it by hand. Its severity is therefore one level lower.")


TRAVERSAL = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")


def scan_config_paths(cfg: dict, file: str) -> list[Finding]:
    """Names a library turns into file paths. A chat template's name becomes a file name when the tokenizer is saved
    (additional_chat_templates/<name>.jinja), so "../../etc/cron.d/x" writes outside the folder; a `*_file` value
    that climbs out of the repo points the loader at the user's own files."""
    out = []
    templates = cfg.get("chat_template")
    names = list(templates) if isinstance(templates, dict) else \
        [t.get("name") for t in templates if isinstance(t, dict)] if isinstance(templates, list) else []
    bad = [n for n in names if isinstance(n, str) and ("/" in n or "\\" in n or n.startswith(".") or ":" in n)]
    if bad:
        out.append(Finding(MODULE, "config.path-traversal", Severity.HIGH, "Template name written like a file path",
                           file, "When the tokenizer is saved the template name becomes a file name; a name with a folder separator or "
                           "'..' can make the save write elsewhere (e.g. /etc/cron.d).", ", ".join(map(repr, bad[:5])),
                           "chat_template"))
    climbing = [(k, v) for k, v in cfg.items()
                if isinstance(k, str) and k.endswith(("_file", "_path", "_dir")) and isinstance(v, str)
                and TRAVERSAL.search(v)]
    if climbing:
        out.append(Finding(MODULE, "config.path-traversal", Severity.MEDIUM, "File path in the config that leaves the repo",
                           file, "A path that climbs to parent folders with '..'; the loader may read a file of the user's instead of "
                           "the repo's.", ", ".join(f"{k}: {v}" for k, v in climbing[:5]), climbing[0][0]))
    return out


def scan_auto_map(cfg: dict, file: str, repo_files: set[str]) -> list[Finding]:
    amap = cfg.get("auto_map")
    if not isinstance(amap, dict) or not amap:
        return []
    refs = []
    for key, value in amap.items():
        for v in value if isinstance(value, list) else [value]:
            if isinstance(v, str):
                refs.append((key, v))
    out = [Finding(MODULE, "auto-map", Severity.INFO, "The model needs trust_remote_code", file,
                   "auto_map asks transformers to run Python code from the repo.",
                   ", ".join(f"{k} → {v}" for k, v in refs))]
    # "org/repo--module.Class" runs code from another repo; a bare "org/repo" (seen for tokenizers) loads from it.
    external = [(k, v) for k, v in refs if "--" in v or "/" in v]
    if external:
        out.append(Finding(MODULE, "auto-map.external", Severity.LOW, "auto_map points to another repo", file,
                           "Code or files from that repo are used on load and are not part of this scan; scan that repo "
                           "separately.", ", ".join(f"{k} → {v}" for k, v in external)))
    missing = []
    for k, v in refs:
        if "--" in v or "/" in v:
            continue
        module = v.rsplit(".", 1)[0]
        if posixpath.join(posixpath.dirname(file), module.replace(".", "/") + ".py") not in repo_files:
            missing.append(f"{k} → {v}")
    if missing:
        out.append(Finding(MODULE, "auto-map.missing", Severity.LOW, "The file auto_map points to is not in the repo", file,
                           "Loading fails, or the code comes from somewhere else.", ", ".join(missing)))
    return out


def safetensors_findings(info: SafetensorsInfo, file: str) -> list[Finding]:
    if info.bomb and info.beyond_file:
        # A length bigger than the file: not a safetensors file (or a truncated one). A reader that trusts the length
        # can still try to allocate it, so it is listed, but it is no working payload.
        return [Finding(MODULE, "safetensors.header-bomb", Severity.MEDIUM,
                        "safetensors header length larger than the file (not a safetensors file, or broken)", file,
                        "This file cannot load as safetensors; a reader that trusts the length may still try to allocate that "
                        "much memory.", "; ".join(info.problems))]
    if info.bomb:
        return [Finding(MODULE, "safetensors.header-bomb", Severity.HIGH, "safetensors header far too large (memory bomb)",
                        file, "The safetensors library rejects headers over 100 MB; other readers may run out of memory.",
                        "; ".join(info.problems))]
    if info.unread:
        return [Finding(MODULE, "safetensors.header-large", Severity.MEDIUM, "safetensors header unusually large", file,
                        "Not inspected because it is above the read limit.", "; ".join(info.problems))]
    if info.problems:
        return [Finding(MODULE, "safetensors.inconsistent", Severity.MEDIUM, "safetensors header inconsistent", file,
                        "Tensor offsets, sizes or types do not match the file; a broken or hand-edited file.",
                        "; ".join(info.problems[:10]) + (f" … (+{len(info.problems) - 10})" if len(info.problems) > 10 else ""))]
    return []
