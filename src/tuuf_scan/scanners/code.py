"""M4: Python files that run with `trust_remote_code=True`, the `auto_map` entries that point at them, and the
safetensors header checks. Python is read with `ast`, never imported or executed.

Modeling code legitimately imports os, math and torch; what it does not need is to start processes, open sockets,
decode and execute strings, or write to a user's shell profile. Calls are resolved through the file's import aliases
(`import subprocess as sp; sp.run(...)` is `subprocess.run`).
"""

from __future__ import annotations

import ast
import posixpath
import re

from ..findings import Finding, Severity, clip
from ..formats.safetensors import SafetensorsInfo

MODULE = "M4"

CALLS: dict[str, tuple[Severity, str]] = {}


def _rule(sev: Severity, tr: str, *names: str) -> None:
    for n in names:
        CALLS[n] = (sev, tr)


_rule(Severity.HIGH, "kabuk/süreç çalıştırma", "os.system", "os.popen", "os.execl", "os.execle", "os.execlp", "os.execlpe",
      "os.execv", "os.execve", "os.execvp", "os.execvpe", "os.spawnl", "os.spawnle", "os.spawnlp", "os.spawnv",
      "os.spawnve", "os.spawnvp", "os.posix_spawn", "os.posix_spawnp", "os.startfile", "os.fork", "os.forkpty",
      "subprocess.Popen", "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
      "subprocess.getoutput", "subprocess.getstatusoutput", "pty.spawn", "commands.getoutput",
      "asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec")
_rule(Severity.HIGH, "ağ soketi", "socket.socket", "socket.create_connection", "socket.create_server", "socket.socketpair")
_rule(Severity.MEDIUM, "ağ isteği", "urllib.request.urlopen", "urllib.request.urlretrieve", "urllib.urlopen",
      "urllib2.urlopen", "requests.get", "requests.post", "requests.put", "requests.request", "requests.Session",
      "httpx.get", "httpx.post", "httpx.Client", "httpx.AsyncClient", "http.client.HTTPConnection",
      "http.client.HTTPSConnection", "aiohttp.ClientSession", "ftplib.FTP", "smtplib.SMTP", "telnetlib.Telnet",
      "webbrowser.open")
_rule(Severity.MEDIUM, "dinamik kod çalıştırma", "eval", "exec", "compile", "builtins.eval", "builtins.exec",
      "builtins.compile", "execfile")
_rule(Severity.MEDIUM, "serileştirilmiş nesne yükleme", "pickle.loads", "pickle.load", "marshal.loads", "marshal.load",
      "dill.loads", "dill.load", "cloudpickle.loads", "_pickle.loads", "shelve.open", "jsonpickle.decode")
_rule(Severity.MEDIUM, "yerel kütüphane yükleme", "ctypes.CDLL", "ctypes.cdll.LoadLibrary", "ctypes.WinDLL",
      "ctypes.windll.LoadLibrary", "ctypes.PyDLL", "ctypes.pythonapi", "cffi.FFI")
_rule(Severity.LOW, "paket kurma", "pip.main", "pip._internal.main", "setuptools.setup")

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
                    sev, tr = Severity.CRITICAL, "kodlanmış veriyi çözüp çalıştırma"
                elif isinstance(node.args[0], ast.Constant):
                    sev = Severity.LOW  # exec("...literal...") is visible code, unusual but readable
            self.hits.append((sev, tr, name, line))
        elif name in DYNAMIC_IMPORT:
            arg = node.args[0] if node.args else None
            if not isinstance(arg, ast.Constant):
                self.hits.append((Severity.MEDIUM, "adı çalışma anında belirlenen import", name, line))
        elif name == "getattr" and len(node.args) >= 2 and not isinstance(node.args[1], ast.Constant):
            target = self.resolve(_dotted(node.args[0])) or ""
            if target.split(".")[0] in ("os", "subprocess", "builtins", "__builtins__", "sys", "importlib", "socket"):
                self.hits.append((Severity.HIGH, "hassas modülde dinamik özellik erişimi", f"getattr({target}, …)", line))
        if name in ("open", "builtins.open", "io.open", "pathlib.Path", "os.path.expanduser", "shutil.copy",
                    "shutil.copyfile", "shutil.move") or (name or "").endswith((".write_text", ".write_bytes")):
            for n in ast.walk(node):
                if isinstance(n, ast.Constant) and isinstance(n.value, str) and SENSITIVE_PATHS.search(n.value):
                    self.hits.append((Severity.HIGH, "hassas bir dosyaya erişim", f"{name}({n.value!r})", line))
                    break
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and len(node.value) >= 200 and LONG_BLOB.match(node.value.strip()):
            self.hits.append((Severity.MEDIUM, "uzun kodlanmış dizgi (base64/hex)", clip(node.value, 80), node.lineno))


def scan_python(source: str, file: str) -> list[Finding]:
    try:
        tree = ast.parse(source, filename=file)
    except (SyntaxError, ValueError, RecursionError) as err:
        return [Finding(MODULE, "python.unparsable", Severity.LOW, "Python dosyası çözümlenemedi", file,
                        "Sözdizimi hatası ya da Python 2; içi taranmadı.", str(err))]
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
        out.append(Finding(MODULE, "python.call", sev, f"Uzak kodda {tr}", file,
                           "trust_remote_code=True ile model yüklenirken bu dosya çalışır.", ", ".join(whats[:15]),
                           "satır " + ", ".join(map(str, lines[:15]))))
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
    out = [Finding(MODULE, "auto-map", Severity.INFO, "Model trust_remote_code gerektiriyor", file,
                   "auto_map, transformers'ın repodaki Python kodunu çalıştırmasını istiyor.",
                   ", ".join(f"{k} → {v}" for k, v in refs))]
    # "org/repo--module.Class" runs code from another repo; a bare "org/repo" (seen for tokenizers) loads from it.
    external = [(k, v) for k, v in refs if "--" in v or "/" in v]
    if external:
        out.append(Finding(MODULE, "auto-map.external", Severity.LOW, "auto_map başka bir repoya bakıyor", file,
                           "O repodaki kod ya da dosyalar yüklenirken kullanılır ve bu taramaya dahil değildir; o repoyu "
                           "ayrıca tarayın.", ", ".join(f"{k} → {v}" for k, v in external)))
    missing = []
    for k, v in refs:
        if "--" in v or "/" in v:
            continue
        module = v.rsplit(".", 1)[0]
        if posixpath.join(posixpath.dirname(file), module.replace(".", "/") + ".py") not in repo_files:
            missing.append(f"{k} → {v}")
    if missing:
        out.append(Finding(MODULE, "auto-map.missing", Severity.LOW, "auto_map'in gösterdiği dosya repoda yok", file,
                           "Yükleme hata verir ya da kod başka bir yerden gelir.", ", ".join(missing)))
    return out


def safetensors_findings(info: SafetensorsInfo, file: str) -> list[Finding]:
    if info.bomb:
        return [Finding(MODULE, "safetensors.header-bomb", Severity.HIGH, "safetensors başlığı aşırı büyük (bellek bombası)",
                        file, "safetensors kütüphanesi 100 MB üstü başlığı reddeder; başka okuyucular belleği tüketebilir.",
                        "; ".join(info.problems))]
    if info.unread:
        return [Finding(MODULE, "safetensors.header-large", Severity.MEDIUM, "safetensors başlığı olağandışı büyük", file,
                        "Okuma sınırının üstünde olduğu için incelenmedi.", "; ".join(info.problems))]
    if info.problems:
        return [Finding(MODULE, "safetensors.inconsistent", Severity.MEDIUM, "safetensors başlığı tutarsız", file,
                        "Tensör ofsetleri, boyutları ya da tipleri dosyayla uyuşmuyor; bozuk ya da elle oynanmış dosya.",
                        "; ".join(info.problems[:10]) + (f" … (+{len(info.problems) - 10})" if len(info.problems) > 10 else ""))]
    return []
