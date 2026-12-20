"""Where a repository's files come from: a local folder, or the Hugging Face Hub without downloading the weights.

On the Hub every read is pinned to the commit the scan started on, so the report describes exactly one revision.
Large files are never fetched whole: the scanners that need them (GGUF metadata, safetensors header, the pickle
inside a PyTorch zip) read them through `open`, which asks the server for byte ranges.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

import yaml

SKIP_DIRS = {".git", "__pycache__", ".cache", ".huggingface", "node_modules"}

# Most bytes one scan may fetch from a single file through `open` (ranges included).
DEFAULT_MAX_FETCH = 256 * 1024 * 1024


class SourceError(Exception):
    pass


def _transient(err: BaseException) -> bool:
    """Connection resets and timeouts, which the Hub and its CDN produce now and then; worth another try."""
    name = type(err).__name__
    return isinstance(err, (ConnectionError, TimeoutError)) or any(
        k in name for k in ("Connect", "Timeout", "RemoteProtocol", "ReadError", "NetworkError"))


def with_retry(fn, attempts: int = 4, wait: float = 1.5):
    for i in range(attempts):
        try:
            return fn()
        except Exception as err:  # noqa: BLE001 - only transient network errors are retried
            if i == attempts - 1 or not _transient(err):
                raise
            time.sleep(wait * (i + 1))


class TooLarge(SourceError):
    pass


@dataclass
class FileEntry:
    path: str  # repository-relative, forward slashes
    size: int
    sha256: str | None = None  # content hash when the Hub knows it (LFS files)
    lfs: bool = False


@dataclass
class Source:
    kind: str = "local"
    target: str = ""
    revision: str | None = None
    commit: str | None = None
    card_data: dict = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)

    def list_files(self) -> list[FileEntry]:
        raise NotImplementedError

    def read(self, path: str, max_bytes: int) -> bytes:
        raise NotImplementedError

    def open(self, path: str, max_fetch: int = DEFAULT_MAX_FETCH, buffer_size: int = 1 << 20) -> BinaryIO:
        """A seekable binary file. On the Hub each buffer refill is one range request of `buffer_size` bytes."""
        raise NotImplementedError

    def entry(self, path: str) -> FileEntry | None:
        for e in self.list_files():
            if e.path == path:
                return e
        return None

    def read_text(self, path: str, max_bytes: int) -> str:
        return self.read(path, max_bytes).decode("utf-8", errors="replace")


def front_matter(readme: str) -> dict:
    """The YAML block at the top of a model card, or {}."""
    m = re.match(r"\A\ufeff?---\s*\n(.*?)\n---\s*(\n|\Z)", readme, re.S)
    if not m:
        return {}
    try:
        data = yaml.safe_load(m.group(1))
    except yaml.YAMLError:
        return {}
    return data if isinstance(data, dict) else {}


class LocalSource(Source):
    """A downloaded repository folder, or a single model file (a .gguf, for instance)."""

    def __init__(self, path: str | os.PathLike):
        p = Path(path).resolve()
        if not p.exists():
            raise SourceError(f"path not found: {path}")
        single = p.is_file()
        super().__init__(kind="local", target=str(p))
        self.root = p.parent if single else p
        self._single = p.name if single else None
        self._entries: list[FileEntry] | None = None
        readme = self.root / "README.md"
        if not single and readme.is_file():
            self.card_data = front_matter(readme.read_text("utf-8", errors="replace"))

    def list_files(self) -> list[FileEntry]:
        if self._entries is None:
            if self._single:
                self._entries = [FileEntry(self._single, (self.root / self._single).stat().st_size)]
            else:
                out = []
                for dirpath, dirnames, filenames in os.walk(self.root):
                    dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                    for name in sorted(filenames):
                        full = Path(dirpath) / name
                        if full.is_symlink() and not full.resolve().is_relative_to(self.root):
                            continue  # never follow a link out of the repository
                        rel = full.relative_to(self.root).as_posix()
                        out.append(FileEntry(rel, full.stat().st_size))
                self._entries = out
        return self._entries

    def _full(self, path: str) -> Path:
        full = (self.root / path).resolve()
        if not full.is_relative_to(self.root):
            raise SourceError(f"path leaves the repo: {path}")
        return full

    def read(self, path: str, max_bytes: int) -> bytes:
        full = self._full(path)
        size = full.stat().st_size
        if size > max_bytes:
            raise TooLarge(f"{path}: {size} bytes, limit {max_bytes}")
        return full.read_bytes()

    def open(self, path: str, max_fetch: int = DEFAULT_MAX_FETCH, buffer_size: int = 1 << 20) -> BinaryIO:
        return open(self._full(path), "rb")


class HttpRangeFile(io.RawIOBase):
    """A read-only, seekable file over HTTP range requests. Counts what it fetched and stops at `max_fetch`."""

    def __init__(self, url: str, size: int, headers: dict, session, max_fetch: int, name: str):
        super().__init__()
        self.url, self.size, self.headers, self.session = url, size, headers, session
        self.max_fetch, self.name = max_fetch, name
        self.pos = 0
        self.fetched = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            self.pos = offset
        elif whence == io.SEEK_CUR:
            self.pos += offset
        elif whence == io.SEEK_END:
            self.pos = self.size + offset
        if self.pos < 0:
            raise ValueError("negative seek position")
        return self.pos

    def readinto(self, b) -> int:
        if self.pos >= self.size:
            return 0
        n = min(len(b), self.size - self.pos)
        if self.fetched + n > self.max_fetch:
            raise TooLarge(f"{self.name}: would read more than {self.max_fetch} bytes")
        headers = dict(self.headers, Range=f"bytes={self.pos}-{self.pos + n - 1}")
        view = memoryview(b)

        def fetch() -> int:
            # httpx drops the Authorization header when a redirect leaves huggingface.co (the CDN needs no token).
            with self.session.stream("GET", self.url, headers=headers, follow_redirects=True, timeout=60) as r:
                if r.status_code not in (200, 206):
                    raise SourceError(f"{self.name}: HTTP {r.status_code}")
                if r.status_code == 200 and self.pos > 0:
                    raise SourceError(f"{self.name}: the server does not support range requests")
                got = 0
                for chunk in r.iter_bytes():
                    take = min(len(chunk), n - got)
                    view[got : got + take] = chunk[:take]
                    got += take
                    if got >= n:
                        break  # a server that ignored Range sends the whole file: stop reading it
                return got

        got = with_retry(fetch)
        self.pos += got
        self.fetched += got
        return got


def parse_target(target: str) -> tuple[str, str | None]:
    """`org/name`, `org/name@rev`, `hf://org/name` or a huggingface.co URL → (repo_id, revision)."""
    t = target.strip()
    rev = None
    m = re.match(r"^https?://huggingface\.co/(?!datasets/|spaces/)([\w.-]+/[\w.-]+)(?:/(?:tree|blob|resolve)/([^/]+))?", t)
    if m:
        return m.group(1), m.group(2)
    if t.startswith("hf://"):
        t = t[5:].removeprefix("models/")
    if "@" in t:
        t, rev = t.split("@", 1)
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", t):
        raise SourceError(f"not a repo id: {target}")
    return t, rev


class HubSource(Source):
    """A model repository on the Hugging Face Hub, pinned to one commit. Needs no download beyond what scanners read."""

    def __init__(self, repo_id: str, revision: str | None = None, token: str | None = None):
        from huggingface_hub import HfApi
        from huggingface_hub.utils import build_hf_headers, get_session

        token = token or os.environ.get("HF_TOKEN") or None
        api = HfApi(token=token)
        try:
            info = with_retry(lambda: api.model_info(repo_id, revision=revision, files_metadata=True))
        except Exception as err:  # noqa: BLE001 - the hub client raises many types
            raise SourceError(f"{repo_id}: could not get repo info: {err}") from err
        super().__init__(kind="hub", target=repo_id, revision=revision, commit=info.sha)
        self.repo_id = repo_id
        self.card_data = info.card_data.to_dict() if info.card_data else {}
        self.tags = list(info.tags or [])
        self.gated = getattr(info, "gated", False)
        self._session = get_session()
        self._headers = build_hf_headers(token=token)
        self._entries = []
        for s in info.siblings or []:
            lfs = s.lfs
            sha = None
            if lfs is not None:
                sha = lfs.get("sha256") if isinstance(lfs, dict) else getattr(lfs, "sha256", None)
            self._entries.append(FileEntry(s.rfilename, int(s.size or 0), sha, lfs is not None))

    def list_files(self) -> list[FileEntry]:
        return self._entries

    def _url(self, path: str) -> str:
        from huggingface_hub import hf_hub_url

        return hf_hub_url(self.repo_id, path, revision=self.commit)

    def read(self, path: str, max_bytes: int) -> bytes:
        e = self.entry(path)
        if e is None:
            raise SourceError(f"no such file: {path}")
        if e.size > max_bytes:
            raise TooLarge(f"{path}: {e.size} bytes, limit {max_bytes}")
        r = with_retry(lambda: self._session.get(self._url(path), headers=self._headers, follow_redirects=True,
                                                 timeout=60))
        if r.status_code != 200:
            raise SourceError(f"{path}: HTTP {r.status_code}")
        data = r.content
        if len(data) > max_bytes:
            raise TooLarge(f"{path}: {len(data)} bytes, limit {max_bytes}")
        return data

    def open(self, path: str, max_fetch: int = DEFAULT_MAX_FETCH, buffer_size: int = 1 << 20) -> BinaryIO:
        e = self.entry(path)
        if e is None:
            raise SourceError(f"no such file: {path}")
        raw = HttpRangeFile(self._url(path), e.size, self._headers, self._session, max_fetch, path)
        return io.BufferedReader(raw, buffer_size=buffer_size)


def open_source(target: str, revision: str | None = None, token: str | None = None) -> Source:
    """A path that exists is a local repository or file; anything else is read as a Hub repo id."""
    if os.path.exists(target):
        return LocalSource(target)
    repo_id, rev = parse_target(target)
    return HubSource(repo_id, revision or rev, token)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
