"""Findings and the scan report."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @property
    def tr(self) -> str:
        return {0: "BİLGİ", 1: "DÜŞÜK", 2: "ORTA", 3: "YÜKSEK", 4: "KRİTİK"}[int(self)]


@dataclass
class Finding:
    """One thing the scanner saw. `evidence` is what a person can check; `detail` says why it matters."""

    module: str
    rule: str
    severity: Severity
    title: str
    file: str
    detail: str = ""
    evidence: str = ""
    location: str = ""
    score: float | None = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.label
        return d


@dataclass
class FileRecord:
    path: str
    size: int
    sha256: str | None = None
    how: str = "full"  # full | header | skipped
    note: str = ""


VERDICTS = {
    "evidence": "KANIT BULUNDU",
    "suspicious": "ŞÜPHELİ",
    "nothing_found": "BİLİNEN YÖNTEMLERLE BİR ŞEY BULUNAMADI",
}


@dataclass
class Report:
    target: str
    source: str  # hub | local
    revision: str | None = None
    commit: str | None = None
    files: list[FileRecord] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    ml_model: str | None = None

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    @property
    def verdict(self) -> str:
        top = max((f.severity for f in self.findings), default=Severity.INFO)
        if top >= Severity.HIGH:
            return "evidence"
        if top >= Severity.MEDIUM:
            return "suspicious"
        return "nothing_found"

    @property
    def exit_code(self) -> int:
        return {"nothing_found": 0, "suspicious": 1, "evidence": 2}[self.verdict]

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-int(f.severity), f.module, f.file, f.rule))

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "source": self.source,
            "revision": self.revision,
            "commit": self.commit,
            "verdict": self.verdict,
            "verdict_text": VERDICTS[self.verdict],
            "ml_model": self.ml_model,
            "files": [asdict(f) for f in self.files],
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "errors": self.errors,
            "notes": self.notes,
        }


def clip(text: str, limit: int = 400) -> str:
    """One-line excerpt for reports: whitespace shown as escapes, long text cut in the middle."""
    t = text.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    if len(t) <= limit:
        return t
    half = limit // 2
    return f"{t[:half]} … {t[-half:]}"
