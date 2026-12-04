"""The report as text (terminal), JSON (machines) or Markdown (issues, PRs).

Everything that came from the scanned repository (evidence, file names, template strings) can hold terminal escapes,
bidi controls or invisible characters. It is passed through `unicode.show()` before it reaches a terminal or a
Markdown page, and fenced in Markdown, so the report cannot be used to attack the person reading it.
"""

from __future__ import annotations

import json
import re
import unicodedata

from . import __version__
from .findings import VERDICTS, Finding, Report, Severity, clip
from .unicode import show

SEVERITY_ORDER = sorted(Severity, reverse=True)


def safe(text: str) -> str:
    """One-line-safe text for terminals: invisible and control characters spelled out, newlines kept."""
    return show(text or "")


def _filtered(report: Report, min_severity: Severity) -> list[Finding]:
    return [f for f in report.sorted_findings() if f.severity >= min_severity]


def _summary_counts(report: Report) -> str:
    c = report.counts()
    return " · ".join(f"{k} {v}" for k, v in c.items())


def _file_summary(report: Report) -> str:
    full = sum(f.how == "full" for f in report.files)
    head = sum(f.how == "header" for f in report.files)
    skipped = len(report.files) - full - head
    return f"{len(report.files)} dosya: {full} tamamen okundu, {head} yalnızca başlığı okundu, {skipped} okunmadı"


def to_text(report: Report, min_severity: Severity = Severity.INFO, evidence_chars: int = 400,
            list_files: bool = False) -> str:
    lines = [f"Tuuf LLM Scanner {__version__}", ""]
    lines.append(f"Hedef:    {safe(report.target)} ({report.source})")
    if report.commit:
        lines.append(f"Commit:   {report.commit}" + (f" (istenen: {safe(report.revision)})" if report.revision else ""))
    lines.append(f"Sonuç:    {VERDICTS[report.verdict]}  (çıkış kodu {report.exit_code})")
    lines.append(f"Bulgular: {_summary_counts(report)}")
    lines.append(f"ML:       {report.ml_model or 'yok (yalnızca desenler)'}")
    for w in report.warnings:
        lines.append(f"UYARI:    {safe(w)}")
    for e in report.errors:
        lines.append(f"HATA:     {safe(e)}")
    shown = _filtered(report, min_severity)
    hidden_n = len(report.findings) - len(shown)
    lines.append("")
    if not shown:
        lines.append("Gösterilecek bulgu yok." + (f" ({hidden_n} bulgu --min-severity altında)" if hidden_n else ""))
    for f in shown:
        lines.append(f"[{f.severity.tr}] {f.module} {f.rule}: {safe(f.title)}")
        where = safe(f.file) + (f" · {safe(f.location)}" if f.location else "")
        lines.append(f"    yer:   {where}")
        if f.detail:
            lines.append(f"    neden: {safe(clip(f.detail, 800))}")
        if f.evidence:
            lines.append(f"    kanıt: {safe(clip(f.evidence, evidence_chars))}")
        if f.score is not None:
            lines.append(f"    skor:  {f.score:.3f}")
        lines.append("")
    if hidden_n and shown:
        lines.append(f"({hidden_n} bulgu --min-severity altında olduğu için gösterilmedi)")
    lines.append(_file_summary(report))
    if list_files:
        for r in report.files:
            lines.append(f"    {r.how:7} {r.size:>14,}  {safe(r.path)}" + (f"  sha256={r.sha256}" if r.sha256 else "")
                         + (f"  ({safe(r.note)})" if r.note else ""))
    if report.notes:
        lines.append("Notlar:")
        lines.extend(f"  - {safe(n)}" for n in report.notes)
    lines.append("")
    lines.append("Bu araç hiçbir zaman \"temiz\" demez: bulunamaması, bilinen yöntemlerle bulunamadığı anlamına gelir.")
    return "\n".join(lines) + "\n"


_INVISIBLE = re.compile("[\x7f-\x9f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff"
                        "\U000e0000-\U000e01ef]")


def _escape_json(ch: str) -> str:
    o = ord(ch)
    if o > 0xFFFF:
        o -= 0x10000
        return f"\\u{0xD800 + (o >> 10):04x}\\u{0xDC00 + (o & 0x3FF):04x}"
    return f"\\u{o:04x}"


def to_json(report: Report) -> str:
    text = json.dumps(report.to_dict(), ensure_ascii=False, indent=2)
    # Invisible characters stay in the data but as escapes, so printing the JSON shows them instead of hiding them.
    text = _INVISIBLE.sub(lambda m: _escape_json(m.group(0)), text)
    return "".join(_escape_json(c) if unicodedata.category(c) == "Cf" else c for c in text) + "\n"


def _md_inline(text: str) -> str:
    t = safe(text).replace("\n", " ")
    return t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|")


def _fence(text: str) -> str:
    runs = [len(m.group(0)) for m in re.finditer(r"`+", text)]
    ticks = "`" * max(3, max(runs, default=0) + 1)
    return f"{ticks}text\n{text}\n{ticks}"


def to_markdown(report: Report, min_severity: Severity = Severity.INFO, evidence_chars: int = 1500) -> str:
    out = [f"# Tuuf LLM Scanner raporu: `{_md_inline(report.target)}`", ""]
    out.append("| | |")
    out.append("|---|---|")
    out.append(f"| Sonuç | **{VERDICTS[report.verdict]}** (çıkış kodu {report.exit_code}) |")
    if report.commit:
        out.append(f"| Commit | `{report.commit}` |")
    out.append(f"| Bulgular | {_summary_counts(report)} |")
    out.append(f"| ML | {_md_inline(report.ml_model or 'yok (yalnızca desenler)')} |")
    out.append(f"| Dosyalar | {_file_summary(report)} |")
    out.append(f"| Sürüm | tuuf-llm-scanner {__version__} |")
    out.append("")
    for w in report.warnings:
        out.append(f"> **Uyarı:** {_md_inline(w)}")
    for e in report.errors:
        out.append(f"> **Hata:** {_md_inline(e)}")
    if report.warnings or report.errors:
        out.append("")
    out.append("## Bulgular")
    out.append("")
    shown = _filtered(report, min_severity)
    if not shown:
        out.append("Gösterilecek bulgu yok.")
    for f in shown:
        out.append(f"### {f.severity.tr} · {f.module} `{f.rule}`: {_md_inline(f.title)}")
        out.append("")
        out.append(f"- **Yer:** `{_md_inline(f.file)}`" + (f" · {_md_inline(f.location)}" if f.location else ""))
        if f.detail:
            out.append(f"- **Neden:** {_md_inline(clip(f.detail, 1000))}")
        if f.score is not None:
            out.append(f"- **Skor:** {f.score:.3f}")
        if f.evidence:
            out.append("")
            out.append(_fence(safe(clip(f.evidence, evidence_chars) if len(f.evidence) > evidence_chars else f.evidence)))
        out.append("")
    out.append("## Dosyalar")
    out.append("")
    out.append("| Dosya | Boyut | Okuma | sha256 | Not |")
    out.append("|---|---:|---|---|---|")
    for r in report.files:
        out.append(f"| `{_md_inline(r.path)}` | {r.size:,} | {r.how} | {('`' + r.sha256[:16] + '…`') if r.sha256 else ''} "
                   f"| {_md_inline(r.note)} |")
    if report.notes:
        out.append("")
        out.append("## Notlar")
        out.append("")
        out.extend(f"- {_md_inline(n)}" for n in report.notes)
    out.append("")
    out.append("_Bu araç hiçbir zaman \"temiz\" demez: bulunamaması, bilinen yöntemlerle bulunamadığı anlamına gelir._")
    return "\n".join(out) + "\n"
