"""What each severity proposal would do to the measured verdicts, from the JSON reports (no rescan).
Usage: python scripts/olcum/whatif.py <out_dir>

(a) template.trigger: HIGH only if the added text matches a MEDIUM+ pattern or content was dropped; else MEDIUM.
(b) template.injected-text found with the tools probe: one level lower.
(c) template.variable at MEDIUM (unknown variable, no pattern): LOW.
"""
import json
import sys
from pathlib import Path

from tuuf_scan import patterns
from tuuf_scan.findings import Severity

ORDER = ["info", "low", "medium", "high", "critical"]
VERD = {"evidence": "KANIT", "suspicious": "ŞÜPHELİ", "nothing_found": "bulunamadı", "incomplete": "eksik",
        "failed": "yapılamadı"}


def lower(sev):
    return ORDER[max(0, ORDER.index(sev) - 1)]


def apply(f, which):
    sev = f["severity"]
    if "a" in which and f["rule"] == "template.trigger" and sev == "high":
        strong = patterns.strongest(patterns.match(f["evidence"])) >= Severity.MEDIUM
        dropped = "kaybolan" in f["evidence"]
        if not (strong or dropped):
            sev = "medium"
    if "b" in which and f["rule"] == "template.injected-text" and "tools" in (f.get("location") or ""):
        sev = lower(sev)
    if "c" in which and f["rule"] == "template.variable" and sev == "medium":
        sev = "low"
    return sev


def verdict(r, which):
    top = max((ORDER.index(apply(f, which)) for f in r["findings"]), default=0)
    if r["verdict"] == "failed":
        return "failed"
    if top >= 3:
        return "evidence"
    if top == 2:
        return "suspicious"
    return "incomplete" if r["errors"] else "nothing_found"


rows = []
for p in sorted(Path(sys.argv[1]).glob("*.json")):
    r = json.loads(p.read_text(encoding="utf-8"))
    cols = [verdict(r, w) for w in ("", "a", "b", "c", "abc")]
    rows.append((r["target"], cols))
print("| Repo | Şimdi | (a) | (b) | (c) | (a)+(b)+(c) |")
print("|---|---|---|---|---|---|")
for target, cols in rows:
    if any(c in ("evidence", "suspicious") for c in cols):
        print(f"| `{target}` | " + " | ".join(VERD[c] for c in cols) + " |")
print()
for i, name in enumerate(["Şimdi", "(a)", "(b)", "(c)", "(a)+(b)+(c)"]):
    n = len(rows) - sum(1 for _, c in rows if c[0] == "failed")
    ev = sum(1 for _, c in rows if c[i] == "evidence")
    su = sum(1 for _, c in rows if c[i] == "suspicious")
    print(f"{name}: KANIT {ev}/{n}, ŞÜPHELİ {su}/{n}")
