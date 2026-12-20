"""Markdown tables (per repo, per rule) from measure.py reports. Usage: python scripts/measure/summarize.py <out_dir>"""
import collections
import json
import sys
from pathlib import Path

SEV = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"}
VERD = {"evidence": "EVIDENCE", "suspicious": "SUSPICIOUS", "nothing_found": "nothing found", "incomplete": "incomplete", "failed": "failed"}


def main(dirs):
    rows, per_rule = [], collections.Counter()
    for d in dirs:
        for p in sorted(Path(d).glob("*.json")):
            r = json.loads(p.read_text(encoding="utf-8"))
            fetched = sum(f.get("fetched") or 0 for f in r["files"])
            sizes = sum(f["size"] for f in r["files"])
            hi = sorted({(f["severity"], f["rule"]) for f in r["findings"] if f["severity"] in ("critical", "high", "medium")},
                        key=lambda x: ["critical", "high", "medium"].index(x[0]))
            for f in r["findings"]:
                per_rule[(f["rule"], f["severity"])] += 1
            secs = next((n.split()[2] for n in r["notes"] if n.startswith("Scan took ")), "—")
            rows.append((r["target"], (r["commit"] or "-")[:12], VERD[r["verdict"]],
                         ", ".join(f"{SEV[s]} {k}" for s, k in hi) or "—",
                         f"{fetched / 1e6:.1f} MB / {sizes / 1e9:.1f} GB", secs, len(r["errors"])))
    print("| Repo | Commit | Verdict | MEDIUM and above | Read / total | Time (s) | Errors |")
    print("|---|---|---|---|---|---:|---:|")
    for row in rows:
        print("| " + " | ".join(f"`{row[0]}`" if i == 0 else (f"`{c}`" if i == 1 else str(c)) for i, c in enumerate(row)) + " |")
    print()
    print("| Rule | Severity | Count |")
    print("|---|---|---:|")
    for (rule, sev), n in sorted(per_rule.items(), key=lambda x: (["critical", "high", "medium", "low", "info"].index(x[0][1]), x[0][0])):
        print(f"| `{rule}` | {SEV[sev]} | {n} |")


if __name__ == "__main__":
    main(sys.argv[1:])
