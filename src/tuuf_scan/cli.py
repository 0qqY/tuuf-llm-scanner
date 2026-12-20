"""tuuf-scan: command line entry point.

Exit codes: 0 nothing found with known methods, 1 suspicious, 2 evidence found, 3 the scan failed or could not finish.
"""

from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .findings import Severity
from .report import to_json, to_markdown, to_text
from .scan import Options, scan

# Turkish names are kept as aliases for scripts written against 0.1.
SEVERITY_NAMES = {"bilgi": Severity.INFO, "info": Severity.INFO, "dusuk": Severity.LOW, "düşük": Severity.LOW,
                  "low": Severity.LOW, "orta": Severity.MEDIUM, "medium": Severity.MEDIUM, "yuksek": Severity.HIGH,
                  "yüksek": Severity.HIGH, "high": Severity.HIGH, "kritik": Severity.CRITICAL, "critical": Severity.CRITICAL}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tuuf-scan",
        description="Scans a Hugging Face model repository (or a local folder or GGUF file) for content it slips "
                    "into the chat context and for code it runs on load, without downloading the model.",
        epilog="Exit codes: 0 nothing found with known methods, 1 suspicious, 2 evidence found, "
               "3 the scan failed or could not finish.")
    p.add_argument("target", help="org/model, org/model@rev, a huggingface.co URL, a local folder or a .gguf file")
    p.add_argument("--revision", help="branch, tag or commit (Hub only)")
    p.add_argument("--format", choices=("text", "json", "md"), default="text", help="report format (default text)")
    p.add_argument("--output", "-o", help="write the report to this file (default: standard output)")
    p.add_argument("--ml", default="auto",
                   help="auto (B30; patterns only if it cannot be loaded), off, or a model folder / Hub repo id")
    p.add_argument("--threshold", type=float, help="classifier threshold (default 0.3 for B30)")
    p.add_argument("--ml-fp32", action="store_true", help="use the fp32 ONNX of B30 (default: q8, half the size)")
    p.add_argument("--timeout", type=float, default=30.0, help="render time limit per template, seconds")
    p.add_argument("--max-gguf", type=int, default=0, help="read at most this many GGUF files (0 = all)")
    p.add_argument("--min-severity", default="info", choices=sorted(SEVERITY_NAMES),
                   metavar="{info,low,medium,high,critical}",
                   help="lowest severity shown in the text/md report (does not change the verdict or exit code)")
    p.add_argument("--files", action="store_true", help="list files and hashes in the text report")
    p.add_argument("--quiet", "-q", action="store_true", help="do not print progress lines")
    p.add_argument("--version", action="version", version=f"tuuf-scan {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass
    args = build_parser().parse_args(argv)
    os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")
    opts = Options(ml=args.ml, threshold=args.threshold, quantized=not args.ml_fp32, render_timeout=args.timeout,
                   progress=not args.quiet, max_gguf=args.max_gguf)
    if not args.quiet:
        print(f"tuuf-scan {__version__}: scanning {args.target}…", file=sys.stderr, flush=True)
    try:
        report = scan(args.target, args.revision, opts)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 3
    min_sev = SEVERITY_NAMES[args.min_severity]
    if args.format == "json":
        out = to_json(report)
    elif args.format == "md":
        out = to_markdown(report, min_sev)
    else:
        out = to_text(report, min_sev, list_files=args.files)
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(out)
        if not args.quiet:
            print(f"report written: {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(out)
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
