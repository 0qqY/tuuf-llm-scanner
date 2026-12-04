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

SEVERITY_NAMES = {"bilgi": Severity.INFO, "info": Severity.INFO, "dusuk": Severity.LOW, "düşük": Severity.LOW,
                  "low": Severity.LOW, "orta": Severity.MEDIUM, "medium": Severity.MEDIUM, "yuksek": Severity.HIGH,
                  "yüksek": Severity.HIGH, "high": Severity.HIGH, "kritik": Severity.CRITICAL, "critical": Severity.CRITICAL}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tuuf-scan",
        description="Bir Hugging Face model reposunun (ya da yerel klasörün veya GGUF dosyasının) sohbet bağlamına "
                    "gizlice soktuğu içeriği ve yüklenirken kod çalıştırma risklerini, modeli indirmeden tarar.",
        epilog="Çıkış kodları: 0 bilinen yöntemlerle bir şey bulunamadı, 1 şüpheli, 2 kanıt bulundu, "
               "3 tarama yapılamadı ya da tamamlanamadı.")
    p.add_argument("target", help="org/model, org/model@rev, huggingface.co URL'si, yerel klasör ya da .gguf dosyası")
    p.add_argument("--revision", help="dal, etiket ya da commit (Hub için)")
    p.add_argument("--format", choices=("text", "json", "md"), default="text", help="rapor biçimi (varsayılan text)")
    p.add_argument("--output", "-o", help="raporu bu dosyaya yaz (varsayılan: standart çıktı)")
    p.add_argument("--ml", default="auto",
                   help="auto (B30, yüklenemezse desenlerle devam), off, ya da bir model klasörü / Hub repo kimliği")
    p.add_argument("--threshold", type=float, help="sınıflandırıcı eşiği (B30 için varsayılan 0.3)")
    p.add_argument("--ml-fp32", action="store_true", help="B30'un fp32 ONNX'ini kullan (varsayılan: q8, yarı boyut)")
    p.add_argument("--timeout", type=float, default=30.0, help="şablon başına render süresi sınırı, saniye")
    p.add_argument("--max-gguf", type=int, default=0, help="en fazla bu kadar GGUF dosyası oku (0 = hepsi)")
    p.add_argument("--min-severity", default="bilgi", choices=sorted(SEVERITY_NAMES),
                   help="text/md raporunda gösterilecek en düşük önem (sonucu ve çıkış kodunu etkilemez)")
    p.add_argument("--files", action="store_true", help="text raporunda dosya listesini ve hash'leri göster")
    p.add_argument("--quiet", "-q", action="store_true", help="ilerleme satırlarını gösterme")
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
        print(f"tuuf-scan {__version__}: {args.target} taranıyor…", file=sys.stderr, flush=True)
    try:
        report = scan(args.target, args.revision, opts)
    except KeyboardInterrupt:
        print("durduruldu", file=sys.stderr)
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
            print(f"rapor yazıldı: {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(out)
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
