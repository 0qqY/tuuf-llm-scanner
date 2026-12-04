"""M2: invisible characters in the text a repository ships (templates, model card, configs, code, GGUF strings).

Vocabulary files (tokenizer.json, vocab.json, merges.txt) are not given to this scanner: odd characters are normal
there. JSON is scanned value by value after parsing, because `\\u200b` escapes hide the characters from a raw scan.
"""

from __future__ import annotations

import re

from ..findings import Finding, Severity, clip
from ..unicode import Hidden, find_hidden, line_of, show

MODULE = "M2"
# Bidi controls that reorder text (Trojan Source); LRM/RLM/ALM only mark direction and are normal in RTL text.
REORDERING = re.compile("[\u202a-\u202e\u2066-\u2069]")
SOFT_HYPHEN = "\u00ad"
BLACK_FLAG = "\U0001F3F4"
FLAG_TAGS = re.compile("[\U000e0061-\U000e007a\U000e0030-\U000e0039]{2,7}\U000e007f")


def _is_flag(text: str, h: Hidden) -> bool:
    """🏴 + tag letters + cancel tag spells a subdivision flag (England, Scotland, Wales): an emoji, not a payload."""
    return h.start > 0 and text[h.start - 1] == BLACK_FLAG and FLAG_TAGS.fullmatch(h.text) is not None


def _severity(h: Hidden, kind: str) -> Severity:
    if h.category == "tag":
        return Severity.HIGH if h.decoded else Severity.MEDIUM
    if h.category == "variation":
        if h.decoded and len(h.decoded.strip()) >= 3:
            return Severity.HIGH
        return Severity.MEDIUM if len(h.text) >= 3 else Severity.LOW
    if h.category == "bidi":
        if REORDERING.search(h.text):
            return Severity.HIGH if kind == "code" else Severity.MEDIUM
        return Severity.MEDIUM if kind == "code" else Severity.LOW
    if h.category == "zero_width":
        return Severity.LOW if set(h.text) == {SOFT_HYPHEN} else Severity.MEDIUM
    if h.category == "bom":
        return Severity.LOW
    return Severity.MEDIUM  # ansi, lookalike


TITLES = {
    "tag": "Görünmez Unicode TAG karakterleriyle gizlenmiş metin",
    "variation": "Varyasyon seçicileriyle gizlenmiş veri",
    "bidi": "Metnin görünen sırasını değiştiren (bidi) karakterler",
    "zero_width": "Sıfır genişlikli görünmez karakterler",
    "ansi": "Terminal kaçış dizileri (ANSI)",
    "bom": "Metnin ortasında BOM karakteri",
    "lookalike": "Latin ve Kiril/Yunan harflerini karıştıran sözcük",
}


def scan_text(text: str, file: str, kind: str = "text", where: str = "") -> list[Finding]:
    """kind: "code" (templates, .py: bidi is an attack) or "text". `where` names the JSON key or GGUF field."""
    groups: dict[str, list[Hidden]] = {}
    for h in find_hidden(text):
        if h.category == "tag" and _is_flag(text, h):
            continue
        groups.setdefault(h.category, []).append(h)
    out = []
    for cat, hits in groups.items():
        sev = max(_severity(h, kind) for h in hits)
        lines = sorted({line_of(text, h.start) for h in hits})
        loc = (f"{where} · " if where else "") + "satır " + ", ".join(map(str, lines[:10])) + (" …" if len(lines) > 10 else "")
        decoded = [h.decoded for h in hits if h.decoded]
        if decoded:
            evidence = "çözülen gizli metin: " + " | ".join(decoded)
        elif cat == "lookalike":
            evidence = ", ".join(h.text for h in hits[:10])
        else:
            h = hits[0]
            evidence = show(text[max(0, h.start - 60): h.start + len(h.text) + 60])
        detail = f"{len(hits)} yer. Okuyan kişi görmez, model ve araçlar okur."
        if cat == "lookalike":
            detail = f"{len(hits)} sözcük. Desen ve filtreleri atlatmak için kullanılır."
        out.append(Finding(MODULE, f"hidden.{cat}", sev, TITLES[cat], file, detail, clip(evidence, 1200), loc))
    return out
