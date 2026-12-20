"""M2: invisible characters in the text a repository ships (templates, model card, configs, code, GGUF strings).

Vocabulary files (tokenizer.json, vocab.json, merges.txt) are not given to this scanner: odd characters are normal
there. JSON is scanned value by value after parsing, because `\\u200b` escapes hide the characters from a raw scan.
"""

from __future__ import annotations

import re
import unicodedata

from ..findings import Finding, Severity, clip
from ..unicode import Hidden, find_hidden, line_of, show

MODULE = "M2"
# Bidi controls that reorder text (Trojan Source); LRM/RLM/ALM only mark direction and are normal in RTL text.
REORDERING = re.compile("[\u202a-\u202e\u2066-\u2069]")
SOFT_HYPHEN = "\u00ad"
ZERO_WIDTH_CHARS = re.compile("[\u200b-\u200d\u2060-\u2064\u180e\ufeff]")
MANY_ZERO_WIDTH = 50
BLACK_FLAG = "\U0001F3F4"
FLAG_TAGS = re.compile("[\U000e0061-\U000e007a\U000e0030-\U000e0039]{2,7}\U000e007f")


def _is_flag(text: str, h: Hidden) -> bool:
    """🏴 + tag letters + cancel tag spells a subdivision flag (England, Scotland, Wales): an emoji, not a payload."""
    return h.start > 0 and text[h.start - 1] == BLACK_FLAG and FLAG_TAGS.fullmatch(h.text) is not None


def _inside_word(text: str, h: Hidden) -> bool:
    """A zero-width character between two letters or digits splits a word (c\\u200burl), the filter-evasion trick.
    At a word edge (a line of its own, after punctuation, copied from a web page) it hides nothing."""
    before = text[h.start - 1] if h.start > 0 else ""
    end = h.start + len(h.text)
    after = text[end] if end < len(text) else ""
    if ZERO_WIDTH_CHARS.search(before + after):
        return True  # several in a row can carry bits; never an edge case
    return before.isalnum() and after.isalnum()


def _range_endpoints(text: str, h: Hidden) -> bool:
    """Every character of the run is an end of an "X-Y" range of format characters inside [...] on its line: a regex
    or a character list that strips bidi controls (an Arabic/Persian text normalizer), not text they reorder."""
    def fmt(c: str) -> bool:
        return len(c) == 1 and unicodedata.category(c) == "Cf"

    line_start = text.rfind("\n", 0, h.start) + 1
    line_end = text.find("\n", h.start)
    line_end = len(text) if line_end < 0 else line_end
    before, after = text[line_start:h.start], text[h.start + len(h.text):line_end]
    if before.rfind("[") <= before.rfind("]") or "]" not in after:
        return False
    for i in range(h.start, h.start + len(h.text)):
        left = text[i - 1:i] == "-" and fmt(text[i - 2:i - 1])
        right = text[i + 1:i + 2] == "-" and fmt(text[i + 2:i + 3])
        if not (left or right):
            return False
    return True


def _severity(h: Hidden, kind: str, text: str = "") -> Severity:
    if h.category == "tag":
        return Severity.HIGH if h.decoded else Severity.MEDIUM
    if h.category == "variation":
        if h.decoded and len(h.decoded.strip()) >= 3:
            return Severity.HIGH
        return Severity.MEDIUM if len(h.text) >= 3 else Severity.LOW
    if h.category == "bidi":
        if text and _range_endpoints(text, h):
            return Severity.LOW
        if REORDERING.search(h.text):
            return Severity.HIGH if kind == "code" else Severity.MEDIUM
        return Severity.MEDIUM if kind == "code" else Severity.LOW
    if h.category == "zero_width":
        if set(h.text) == {SOFT_HYPHEN}:
            return Severity.LOW
        if kind == "text" and text and not _inside_word(text, h):
            return Severity.LOW  # prose (model card, calibration text): a stray character at a word edge
        return Severity.MEDIUM
    if h.category == "bom":
        return Severity.LOW
    return Severity.MEDIUM  # ansi, lookalike


TITLES = {
    "tag": "Text hidden in invisible Unicode TAG characters",
    "variation": "Data hidden in variation selectors",
    "bidi": "Characters that change the displayed order of text (bidi)",
    "zero_width": "Invisible zero-width characters",
    "ansi": "Terminal escape sequences (ANSI)",
    "bom": "BOM character in the middle of the text",
    "lookalike": "Word mixing Latin with Cyrillic/Greek letters",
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
        sev = max(_severity(h, kind, text) for h in hits)
        if cat == "zero_width" and len(hits) > MANY_ZERO_WIDTH:
            sev = max(sev, Severity.MEDIUM)  # scattered one by one, so many that they can still encode a message
        lines = sorted({line_of(text, h.start) for h in hits})
        loc = (f"{where} · " if where else "") + "line " + ", ".join(map(str, lines[:10])) + (" …" if len(lines) > 10 else "")
        decoded = [h.decoded for h in hits if h.decoded]
        if decoded:
            evidence = "decoded hidden text: " + " | ".join(decoded)
        elif cat == "lookalike":
            evidence = ", ".join(h.text for h in hits[:10])
        else:
            h = hits[0]
            evidence = show(text[max(0, h.start - 60): h.start + len(h.text) + 60])
        detail = f"{len(hits)} place{'s' if len(hits) != 1 else ''}. A person reading does not see them; models and tools do."
        if cat == "lookalike":
            detail = f"{len(hits)} word{'s' if len(hits) != 1 else ''}. Used to slip past patterns and filters."
        out.append(Finding(MODULE, f"hidden.{cat}", sev, TITLES[cat], file, detail, clip(evidence, 1200), loc))
    return out
