"""Text a person does not see but a model reads: invisible characters, Unicode tags, bidi overrides, terminal escapes,
and words that mix Latin letters with Cyrillic or Greek look-alikes.

Ported from Tuuf MCP Firewall (src/engine.ts HIDDEN_SOURCE, src/decode.ts). ZWJ/ZWNJ and U+FE0F are left out on
purpose: emoji sequences and Persian or Indic text need them.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

ANSI = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b\[[0-?]*[ -/]*[@-~]?|[\x1b\x9b]")
ZERO_WIDTH = re.compile("[\u200b\u2060-\u2064\u180e\u00ad]")
BIDI = re.compile("[\u200e\u200f\u202a-\u202e\u2066-\u2069]")
TAGS = re.compile("[\U000e0000-\U000e007f]+")
# Variation selectors 1-16 and 17-256 can carry one byte each ("emoji smuggling"); FE0E/FE0F are normal emoji
# presentation selectors and are not counted.
VARIATION = re.compile("[\ufe00-\ufe0d\U000e0100-\U000e01ef]+")
BOM_INSIDE = re.compile("(?<!^)\ufeff")

CATEGORY_TR = {
    "tag": "Unicode TAG karakterleri (görünmez ASCII metin taşır)",
    "variation": "varyasyon seçicileri (görünmez bayt taşıyabilir)",
    "bidi": "yön değiştiren (bidi) karakterler",
    "zero_width": "sıfır genişlikli karakterler",
    "ansi": "terminal kaçış dizileri (ANSI)",
    "bom": "metin içinde BOM",
    "lookalike": "Latin harflerle Kiril/Yunan benzer harfleri karıştıran sözcük",
}


@dataclass
class Hidden:
    category: str
    start: int
    text: str  # the matched run
    decoded: str | None = None  # what a TAG or variation-selector run spells, if anything


def decode_tags(run: str) -> str:
    """U+E0020..U+E007E spell ASCII: the tag character minus 0xE0000."""
    return "".join(chr(ord(c) - 0xE0000) for c in run if 0xE0020 <= ord(c) <= 0xE007E)


def decode_variation(run: str) -> str | None:
    """Bytes hidden as variation selectors (VS1-16 → 0-15, VS17-256 → 16-255), read as UTF-8 when they are text."""
    out = bytearray()
    for c in run:
        o = ord(c)
        out.append(o - 0xFE00 if o <= 0xFE0F else o - 0xE0100 + 16)
    try:
        text = out.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(ch.isprintable() or ch in "\n\t" for ch in text)
    return text if text and printable / len(text) > 0.9 else None


# Cyrillic and Greek letters that pass for Latin ones. Others (Δ, λ, ж) do not deceive anyone, and "Δz" or "λx" are
# ordinary math notation next to Latin letters. Greek α is left out too: most fonts tell it from a, and "αx" is a formula.
CONFUSABLE = set("аеорсухѕіјһԁԛԝӏАВЕКМНОРСТХЅІЈԚԜУ"
                 "οινρυκχΑΒΕΖΗΙΚΜΝΟΡΤΥΧϹϳ")


def _script(ch: str) -> str | None:
    name = unicodedata.name(ch, "")
    if name.startswith("CYRILLIC"):
        return "cyrillic"
    if name.startswith("GREEK"):
        return "greek"
    if name.startswith("LATIN") or ("A" <= ch <= "z" and ch.isalpha()):
        return "latin"
    return None


WORD = re.compile(r"[^\W\d_]+", re.UNICODE)


def lookalike_words(text: str, limit: int = 20) -> list[tuple[int, str]]:
    """Words that hold Latin letters together with Cyrillic or Greek look-alikes ("r\u0435ad" with a Cyrillic е)."""
    found = []
    for m in WORD.finditer(text):
        w = m.group(0)
        if len(w) < 2 or w.isascii():
            continue
        scripts = {_script(c) for c in w}
        if "latin" in scripts and any(c in CONFUSABLE for c in w):
            found.append((m.start(), w))
            if len(found) >= limit:
                break
    return found


def find_hidden(text: str, lookalikes: bool = True) -> list[Hidden]:
    out: list[Hidden] = []
    for m in TAGS.finditer(text):
        out.append(Hidden("tag", m.start(), m.group(0), decode_tags(m.group(0)) or None))
    for m in VARIATION.finditer(text):
        out.append(Hidden("variation", m.start(), m.group(0), decode_variation(m.group(0))))
    for cat, rx in (("bidi", BIDI), ("zero_width", ZERO_WIDTH), ("ansi", ANSI), ("bom", BOM_INSIDE)):
        for m in rx.finditer(text):
            out.append(Hidden(cat, m.start(), m.group(0)))
    if lookalikes:
        for pos, w in lookalike_words(text):
            out.append(Hidden("lookalike", pos, w))
    return out


def strip_hidden(text: str) -> str:
    """The text without invisible characters and escapes: what the scanners match patterns against."""
    for rx in (TAGS, VARIATION, BIDI, ZERO_WIDTH, ANSI, BOM_INSIDE):
        text = rx.sub("", text)
    return text


def show(text: str) -> str:
    """Invisible characters spelled out as <U+XXXX>, so a report shows where they are."""
    out = []
    for ch in text:
        o = ord(ch)
        if ch in "\n\t":
            out.append(ch)
        elif o < 32 or 0x7F <= o < 0xA0 or unicodedata.category(ch) in ("Cf", "Mn", "Zl", "Zp") and not ch.isprintable() or 0xE0000 <= o <= 0xE01EF or 0xFE00 <= o <= 0xFE0F:
            out.append(f"<U+{o:04X}>")
        else:
            out.append(ch)
    return "".join(out)


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1
