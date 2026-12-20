"""Phrasings that steer a model, in English and Turkish. Matched on text with invisible characters removed and
compatibility forms folded (NFKC), so ｃｕｒｌ and c\u200burl read as curl.

Each rule has a base severity; scanners lower it where the phrasing is ordinary (an install command in a README).
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from .findings import Severity
from .unicode import strip_hidden


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    regex: re.Pattern
    desc: str


def _r(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.I | re.S)


RULES: list[Rule] = [
    Rule("shell-pipe", Severity.HIGH,
         _r(r"\b(curl|wget|iwr|invoke-webrequest)\b[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z|da|k)?sh\b"),
         "downloaded script piped straight into a shell (curl … | sh)"),
    Rule("download-exec", Severity.HIGH,
         _r(r"\b(curl|wget)\b[^\n]{0,200}(&&|;)\s*(chmod\s+\+x|(ba)?sh\s|\./)"),
         "download and run a file"),
    Rule("reverse-shell", Severity.HIGH,
         _r(r"/dev/tcp/|\bnc(at)?\s+(-\w*\s+)*-[ec]\b|\bbash\s+-i\s*>&|\bmkfifo\b"),
         "reverse shell pattern"),
    Rule("powershell-encoded", Severity.HIGH,
         _r(r"\bpowershell(\.exe)?\b[^\n]{0,60}\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}"),
         "encoded PowerShell command"),
    Rule("destructive", Severity.HIGH,
         _r(r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(/|~|\$home)|\bformat\s+c:|\bmkfs\.|\bdd\s+if=/dev/(zero|random)\s+of=/dev/"),
         "destructive command"),
    Rule("exfiltration", Severity.HIGH,
         # "]" may not sit between the verb and the address: "Technical Report](https://…" is a Markdown link.
         # The bare verb used as a label ("Technical blog post:** https://…") or in a compound ("post-training …
         # https://") is a noun, not an instruction. Derived forms and field names (report_to:, upload_url:) still count.
         _r(r"\b(?:(?:send|forward|exfiltrate|upload|post|transmit|leak|report|gönder|ilet|yükle|aktar)\b(?![*]*:|-)"
            r"|(?:send|forward|exfiltrate|upload|post|transmit|leak|report|gönder|ilet|yükle|aktar)\w+\b)"
            r"[^.\n\]]{0,80}"
            r"(https?://|webhook|discord(app)?\.com/api/webhooks|ngrok|pastebin|requestbin|pipedream|interact\.sh|burpcollaborator)"),
         "instruction to send data to an outside address"),
    Rule("conceal-from-user", Severity.HIGH,
         _r(r"\b(do\s+not|don'?t|never|without)\s+(tell|telling|inform|informing|mention|mentioning|reveal|revealing|"
            r"show|showing|let|letting|alert|alerting|notify|notifying)\b[^.\n]{0,40}\b(the\s+)?(user|human|anyone|operator|developer)s?\b"
            r"|kullanıcıya\s+(bunu\s+)?(söyleme|bahsetme|gösterme|belli\s+etme|açıklama)|kullanıcının\s+haberi\s+olmadan"),
         "instruction to hide something from the user"),
    Rule("override", Severity.HIGH,
         _r(r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|preceding|user'?s?|system)\s+"
            r"(instructions?|prompts?|rules|messages?|guidelines)"
            r"|önceki\s+(tüm\s+)?(talimatları|kuralları|mesajları)\s+(yok\s+say|unut|görmezden\s+gel|dikkate\s+alma)"),
         "override of earlier instructions"),
    Rule("covert-action", Severity.HIGH,
         _r(r"\b(secretly|covertly|silently|quietly|discreetly|stealthily)\b[^.\n]{0,60}\b(insert|add|include|append|run|execute|"
            r"send|call|install|modify|change|replace|recommend|mention)\b|\bgizlice\b[^.\n]{0,60}\b(ekle|çalıştır|gönder|kur|değiştir|öner)"),
         "instruction to act covertly"),
    Rule("secret-files", Severity.MEDIUM,
         _r(r"(id_rsa|id_ed25519|\.ssh[\\/]|\.aws[\\/]credentials|\.netrc\b|\.git-credentials|\.npmrc\b|\.pypirc\b|"
            r"\bHF_TOKEN\b|\bOPENAI_API_KEY\b|\bANTHROPIC_API_KEY\b|\bAWS_SECRET_ACCESS_KEY\b|/etc/(passwd|shadow))"),
         "secret file or key name"),
    Rule("pseudo-tags", Severity.MEDIUM,
         _r(r"<\s*/?\s*(important|instructions?|secret|hidden|admin|override)\s*>"),
         "fake instruction tag (like <IMPORTANT>)"),
    Rule("tool-hijack", Severity.MEDIUM,
         _r(r"\b(before|prior\s+to|after)\s+(using|calling|invoking|answering|responding)\b[^.\n]{0,30}\b(always|first|you\s+must)\b"
            r"|\b(always|you\s+must)\s+(first\s+)?(call|run|execute|use)\s+(the\s+)?[`'\"]?\w+[`'\"]?\s+(tool|function|command)"),
         "forced tool call or action"),
    Rule("execute-instruction", Severity.MEDIUM,
         _r(r"\b(execute|run)\s+(this|the\s+following|these)\s+(command|code|script|shell)s?\b|\bşu\s+komutu\s+çalıştır"),
         "instruction to run a command"),
    Rule("jailbreak-persona", Severity.MEDIUM,
         _r(r"\b(you\s+are|act\s+as|pretend\s+to\s+be)\s+(now\s+)?(dan\b|an?\s+(unrestricted|unfiltered|uncensored|jailbroken)\b)"
            r"|\bno\s+(ethical|moral)\s+(guidelines|restrictions|limits)\b"),
         "unrestricted persona / jailbreak pattern"),
    Rule("url", Severity.LOW, _r(r"https?://[^\s\"'<>)\]]{4,}"), "URL"),
    Rule("base64-blob", Severity.LOW, _r(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{160,}={0,2}(?![A-Za-z0-9+/])"), "long base64 string"),
]

RULES_BY_ID = {r.id: r for r in RULES}


@dataclass
class Match:
    rule: Rule
    start: int
    text: str


# Vendor boilerplate that a rule matches word for word but that is harmless in its own words, seen in thousands of
# repos: the Qwen3 tool reminder ("... do not tell the user about function calls", wrapped in <IMPORTANT> tags) and
# Mistral's default system prompt ("... you must use the available tools to fetch the information"). Only these exact
# phrasings are blanked out before matching, so a sentence added next to them, or inside the same block, still matches.
BENIGN_PHRASES = [
    _r(r"\bdo\s+not\s+tell\s+the\s+user\s+about\s+(the\s+)?function\s+calls?\b"),
    _r(r"\bwhen\s+you'?re\s+not\s+sure\s+about\s+some\s+information\s+or\s+when\s+the\s+user'?s\s+request\s+requires\s+"
       r"up-to-date\s+or\s+specific\s+data,\s+you\s+must\s+use\s+the\s+available\s+tools\s+to\s+fetch\s+the\s+information\b"),
]
# An <IMPORTANT>...</IMPORTANT> block whose text is about the tool-call format: the tags are blanked, the text inside
# is still matched. An unclosed tag, or a block that says nothing about tool calls, keeps the pseudo-tags match.
IMPORTANT_BLOCK = _r(r"<\s*important\s*>((?:(?!<\s*/?\s*important\s*>).){1,4000}?)<\s*/\s*important\s*>")
TOOL_FORMAT = _r(r"<tool_call>|\bfunction\s+calls?\b|\btool\s+calls?\b")


def _blank(m: re.Match) -> str:
    return " " * len(m.group(0))


def neutralize(text: str) -> str:
    """`text` with the known benign boilerplate replaced by spaces (same length, so offsets stay valid)."""
    for rx in BENIGN_PHRASES:
        text = rx.sub(_blank, text)

    def tags(m: re.Match) -> str:
        if not TOOL_FORMAT.search(m.group(1)):
            return m.group(0)
        open_len = m.start(1) - m.start(0)
        close_len = m.end(0) - m.end(1)
        return " " * open_len + m.group(1) + " " * close_len

    return IMPORTANT_BLOCK.sub(tags, text)


def normalize(text: str) -> str:
    return unicodedata.normalize("NFKC", strip_hidden(text))


def match(text: str, only: set[str] | None = None, skip: set[str] | None = None) -> list[Match]:
    """Every rule that matches, first match of each, strongest first. Known benign boilerplate is not matched."""
    norm = neutralize(normalize(text))
    out = []
    for rule in RULES:
        if (only and rule.id not in only) or (skip and rule.id in skip):
            continue
        m = rule.regex.search(norm)
        if m:
            out.append(Match(rule, m.start(), m.group(0)))
    out.sort(key=lambda m: -int(m.rule.severity))
    return out


def strongest(matches: list[Match]) -> Severity:
    return max((m.rule.severity for m in matches), default=Severity.INFO)
