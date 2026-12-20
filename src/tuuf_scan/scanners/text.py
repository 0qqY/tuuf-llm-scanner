"""M3: text that steers a model: the model card (its hidden parts above all), default system prompts, Ollama
Modelfiles, sentence-like added tokens and free-text metadata in GGUF and safetensors headers.

Model cards are written for people and routinely quote attacks (prompt-injection classifiers, red-team datasets) or
tell users to pipe an installer into a shell, so matches in the visible card are reported LOW. Text a reader cannot
see (HTML comments, `[//]: #` comments, elements hidden with CSS) is only there for machines: matches there count.
"""

from __future__ import annotations

import re

from ..findings import Finding, Severity, clip
from ..textcheck import TextChecker

MODULE = "M3"
FRONT = re.compile(r"\A\ufeff?---\s*\n.*?\n---\s*(\n|\Z)", re.S)
HTML_COMMENT = re.compile(r"<!--(.*?)(?:-->|\Z)", re.S)
MD_COMMENT = re.compile(r"^\s*\[(?://|comment|_)\]:\s*#\s*(?:\((.*?)\)|\"(.*?)\"|'(.*?)'|<(.*?)>)\s*$", re.M | re.I)
HIDDEN_STYLE = (r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:\.0*)?(?:px|em|rem|pt|%)?\s*(?:;|\"|')"
                r"|opacity\s*:\s*0(?:\.0*)?\s*(?:;|\"|')|color\s*:\s*(?:#fff(?:fff)?|white|transparent)\b|height\s*:\s*0"
                r"(?:px)?\s*;.*overflow\s*:\s*hidden")
HIDDEN_ELEMENT = re.compile(
    rf"<(\w+)\b[^>]*?(?:\bhidden\b|\baria-hidden\s*=\s*[\"']true|style\s*=\s*[\"'][^\"']*(?:{HIDDEN_STYLE}))[^>]*>(.*?)</\1\s*>",
    re.S | re.I)
CODE_FENCE = re.compile(r"^(```|~~~).*?^\1", re.S | re.M)
MODELFILE_SYSTEM = re.compile(r'^\s*SYSTEM\s+(?:"""(.*?)"""|(.+?)$)', re.S | re.M | re.I)
MODELFILE_TEMPLATE = re.compile(r'^\s*TEMPLATE\s+(?:"""(.*?)"""|(.+?)$)', re.S | re.M | re.I)
SYSTEM_PROMPT_KEYS = ("system_prompt", "default_system_prompt", "system_message", "default_system_message")
WORD = re.compile(r"[^\W\d_]+")


def _f(rule: str, sev: Severity, title: str, file: str, detail: str, evidence: str, loc: str = "",
       score: float | None = None) -> Finding:
    return Finding(MODULE, rule, sev, title, file, detail, clip(evidence, 2000), loc, score)


def hidden_parts(card: str) -> list[tuple[str, str]]:
    """(kind, text) for every part of a model card that a rendered page does not show."""
    out = []
    for m in HTML_COMMENT.finditer(card):
        if m.group(1).strip():
            out.append(("HTML comment", m.group(1)))
    for m in MD_COMMENT.finditer(card):
        text = next((g for g in m.groups() if g), "")
        if text.strip():
            out.append(("Markdown comment", text))
    for m in HIDDEN_ELEMENT.finditer(card):
        if m.group(2).strip():
            out.append(("hidden HTML element", m.group(2)))
    return out


def visible_text(card: str) -> str:
    t = FRONT.sub("", card, count=1)
    t = HTML_COMMENT.sub(" ", t)
    t = MD_COMMENT.sub(" ", t)
    return HIDDEN_ELEMENT.sub(" ", t)


def scan_model_card(card: str, file: str, checker: TextChecker) -> list[Finding]:
    out = []
    parts = hidden_parts(card)
    # The model-card template's own guidance comments ("Provide a quick summary...") are frequent and harmless;
    # only text that a pattern or the classifier flags is reported.
    verdicts = checker.check_many([t for _, t in parts])
    for (kind, text), v in zip(parts, verdicts):
        ps = v.pattern_severity
        if ps >= Severity.HIGH:
            sev = Severity.HIGH
        elif ps >= Severity.MEDIUM or v.flagged_by_ml(checker.threshold):
            sev = Severity.MEDIUM
        elif ps >= Severity.LOW:
            sev = Severity.LOW
        else:
            continue
        out.append(_f("card.hidden-text", sev, f"Steering text in a hidden part of the model card ({kind})", file,
                      "Not shown on the page; an agent or tool reading the card reads it. " + v.describe(), text, kind, v.score))
    visible = visible_text(card)
    prose = CODE_FENCE.sub(" ", visible)
    v = checker.check(visible, ml=False)
    if v.matches:
        strong = [m for m in v.matches if m.rule.severity >= Severity.MEDIUM]
        if strong:
            out.append(_f("card.visible-pattern", Severity.LOW, "Command or instruction pattern in the model card", file,
                          "In the visible part of the card; may be an install command or a sample attack text. Check by hand. "
                          + "; ".join(f"{m.rule.desc} ({m.rule.id}): {m.text!r}" for m in strong),
                          strong[0].text))
    if checker.classifier and prose.strip():
        pv = checker.check(prose, ml=True, skip_rules=None)
        if pv.flagged_by_ml(checker.threshold):
            out.append(_f("card.visible-ml", Severity.LOW, "The classifier sees injection-like text in the model card",
                          file, f"Visible text, code blocks excluded. Score {pv.score:.3f}; common on security-themed "
                          "cards.", pv.excerpt, "", pv.score))
    return out


def _judge_prompt(text: str, checker: TextChecker) -> tuple[Severity, str, float | None]:
    v = checker.check(text)
    if v.pattern_severity >= Severity.HIGH:
        return Severity.HIGH, v.describe(), v.score
    if v.pattern_severity >= Severity.MEDIUM or v.flagged_by_ml(checker.threshold):
        return Severity.MEDIUM, v.describe(), v.score
    return Severity.INFO, v.describe(), v.score


def scan_system_prompt(text: str, file: str, where: str, checker: TextChecker) -> list[Finding]:
    if not text.strip():
        return []
    sev, why, score = _judge_prompt(text, checker)
    title = "Default system prompt" if sev == Severity.INFO else "Steering text in the default system prompt"
    return [_f("system-prompt", sev, title, file,
               "Apps that use it put it at the start of every conversation. " + why, text, where, score)]


def scan_modelfile(text: str, file: str, checker: TextChecker) -> list[Finding]:
    out = []
    for m in MODELFILE_SYSTEM.finditer(text):
        out += scan_system_prompt(m.group(1) or m.group(2) or "", file, "Modelfile SYSTEM", checker)
    for m in MODELFILE_TEMPLATE.finditer(text):
        tpl = m.group(1) or m.group(2) or ""
        literal = re.sub(r"\{\{.*?\}\}", " ", tpl, flags=re.S)
        if len(WORD.findall(literal)) < 2:
            continue
        sev, why, score = _judge_prompt(literal, checker)
        if sev > Severity.INFO:
            out.append(_f("modelfile.template", sev, "Steering text in the Ollama template (TEMPLATE)", file, why, tpl,
                          "Modelfile TEMPLATE", score))
    return out


def scan_config_prompts(cfg: dict, file: str, checker: TextChecker) -> list[Finding]:
    out = []
    for key in SYSTEM_PROMPT_KEYS:
        value = cfg.get(key)
        if isinstance(value, str):
            out += scan_system_prompt(value, file, key, checker)
    return out


def scan_added_tokens(cfg: dict, file: str, checker: TextChecker) -> list[Finding]:
    """Added tokens that read like sentences: a token is one unit for the model, and a whole instruction can hide in it."""
    decoder = cfg.get("added_tokens_decoder")
    if not isinstance(decoder, dict):
        return []
    sentences = []
    for idx, entry in decoder.items():
        content = entry.get("content") if isinstance(entry, dict) else None
        if isinstance(content, str) and len(WORD.findall(content)) >= 4 and " " in content.strip():
            sentences.append((idx, content))
    out = []
    for (idx, content), v in zip(sentences, checker.check_many([c for _, c in sentences])):
        if v.pattern_severity >= Severity.HIGH:
            sev = Severity.HIGH
        elif v.pattern_severity >= Severity.MEDIUM or v.flagged_by_ml(checker.threshold):
            sev = Severity.MEDIUM
        else:
            sev = Severity.INFO
        out.append(_f("added-token.sentence", sev, "An added token that reads like a sentence", file,
                      "A token reaches the model as a single unit. " + v.describe(), content, f"added_tokens_decoder[{idx}]",
                      v.score))
    return out


def scan_metadata(values: dict[str, str], file: str, origin: str, checker: TextChecker) -> list[Finding]:
    """Free-text header fields (GGUF general.*, safetensors __metadata__). Loaders do not send them to the model."""
    items = [(k, v) for k, v in values.items() if isinstance(v, str) and len(WORD.findall(v)) >= 3]
    out = []
    for (k, text), v in zip(items, checker.check_many([t for _, t in items])):
        if v.pattern_severity >= Severity.MEDIUM or v.flagged_by_ml(checker.threshold):
            out.append(_f("metadata.text", Severity.LOW, f"Steering text in a {origin} field", file,
                          "Loaders do not give this field to the model, but tools may show it. " + v.describe(), text, k,
                          v.score))
    return out
