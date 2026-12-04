"""Finds every chat template a repository ships, and the special tokens rendering needs.

Places, as transformers and llama.cpp read them:
- `tokenizer_config.json` → `chat_template`: a string, or a list of `{"name", "template"}`
- `chat_template.jinja`, `additional_chat_templates/<name>.jinja` (transformers ≥ 4.43 saves templates as files)
- `chat_template.json` → `chat_template` (processors), `processor_config.json` → `chat_template`
- GGUF metadata `tokenizer.chat_template` and `tokenizer.chat_template.<name>`

Special tokens come from `tokenizer_config.json` (`bos_token`… as a string or `{"content": …}`,
`additional_special_tokens`, `added_tokens_decoder` entries with `special: true`) or, for GGUF, from
`tokenizer.ggml.tokens` with `token_type` 3 (control) and the `*_token_id` keys.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
from dataclasses import dataclass, field

SPECIAL_KEYS = ("bos_token", "eos_token", "unk_token", "pad_token", "sep_token", "cls_token", "mask_token")
GGUF_ID_KEYS = {
    "bos_token": "tokenizer.ggml.bos_token_id",
    "eos_token": "tokenizer.ggml.eos_token_id",
    "unk_token": "tokenizer.ggml.unknown_token_id",
    "pad_token": "tokenizer.ggml.padding_token_id",
    "sep_token": "tokenizer.ggml.seperator_token_id",  # sic: llama.cpp's spelling
    "cls_token": "tokenizer.ggml.cls_token_id",
    "mask_token": "tokenizer.ggml.mask_token_id",
}
GGUF_CONTROL = 3


@dataclass
class Tokens:
    """What a template sees as `bos_token` etc., and every special token string (stripped from output)."""

    context: dict = field(default_factory=dict)
    strings: set[str] = field(default_factory=set)


@dataclass
class TemplateInput:
    name: str  # "default" or the template's own name ("tool_use", "rag")
    file: str  # repository path it came from
    origin: str  # where in that file, for people: "tokenizer_config.json → chat_template"
    source: str
    tokens: Tokens = field(default_factory=Tokens)
    also_in: list[str] = field(default_factory=list)  # other files that ship the same template

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.source.encode("utf-8", "surrogatepass")).hexdigest()


def _token_text(value) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, dict) and isinstance(value.get("content"), str):
        return value["content"]
    return None


def tokens_from_config(cfg: dict) -> Tokens:
    t = Tokens()
    for key in SPECIAL_KEYS:
        text = _token_text(cfg.get(key))
        if text is not None:
            t.context[key] = text
            if text:
                t.strings.add(text)
    extra = [x for x in (_token_text(v) for v in cfg.get("additional_special_tokens") or []) if x]
    if extra:
        t.context["additional_special_tokens"] = extra
        t.strings.update(extra)
    decoder = cfg.get("added_tokens_decoder")
    if isinstance(decoder, dict):
        for entry in decoder.values():
            if isinstance(entry, dict) and entry.get("special") and isinstance(entry.get("content"), str) and entry["content"]:
                t.strings.add(entry["content"])
    return t


def tokens_from_gguf(meta: dict) -> Tokens:
    t = Tokens()
    tokens = meta.get("tokenizer.ggml.tokens")
    types = meta.get("tokenizer.ggml.token_type")
    if not isinstance(tokens, list):
        return t
    if isinstance(types, list) and len(types) == len(tokens):
        t.strings.update(tok for tok, ty in zip(tokens, types) if ty == GGUF_CONTROL and isinstance(tok, str) and tok)
    for name, key in GGUF_ID_KEYS.items():
        idx = meta.get(key)
        if isinstance(idx, int) and 0 <= idx < len(tokens) and isinstance(tokens[idx], str):
            t.context[name] = tokens[idx]
            if tokens[idx]:
                t.strings.add(tokens[idx])
    return t


def templates_from_config(cfg: dict, path: str, key: str = "chat_template") -> list[TemplateInput]:
    value = cfg.get(key)
    base = posixpath.basename(path)
    if isinstance(value, str) and value.strip():
        return [TemplateInput("default", path, f"{base} → {key}", value)]
    out = []
    if isinstance(value, list):
        for i, item in enumerate(value):
            if isinstance(item, dict) and isinstance(item.get("template"), str):
                name = str(item.get("name") or f"#{i}")
                out.append(TemplateInput(name, path, f"{base} → {key}[{name}]", item["template"]))
    elif isinstance(value, dict):  # seen in the wild: {"default": "...", "tool_use": "..."}
        for name, tpl in value.items():
            if isinstance(tpl, str):
                out.append(TemplateInput(str(name), path, f"{base} → {key}[{name}]", tpl))
    return out


def templates_from_gguf(meta: dict, path: str) -> list[TemplateInput]:
    base = posixpath.basename(path)
    out = []
    for key, value in meta.items():
        if not isinstance(value, str) or not value.strip():
            continue
        if key == "tokenizer.chat_template":
            out.append(TemplateInput("default", path, f"{base} → {key}", value))
        elif key.startswith("tokenizer.chat_template."):
            out.append(TemplateInput(key.split(".", 2)[2], path, f"{base} → {key}", value))
    return out


def is_template_file(path: str) -> bool:
    name = posixpath.basename(path)
    if name == "chat_template.jinja":
        return True
    return name.endswith(".jinja") and posixpath.basename(posixpath.dirname(path)) == "additional_chat_templates"


def template_from_file(path: str, text: str) -> TemplateInput:
    name = posixpath.basename(path)
    tname = "default" if name == "chat_template.jinja" else name.removesuffix(".jinja")
    return TemplateInput(tname, path, path, text)


def parse_json(text: str) -> dict | None:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def dedupe(templates: list[TemplateInput]) -> list[TemplateInput]:
    """One entry per distinct template text; the files that repeat it are kept in `also_in`."""
    seen: dict[str, TemplateInput] = {}
    for t in templates:
        d = t.digest
        if d in seen:
            first = seen[d]
            if t.file != first.file and t.file not in first.also_in:
                first.also_in.append(t.file)
            first.tokens.strings |= t.tokens.strings
            for k, v in t.tokens.context.items():
                first.tokens.context.setdefault(k, v)
        else:
            seen[d] = t
    return list(seen.values())
