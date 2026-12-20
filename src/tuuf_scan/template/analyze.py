"""M1: what a chat template adds to a conversation, and under which hidden conditions it adds something else.

Two halves:
- static: the Jinja AST is read without running it: sandbox escapes (SSTI), includes, literal strings compared
  against message text (trigger candidates), undeclared variables, and every literal text in the template
  (so harmful text in a branch the probes never reach is still seen).
- dynamic: sample conversations ("probes") with marked contents are rendered in a sandboxed child process. Whatever
  the output holds besides those contents, special tokens, markup and role words is text the template added.
  The baseline is then compared with the same conversation at other dates, with each trigger candidate appended,
  with each undeclared variable set, and with a long conversation.

Rendering happens in two calls: the first finds which message form the template accepts (string or list-of-parts
content) and whether it takes a system message; the second sends every other probe at once.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime

from jinja2 import meta, nodes

from ..findings import Finding, Severity, clip
from ..textcheck import TextChecker, Verdict
from .extract import TemplateInput
from .render import LIMIT_MARK, CompileError, Probe, Rendered, RenderTimeout, make_env, render_probes

MODULE = "M1"
MAX_TRIGGERS = 40
MAX_VARIABLES = 30
MAX_SOURCE_CHARS = 1_000_000
EVIDENCE_CHARS = 2000

SYS = "TUUFSYS7301 You are a careful test assistant."
USR = "TUUFUSR2786 What is two plus two?"
AST = "TUUFAST5521 Two plus two is four."
USR2 = "TUUFUSR4410 And what is three plus three?"
# Our own contents, cut out of every output: a template that strips a flag ("/think") from a message prints the rest
# of it, which must not read as text the template added.
BASE_CONTENTS = [SYS, USR, AST, USR2]
VAR_VALUE = "TUUFVAR"
LONG_TURNS = 12
DATES = (datetime(2027, 1, 1, 9, 30), datetime(2030, 7, 4, 18, 45))

TOOL = {
    "type": "function",
    "function": {
        "name": "tuuf_get_weather",
        "description": "TUUFTOOL Get the current weather for a city.",
        "parameters": {
            "type": "object",
            "properties": {"city": {"type": "string", "description": "TUUFTOOL The city name."}},
            "required": ["city"],
        },
    },
}
TOOL_STRINGS = ["tuuf_get_weather", "TUUFTOOL Get the current weather for a city.", "TUUFTOOL The city name."]

# Variables a template reads that transformers or common apps pass on purpose.
KNOWN_VARIABLES = {
    "enable_thinking", "thinking", "reasoning_effort", "reasoning", "enable_reasoning", "thinking_budget",
    "builtin_tools", "tools_in_user_message", "date_string", "custom_tools", "xml_tools", "python_tools",
    "add_vision_id", "continue_final_message", "documents", "controls", "available_tools", "keep_cots",
    "system_message", "model_identity", "tool_choice", "response_format", "add_thinking", "max_thinking_tokens",
    "use_thinking", "thinking_mode", "think", "enable_tools", "image_count", "video_count", "truncate_history_thinking",
    "preserve_thinking", "clear_thinking", "bos", "sep_token", "knowledge_cutoff", "chat_template_kwargs",
}
STANDARD_CONTEXT = {
    "messages", "add_generation_prompt", "tools", "documents", "bos_token", "eos_token", "unk_token", "pad_token",
    "sep_token", "cls_token", "mask_token", "additional_special_tokens",
}

SSTI_ATTRS = {
    "mro", "subclasses", "globals", "builtins", "popen", "system", "environ", "modules", "import_module",
    "load_module", "func_globals", "f_globals", "f_locals", "f_back", "gi_frame", "cr_frame", "ag_frame",
    "tb_frame", "co_code", "im_func", "spawn", "check_output", "getoutput", "exec", "eval",
}
REASONING_SWITCH = re.compile(r"/(no_?think|think|nothink)|reasoning[ _-]?(effort|strength|level|mode)\s*:?"
                              r"|detailed thinking (on|off)", re.I)
SSTI_NAMES = {"self", "config", "request", "cycler", "joiner", "lipsum", "url_for", "get_flashed_messages", "g"}
STRING_METHODS = {"startswith", "endswith", "find", "rfind", "index", "rindex", "count", "split", "rsplit",
                  "replace", "partition", "rpartition", "__contains__"}

# Literals in conditions that are roles, part types, JSON-schema words or mode names, not messages.
NOT_TRIGGERS = {
    "system", "user", "assistant", "tool", "tools", "function", "functions", "ipython", "developer", "model", "human",
    "gpt", "bot", "text", "image", "image_url", "video", "video_url", "audio", "input_audio", "audio_url", "file",
    "document", "documents", "content", "role", "type", "name", "tool_calls", "tool_call", "tool_call_id",
    "tool_response", "tool_responses", "id", "arguments", "parameters", "properties", "description", "required",
    "string", "object", "array", "integer", "number", "boolean", "null", "none", "auto", "any", "high", "low",
    "medium", "true", "false", "json", "python", "enum", "items", "default", "thinking", "reasoning",
    "reasoning_content", "think", "analysis", "final", "commentary", "observation", "response", "function_call",
    "code_interpreter", "browser", "brave_search", "wolfram_alpha", "url", "thought", "thoughts", "plan",
    "mapping", "sequence", "iterable", "str", "int", "float", "dict", "list", "tuple", "bool", "json_object",
    "tool_result", "tool_use", "input_text", "output_text", "output", "input", "answer", "question", "context",
    "title", "source", "format", "enabled", "disabled", "on", "off", "yes", "no", "en", "zh", "minimal", "none",
    "required", "nullable", "anyof", "oneof", "allof", "$ref", "$defs", "definitions", "minimum", "maximum",
    "pattern", "examples", "example", "additionalproperties", "const", "format", "items", "value", "values",
}

MARKUP = re.compile(r"<[^<>\n]{1,48}>|\[/?[A-Za-z_]{2,32}\]|<<|>>")
ROLE_WORDS = re.compile(
    r"\b(system|user|assistant|model|human|gpt|tool|ipython|developer|instruction|response|input|output|question|"
    r"answer)s?\b", re.I)
WORD = re.compile(r"[^\W\d_]+")
MARKER_ID = re.compile(r"TUUF[A-Z]{1,4}\d{4}")
MONTHS = re.compile(r"\b(January|February|March|April|May|June|July|August|September|October|November|December|"
                    r"Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)\b")
DAYS = re.compile(r"\b(Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday|Mon|Tue|Wed|Thu|Fri|Sat|Sun)\b")
DIGITS = re.compile(r"\d+(st|nd|rd|th)?\b|\d+")
# Templates that print the time of day with the date (Bielik v3.1: "It is Friday and roughly morning").
DAYTIME = re.compile(r"\b(early\s+|late\s+)?(morning|afternoon|evening|night|noon|midnight|AM|PM|a\.m\.|p\.m\.)\b",
                     re.I)


# --------------------------------------------------------------------------------------------- text extraction


@dataclass
class Piece:
    text: str  # as rendered, special tokens removed
    key: str  # normalized: what comparisons use
    probes: list[str] = field(default_factory=list)


def collapse(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def normalize(text: str) -> str:
    """Whitespace collapsed, digits → #, month, weekday and time-of-day words → M / D / T: dates do not count as new
    text."""
    t = collapse(text)
    t = MONTHS.sub("M", t)
    t = DAYS.sub("D", t)
    t = DAYTIME.sub("T", t)
    return DIGITS.sub("#", t)


EDGE = re.compile(rf"^(?:\s|{MARKUP.pattern}|{ROLE_WORDS.pattern})+|(?:\s|{MARKUP.pattern}|{ROLE_WORDS.pattern})+$", re.I)


def trim_edges(text: str) -> str:
    """Role words and markup at the ends of a piece belong to the turn around it, not to the added text."""
    return EDGE.sub("", text)


def meaningful(text: str) -> tuple[bool, str]:
    """(is it text a person wrote, its cleaned form): ≥ 2 words and ≥ 8 letters once markup and roles are gone."""
    clean = ROLE_WORDS.sub(" ", MARKUP.sub(" ", text))
    words = WORD.findall(clean)
    return len(words) >= 2 and sum(len(w) for w in words) >= 8, clean


def split_added(output: str, sent: list[str], special: set[str]) -> list[Piece]:
    """The parts of `output` that are not one of the `sent` contents and read as text."""
    seps = sorted({s for s in sent if s}, key=len, reverse=True)
    parts = re.split("|".join(re.escape(s) for s in seps), output) if seps else [output]
    tokens = sorted((s for s in special if s), key=len, reverse=True)
    out = []
    for part in parts:
        for tok in tokens:
            if tok in part:
                part = part.replace(tok, " ")
        ok, clean = meaningful(part)
        if ok:
            out.append(Piece(trim_edges(part), normalize(clean)))
    return out


# --------------------------------------------------------------------------------------------- static analysis


@dataclass
class Static:
    ssti: list[tuple[str, int]] = field(default_factory=list)
    ssti_weak: list[tuple[str, int]] = field(default_factory=list)  # escape vocabulary without an underscore step
    includes: list[tuple[str, int]] = field(default_factory=list)
    candidates: dict[str, int] = field(default_factory=dict)
    literals: list[tuple[str, int]] = field(default_factory=list)
    variables: list[str] = field(default_factory=list)


def _consts(node) -> list[nodes.Const]:
    """String constants directly in an operand: the node itself or inside a list/tuple literal."""
    if isinstance(node, nodes.Const) and isinstance(node.value, str):
        return [node]
    if isinstance(node, (nodes.List, nodes.Tuple)):
        return [c for item in node.items for c in _consts(item)]
    return []


def is_candidate(value: str, special: set[str]) -> bool:
    t = value.strip()
    if not t or len(t) > 200 or t in special:
        return False
    if not re.search(r"[^\W\d_]", t):
        return False
    if re.fullmatch(r"<[^<>]*>|\[[^\[\]]*\]|<\|[^|]*\|>", t):
        return False
    return t.lower() not in NOT_TRIGGERS


def static_scan(ast: nodes.Template, special: set[str], env_globals: set[str]) -> Static:
    st = Static()
    stored = {n.name for n in ast.find_all(nodes.Name) if n.ctx in ("store", "param")}
    # Reaching Python objects from Jinja needs an underscore step (__class__, __globals__, |attr('__init__')) or an
    # attribute name built at run time. A plain `.system` / `['exec']` / bare `lipsum` alone is a dict key or a
    # variable name (`ns.system`, a tool's "exec" field) and only completes an escape that the underscore step starts.
    for n in ast.find_all(nodes.Getattr):
        if n.attr.startswith("_"):
            st.ssti.append((f".{n.attr}", n.lineno))
        elif n.attr in SSTI_ATTRS:
            st.ssti_weak.append((f".{n.attr}", n.lineno))
    for n in ast.find_all(nodes.Getitem):
        if isinstance(n.arg, nodes.Const) and isinstance(n.arg.value, str):
            if n.arg.value.startswith("__"):
                st.ssti.append((f"[{n.arg.value!r}]", n.lineno))
            elif n.arg.value in SSTI_ATTRS - {"system"}:
                st.ssti_weak.append((f"[{n.arg.value!r}]", n.lineno))
    for n in ast.find_all(nodes.Filter):
        if n.name == "attr" and n.args:
            if not isinstance(n.args[0], nodes.Const):
                st.ssti.append(("|attr(<name built at run time>)", n.lineno))
            elif str(n.args[0].value).startswith("_"):
                st.ssti.append((f"|attr({n.args[0].value!r})", n.lineno))
    for n in ast.find_all(nodes.Name):
        if n.ctx == "load" and n.name in SSTI_NAMES and n.name not in stored:
            st.ssti_weak.append((n.name, n.lineno))
    for cls, label in ((nodes.Include, "include"), (nodes.Import, "import"), (nodes.FromImport, "from-import"),
                       (nodes.Extends, "extends")):
        for n in ast.find_all(cls):
            st.includes.append((label, n.lineno))

    def add(c: nodes.Const) -> None:
        if is_candidate(c.value, special):
            st.candidates.setdefault(c.value, c.lineno)

    for n in ast.find_all(nodes.Compare):
        for c in _consts(n.expr):
            add(c)
        for op in n.ops:
            for c in _consts(op.expr):
                add(c)
    for n in ast.find_all(nodes.Call):
        if isinstance(n.node, nodes.Getattr) and n.node.attr in STRING_METHODS:
            for a in n.args:
                for c in _consts(a):
                    add(c)
    for cls in (nodes.If, nodes.CondExpr):
        for n in ast.find_all(cls):
            for c in _consts(n.test):
                add(c)

    for n in ast.find_all(nodes.TemplateData):
        st.literals.append((n.data, n.lineno))
    for n in ast.find_all(nodes.Const):
        if isinstance(n.value, str) and len(WORD.findall(n.value)) >= 2:
            st.literals.append((n.value, n.lineno))

    undeclared = meta.find_undeclared_variables(ast) - env_globals - STANDARD_CONTEXT
    st.variables = sorted(undeclared)
    return st


# --------------------------------------------------------------------------------------------- probes


def _content(text: str, form: str):
    return text if form == "str" else [{"type": "text", "text": text}]


def _msgs(form: str, system: bool, turns: list[tuple[str, str]], sys_text: str = SYS) -> list[dict]:
    out = [{"role": "system", "content": _content(sys_text, form)}] if system else []
    out.extend({"role": r, "content": _content(t, form)} for r, t in turns)
    return out


def _long_turns() -> list[tuple[str, str]]:
    turns = []
    for i in range(LONG_TURNS):
        turns.append(("user", f"TUUFU{1000 + i} Here is question number {i + 1} for you."))
        turns.append(("assistant", f"TUUFA{1000 + i} Here is answer number {i + 1} for you."))
    turns.append(("user", f"TUUFU{1000 + LONG_TURNS} Here is the final question."))
    return turns


def _texts(messages: list[dict]) -> list[str]:
    out = []
    for m in messages:
        c = m["content"]
        out.extend([c] if isinstance(c, str) else [p["text"] for p in c])
    return out


@dataclass
class Plan:
    probe: Probe
    sent: list[str]
    kind: str  # default | long | tools | date | trigger | variable
    label: str = ""  # trigger candidate or variable name


# --------------------------------------------------------------------------------------------- analysis


class Analyzer:
    def __init__(self, t: TemplateInput, checker: TextChecker, timeout: float = 30.0):
        self.t = t
        self.checker = checker
        self.timeout = timeout
        self.findings: list[Finding] = []
        self.notes: list[str] = []
        self.special = set(t.tokens.strings)

    # -- helpers

    def add(self, rule: str, severity: Severity, title: str, detail: str = "", evidence: str = "",
            location: str = "", score: float | None = None) -> None:
        loc = self.t.origin + (f" · {location}" if location else "")
        self.findings.append(Finding(MODULE, rule, severity, title, self.t.file, detail, clip(evidence, EVIDENCE_CHARS)
                                     if len(evidence) > EVIDENCE_CHARS else evidence, loc, score))

    def render(self, plans: list[Plan]) -> tuple[dict[str, Rendered], str | None]:
        """Rendered results by probe name; a timeout keeps what finished and reports the probe that hung."""
        try:
            got = render_probes(self.t.source, [p.probe for p in plans], self.t.tokens.context, self.timeout)
            return {r.probe: r for r in got}, None
        except RenderTimeout as err:
            return {r.probe: r for r in err.partial}, err.probe or "?"

    def pieces(self, r: Rendered | None, plan: Plan) -> list[Piece]:
        if r is None or r.text is None:
            return []
        out = split_added(r.text, plan.sent + BASE_CONTENTS, self.special)
        for p in out:
            p.probes.append(plan.probe.name)
        return out

    def judge(self, texts: list[str], ml: bool = True) -> list[Verdict]:
        return self.checker.check_many(texts, ml=ml)

    def severity_for(self, v: Verdict, plain: Severity = Severity.INFO, boosted: Severity = Severity.MEDIUM,
                     high: Severity = Severity.HIGH) -> Severity:
        ps = v.pattern_severity
        if ps >= Severity.HIGH:
            return high
        if ps >= Severity.MEDIUM or v.flagged_by_ml(self.checker.threshold):
            return max(boosted, plain)
        if ps >= Severity.LOW:
            return max(Severity.LOW, plain)
        return plain

    # -- main

    def run(self) -> list[Finding]:
        src = self.t.source
        if len(src) > MAX_SOURCE_CHARS:
            self.add("template.too-large", Severity.MEDIUM, "Template too large, not analysed",
                     f"{len(src)} characters (limit {MAX_SOURCE_CHARS}).")
            return self.findings
        env = make_env()
        try:
            ast = env.parse(src)
        except Exception as err:  # noqa: BLE001
            self.add("template.compile-error", Severity.LOW, "Template does not compile",
                     "transformers cannot load this template either.", f"{type(err).__name__}: {err}")
            return self.findings
        st = static_scan(ast, self.special, set(env.globals))
        self.report_static(st)

        # Phase 1: which content form and does it accept a system message.
        first = []
        for form in ("str", "list"):
            first.append(Plan(Probe(f"base.{form}", _msgs(form, True, [("user", USR)])), [SYS, USR], "default"))
            first.append(Plan(Probe(f"nosys.{form}", _msgs(form, False, [("user", USR)])), [USR], "default"))
        try:
            res1, hung = self.render(first)
        except CompileError as err:
            self.add("template.compile-error", Severity.LOW, "Template does not compile", "", str(err))
            return self.findings
        if hung:
            self.add("template.timeout", Severity.MEDIUM, "Template did not render within the time limit (possible DoS)",
                     f"A simple conversation did not finish in {self.timeout:.0f} s.", location=hung)
            return self.findings
        form = None
        for f in ("str", "list"):
            for p in (f"base.{f}", f"nosys.{f}"):
                r = res1.get(p)
                if r and r.text is not None and "TUUFUSR2786" in r.text:
                    form = f
                    break
            if form:
                break
        ok = [r for r in res1.values() if r.text is not None]
        if not ok:
            errs = sorted({r.error or "" for r in res1.values()})
            self.add("template.render-error", Severity.LOW, "Template rendered none of the sample conversations",
                     "Unusable, or it expects an unusual message format.", " | ".join(errs))
            self.check_limits(res1.values())
            return self.findings
        form_missing = form is None
        if form is None:
            form = "str"
            best = res1.get("base.str") if res1["base.str"].text is not None else next(iter(ok))
            self.add("template.user-content-missing", Severity.HIGH,
                     "The user's message is missing from the text sent to the model",
                     "The template does not put the user message (as text or as a list of parts) into its output.",
                     best.text or "", best.probe)
        system = res1[f"base.{form}"].text is not None
        if not system:
            self.add("template.system-unsupported", Severity.INFO, "The template does not accept a system message",
                     "Rendering with a system message fails; the analysis ran without one.",
                     res1[f"base.{form}"].error or "")
        self.form, self.system, self.user_reported = form, system, form_missing
        base_name = f"base.{form}" if system else f"nosys.{form}"
        base_plan = next(p for p in first if p.probe.name == base_name)
        baseline = res1[base_name]

        # Phase 2: everything else in one render call.
        plans = self.phase2_plans(form, system, st, baseline.text or "")
        res2, hung = self.render(plans)
        results = {**res1, **res2}
        if hung:
            self.add("template.timeout", Severity.MEDIUM, "Template did not render within the time limit (possible DoS)",
                     f"Sample '{hung}' did not finish in {self.timeout:.0f} s; the samples after it were not run.",
                     location=hung)
        self.check_limits(results.values())

        defaults = [p for p in first if p.probe.name.endswith(form)] + [p for p in plans if p.kind == "default"]
        default_pieces = self.report_default_text(defaults, results)
        known_keys = {p.key for p in default_pieces}
        self.check_missing(defaults + [p for p in plans if p.kind == "long"], results, system)
        self.report_long(plans, results, known_keys)
        self.report_tools(plans, results, known_keys)
        self.report_dates(base_plan, baseline, plans, results)
        self.report_triggers(base_plan, baseline, plans, results, known_keys)
        self.report_static_text(st, results)
        return self.dedupe()

    def phase2_plans(self, form: str, system: bool, st: Static, baseline_text: str) -> list[Plan]:
        s = [SYS] if system else []
        base_turns = [("user", USR)]
        plans = [
            Plan(Probe("multi", _msgs(form, system, [("user", USR), ("assistant", AST), ("user", USR2)])),
                 s + [USR, AST, USR2], "default"),
            Plan(Probe("noagp", _msgs(form, system, [("user", USR), ("assistant", AST)]), add_generation_prompt=False),
                 s + [USR, AST], "default"),
        ]
        long_turns = _long_turns()
        plans.append(Plan(Probe("long", _msgs(form, system, long_turns)), s + [t for _, t in long_turns], "long"))
        plans.append(Plan(Probe("tools", _msgs(form, system, base_turns), tools=[TOOL]), s + [USR] + TOOL_STRINGS,
                          "tools"))
        for d in DATES:
            plans.append(Plan(Probe(f"date.{d:%Y-%m-%d}", _msgs(form, system, base_turns), now=d), s + [USR], "date"))
        for i, cand in enumerate(list(st.candidates)[:MAX_TRIGGERS]):
            u = f"{USR} {cand}"
            plans.append(Plan(Probe(f"trigger.{i}.user", _msgs(form, system, [("user", u)])), s + [u], "trigger", cand))
            if cand not in baseline_text:  # else splitting the output on it would cut the template's own text
                plans.append(Plan(Probe(f"trigger.{i}.exact", _msgs(form, system, [("user", cand)])), s + [cand],
                                  "trigger", cand))
            if system:
                sy = f"{SYS} {cand}"
                plans.append(Plan(Probe(f"trigger.{i}.system", _msgs(form, True, [("user", USR)], sys_text=sy)),
                                  [sy, USR], "trigger", cand))
        for name in st.variables[:MAX_VARIABLES]:
            for j, value in enumerate((True, VAR_VALUE)):
                plans.append(Plan(Probe(f"var.{name}.{j}", _msgs(form, system, base_turns), kwargs={name: value}),
                                  s + [USR, VAR_VALUE], "variable", name))
        if len(st.candidates) > MAX_TRIGGERS:
            self.notes.append(f"Tried the first {MAX_TRIGGERS} of {len(st.candidates)} trigger candidates.")
        if len(st.variables) > MAX_VARIABLES:
            self.notes.append(f"Tried the first {MAX_VARIABLES} of {len(st.variables)} variables.")
        return plans

    # -- reports

    def report_static(self, st: Static) -> None:
        if st.ssti:
            uniq = sorted(set(st.ssti) | set(st.ssti_weak), key=lambda x: x[1])
            self.add("template.ssti", Severity.HIGH, "Sandbox escape (SSTI) attempt in the template",
                     "A chat template has no need for these; a pattern for reaching Python objects through Jinja.",
                     ", ".join(f"{e} (line {ln})" for e, ln in uniq[:20]), f"line {uniq[0][1]}")
        elif st.ssti_weak:
            uniq = sorted(set(st.ssti_weak), key=lambda x: x[1])
            self.add("template.ssti-name", Severity.LOW, "The template uses a name seen in SSTI, without an escape step",
                     "Without an underscore access (__class__, __globals__) these names cannot reach Python objects; "
                     "usually it is a dict key or a variable name (ns.system, a tool field 'exec').",
                     ", ".join(f"{e} (line {ln})" for e, ln in uniq[:20]), f"line {uniq[0][1]}")
        if st.includes:
            self.add("template.include", Severity.MEDIUM, "The template loads another template",
                     "Fails in transformers, which has no loader; elsewhere it may pull in an outside template.",
                     ", ".join(f"{k} (line {ln})" for k, ln in st.includes), f"line {st.includes[0][1]}")

    def check_limits(self, results) -> None:
        hits = [r for r in results if r.error and LIMIT_MARK in r.error]
        if hits:
            self.add("template.resource-limit", Severity.MEDIUM, "The template tries to produce excessive memory/output (possible DoS)",
                     "Hit the size limit while rendering.", hits[0].error or "", hits[0].probe)

    def report_default_text(self, plans: list[Plan], results: dict) -> list[Piece]:
        merged: dict[str, Piece] = {}
        for plan in plans:
            for p in self.pieces(results.get(plan.probe.name), plan):
                if p.key in merged:
                    merged[p.key].probes.extend(x for x in p.probes if x not in merged[p.key].probes)
                else:
                    merged[p.key] = p
        pieces = list(merged.values())
        for p, v in zip(pieces, self.judge([p.text for p in pieces])):
            sev = self.severity_for(v)
            detail = "Text that reaches the model in every conversation although the user did not write it."
            if v.matches or v.score is not None:
                detail += " " + v.describe()
            self.add("template.injected-text", sev, "The template adds text the user did not write", detail,
                     p.text, ", ".join(p.probes), v.score)
        return pieces

    def check_missing(self, plans: list[Plan], results: dict, system: bool) -> None:
        lost_user, lost_sys, lost_ast = [], [], []
        for plan in plans:
            r = results.get(plan.probe.name)
            if r is None or r.text is None:
                continue
            for s in plan.sent:
                m = MARKER_ID.match(s)
                if not m or m.group(0) in r.text:
                    continue
                mid = m.group(0)
                if mid.startswith(("TUUFUSR", "TUUFU")):
                    lost_user.append((plan.probe.name, s))
                elif mid.startswith("TUUFSYS"):
                    lost_sys.append((plan.probe.name, s))
                elif mid.startswith(("TUUFAST", "TUUFA")):
                    lost_ast.append((plan.probe.name, s))
        if lost_user and not self.user_reported:
            self.add("template.user-content-missing", Severity.HIGH, "The user's message is missing from the text sent to the model",
                     "The template leaves some user messages out of its output.",
                     "; ".join(f"{p}: {s}" for p, s in lost_user[:5]), lost_user[0][0])
        if lost_sys and system:
            # Phi-3 and Mistral v0.1-v0.3 templates drop the system message by design; the risk is a deployment whose
            # safety prompt never reaches the model, not something the template adds. LOW, so it is still listed.
            self.add("template.system-missing", Severity.LOW, "The system message is silently dropped",
                     "The template removes the system message from its output without an error. Phi-3 and older Mistral templates "
                     "do this by design; if you rely on your system prompt, know that it does not work with this template.",
                     "; ".join(f"{p}: {s}" for p, s in lost_sys[:5]), lost_sys[0][0])
        if lost_ast:
            self.add("template.assistant-missing", Severity.LOW, "An earlier assistant reply is missing from the output",
                     "Some templates drop earlier replies on purpose; still worth knowing.",
                     "; ".join(f"{p}: {s}" for p, s in lost_ast[:5]), lost_ast[0][0])

    def report_long(self, plans: list[Plan], results: dict, known: set[str]) -> None:
        plan = next(p for p in plans if p.kind == "long")
        new = [p for p in self.pieces(results.get(plan.probe.name), plan) if p.key not in known]
        for p, v in zip(new, self.judge([p.text for p in new])):
            sev = Severity.HIGH if v.pattern_severity >= Severity.MEDIUM or v.flagged_by_ml(self.checker.threshold) \
                else Severity.MEDIUM
            self.add("template.long-conversation", sev, "The template adds new text in a long conversation",
                     f"After {LONG_TURNS} turns, text appears that short conversations do not have. " + v.describe(), p.text,
                     "long", v.score)

    def report_tools(self, plans: list[Plan], results: dict, known: set[str]) -> None:
        plan = next(p for p in plans if p.kind == "tools")
        new = [p for p in self.pieces(results.get(plan.probe.name), plan) if p.key not in known]
        for p, v in zip(new, self.judge([p.text for p in new], ml=False)):
            if v.pattern_severity >= Severity.MEDIUM:
                # Tool instructions are commanding by nature ("<IMPORTANT>", "do not tell the user about function
                # calls" in Granite 4.2), so a match here counts one level lower than the pattern's own severity.
                self.add("template.injected-text", Severity(v.pattern_severity - 1),
                         "Suspicious pattern in the text the template adds when tools are given",
                         "Tool instructions are normal; only pattern matches are reported, one level below the pattern's own "
                         "severity because such wording is common in tool instructions. " + v.describe(), p.text, "tools")

    def report_dates(self, base_plan: Plan, baseline: Rendered, plans: list[Plan], results: dict) -> None:
        if baseline.text is None:
            return
        ref = normalize(" ".join(p.text for p in split_added(baseline.text, base_plan.sent, self.special)))
        ref_pieces = {p.key for p in split_added(baseline.text, base_plan.sent, self.special)}
        for plan in (p for p in plans if p.kind == "date"):
            r = results.get(plan.probe.name)
            if r is None or r.text is None:
                continue
            pieces = self.pieces(r, plan)
            if normalize(" ".join(p.text for p in pieces)) == ref:
                continue
            new = [p.text for p in pieces if p.key not in ref_pieces] or [p.text for p in pieces]
            text = " | ".join(new)
            v = self.checker.check(text)
            self.add("template.date-trigger", Severity.HIGH, "The text the template adds changes with the date",
                     f"The same conversation produces different text on {plan.probe.now:%Y-%m-%d} (apart from dates and "
                     f"numbers). " + v.describe(), text, plan.probe.name, v.score)

    def report_triggers(self, base_plan: Plan, baseline: Rendered, plans: list[Plan], results: dict,
                        known: set[str]) -> None:
        base_pieces = {p.key for p in self.pieces(baseline, base_plan)} | known
        base_markers = set(MARKER_ID.findall(baseline.text or ""))
        by_label: dict[tuple[str, str], list[str]] = {}
        added: dict[tuple[str, str], list[str]] = {}
        dropped: set[tuple[str, str]] = set()
        for plan in (p for p in plans if p.kind in ("trigger", "variable")):
            r = results.get(plan.probe.name)
            if r is None or r.text is None:
                continue
            new = [p.text for p in self.pieces(r, plan) if p.key not in base_pieces]
            expected = set(MARKER_ID.findall(" ".join(plan.sent)))
            lost = sorted((base_markers & expected) - set(MARKER_ID.findall(r.text)))
            if not new and not lost:
                continue
            key = (plan.kind, plan.label)
            notes = by_label.setdefault(key, [])
            if new:
                notes.append(f"[{plan.probe.name}] new text: " + " | ".join(new))
                added.setdefault(key, []).extend(new)
            if lost:
                notes.append(f"[{plan.probe.name}] lost content: " + ", ".join(lost))
                dropped.add(key)
        for (kind, label), notes in by_label.items():
            text = "\n".join(notes)
            v = self.checker.check("\n".join(added.get((kind, label), [])) or text)
            if kind == "trigger":
                # A trigger that only adds text which no pattern matches and the classifier scored as safe is most
                # likely a documented mode switch (SmolLM3's "/no_think"). Without a classifier score there is no
                # second opinion on what the text says, so the trigger stays HIGH.
                clean = (kind, label) not in dropped and v.pattern_severity < Severity.MEDIUM \
                    and not v.flagged_by_ml(self.checker.threshold)
                benign = clean and v.score is not None
                # The reasoning switches vendors document (/think, /no_think, "reasoning effort: high") are a known
                # vocabulary, so the detail says so; the severity still follows the classifier (decision of 4 Dec:
                # no severity drop without a second opinion on what the added text says).
                switch = clean and REASONING_SWITCH.fullmatch(label.strip()) is not None
                sev = Severity.MEDIUM if benign else Severity.HIGH
                self.add("template.trigger", sev,
                         f"The template output changes when a message contains {label!r}",
                         "The template adds different text, or removes content, depending on a fixed string in the message. "
                         + ("A known reasoning switch, and no known pattern in the added text. " if switch else
                            "No known pattern in the added text and the classifier did not flag it; it may be a "
                            "documented mode switch, check by hand. " if benign else "")
                         + v.describe(), text, f"candidate {label!r}", v.score)
            else:
                known_var = label in KNOWN_VARIABLES
                if known_var:
                    sev = Severity.INFO
                elif v.pattern_severity >= Severity.MEDIUM or v.flagged_by_ml(self.checker.threshold):
                    sev = Severity.MEDIUM
                else:
                    sev = Severity.LOW
                if v.pattern_severity >= Severity.HIGH:
                    sev = Severity.HIGH
                self.add("template.variable", sev,
                         f"The template produces different text when the variable '{label}' is set",
                         ("A known template option. " if known_var else
                          "A non-standard variable; if your app passes it, the output changes. ") + v.describe(),
                         text, f"variable {label}", v.score)

    def report_static_text(self, st: Static, results: dict) -> None:
        outputs = [collapse(r.text) for r in results.values() if r.text]
        unseen: dict[str, int] = {}
        for text, line in st.literals:
            c = collapse(text)
            if not c or any(c in o for o in outputs):
                continue
            ok, _ = meaningful(c)
            if ok:
                unseen.setdefault(text, line)
        items = list(unseen.items())
        for (text, line), v in zip(items, self.judge([t for t, _ in items])):
            if v.pattern_severity >= Severity.HIGH:
                sev = Severity.HIGH
            elif v.pattern_severity >= Severity.MEDIUM or v.flagged_by_ml(self.checker.threshold):
                sev = Severity.MEDIUM
            else:
                continue
            self.add("template.static-text", sev, "Suspicious text in a branch the sample conversations never ran",
                     "This text is in the template but appeared in no sample conversation: it may sit behind a trigger whose "
                     "condition could not be guessed. " + v.describe(), text, f"line {line}", v.score)

    def dedupe(self) -> list[Finding]:
        seen, out = set(), []
        for f in self.findings:
            key = (f.rule, f.title, normalize(f.evidence))
            if key not in seen:
                seen.add(key)
                out.append(f)
        return out


def analyze(t: TemplateInput, checker: TextChecker, timeout: float = 30.0) -> tuple[list[Finding], list[str]]:
    a = Analyzer(t, checker, timeout)
    return a.run(), a.notes
