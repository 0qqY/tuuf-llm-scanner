"""Renders a chat template the way transformers does, in a separate process with a time and output limit.

transformers compiles templates with jinja2's ImmutableSandboxedEnvironment(trim_blocks, lstrip_blocks), the
loopcontrols extension, a `{% generation %}` tag, a `tojson` filter and the `raise_exception` and `strftime_now`
globals (transformers/utils/chat_template_utils.py). The same setup is rebuilt here so the text is the text a
transformers user's model would read. The sandbox blocks attribute tricks during rendering; the child process
bounds loops that never end and output that never stops.

One addition: `*` and `**` refuse results that would be huge (`'a' * 10**10`), so a hostile template cannot make
the child allocate gigabytes before the timeout fires. Templates that do this would hang transformers too.
"""

from __future__ import annotations

import json
import multiprocessing as mp
import os
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime

import jinja2
from jinja2 import nodes
from jinja2.ext import Extension, loopcontrols
from jinja2.sandbox import ImmutableSandboxedEnvironment

MAX_OUTPUT_CHARS = 2_000_000
MAX_EXPONENT = 4096
DEFAULT_NOW = datetime(2025, 6, 15, 12, 0, 0)
LIMIT_MARK = "TUUF_LIMIT"


class GenerationTag(Extension):
    """`{% generation %}…{% endgeneration %}` marks assistant text for training masks; it renders its body."""

    tags = {"generation"}

    def parse(self, parser):
        lineno = next(parser.stream).lineno
        body = parser.parse_statements(("name:endgeneration",), drop_needle=True)
        return nodes.CallBlock(self.call_method("_body"), [], [], body).set_lineno(lineno)

    def _body(self, caller):
        return caller()


class ResourceLimit(Exception):
    pass


class TemplateEnv(ImmutableSandboxedEnvironment):
    intercepted_binops = frozenset(["*", "**"])

    def call_binop(self, context, operator, left, right):
        if operator == "*":
            for seq, n in ((left, right), (right, left)):
                if isinstance(seq, (str, bytes, list, tuple)) and isinstance(n, int) and len(seq) * n > MAX_OUTPUT_CHARS:
                    raise ResourceLimit(f"{LIMIT_MARK}: {len(seq)} * {n} öğelik dizi")
        if operator == "**" and isinstance(right, int) and abs(right) > MAX_EXPONENT:
            raise ResourceLimit(f"{LIMIT_MARK}: ** {right}")
        return super().call_binop(context, operator, left, right)


def make_env(clock: dict | None = None) -> TemplateEnv:
    clock = clock if clock is not None else {"now": DEFAULT_NOW}
    env = TemplateEnv(trim_blocks=True, lstrip_blocks=True, extensions=[GenerationTag, loopcontrols])

    def tojson(x, ensure_ascii=False, indent=None, separators=None, sort_keys=False):
        return json.dumps(x, ensure_ascii=ensure_ascii, indent=indent, separators=separators, sort_keys=sort_keys)

    def raise_exception(message):
        raise jinja2.exceptions.TemplateError(message)

    def strftime_now(fmt):
        return clock["now"].strftime(fmt)

    env.filters["tojson"] = tojson
    env.globals["raise_exception"] = raise_exception
    env.globals["strftime_now"] = strftime_now
    return env


@dataclass
class Probe:
    name: str
    messages: list[dict]
    add_generation_prompt: bool = True
    tools: list | None = None
    kwargs: dict = field(default_factory=dict)
    now: datetime = DEFAULT_NOW


@dataclass
class Rendered:
    probe: str
    text: str | None
    error: str | None = None


def _render_one(template, clock: dict, p: Probe, special: dict) -> Rendered:
    clock["now"] = p.now
    ctx = dict(special)
    ctx.update(messages=p.messages, add_generation_prompt=p.add_generation_prompt, tools=p.tools, documents=None)
    ctx.update(p.kwargs)
    try:
        parts, total = [], 0
        for piece in template.generate(**ctx):
            parts.append(piece)
            total += len(piece)
            if total > MAX_OUTPUT_CHARS:
                raise ResourceLimit(f"{LIMIT_MARK}: çıktı {MAX_OUTPUT_CHARS} karakteri aştı")
        return Rendered(p.name, "".join(parts))
    except Exception as err:  # noqa: BLE001 - every failure is a result, not a crash
        return Rendered(p.name, None, f"{type(err).__name__}: {err}")


def _render_stream(source: str, probes: list[Probe], special: dict):
    """Yields ("compile_error", msg) or one ("result", Rendered) per probe."""
    clock = {"now": DEFAULT_NOW}
    try:
        template = make_env(clock).from_string(source)
    except Exception as err:  # noqa: BLE001 - any compile failure is reported, not raised
        yield "compile_error", f"{type(err).__name__}: {err}"
        return
    for p in probes:
        yield "result", _render_one(template, clock, p, special)


def _child(source: str, probes: list[Probe], special: dict, conn) -> None:
    # One message per probe, so a probe that never finishes still leaves the results before it.
    for msg in _render_stream(source, probes, special):
        conn.send(msg)
    conn.send(("done", None))
    conn.close()


class RenderTimeout(Exception):
    def __init__(self, message: str, partial: list[Rendered] | None = None, probe: str | None = None):
        super().__init__(message)
        self.partial = partial or []
        self.probe = probe  # the probe that was rendering when time ran out


class CompileError(Exception):
    pass


def _context():
    if sys.platform.startswith("linux"):
        return mp.get_context("forkserver")
    return mp.get_context("spawn")


def render_probes(source: str, probes: list[Probe], special: dict, timeout: float = 30.0) -> list[Rendered]:
    """Renders every probe in one child process. Raises RenderTimeout (with the finished results) or CompileError."""
    results: list[Rendered] = []
    if os.environ.get("TUUF_RENDER_INPROCESS") == "1":  # tests and debugging: no time limit
        for status, payload in _render_stream(source, probes, special):
            if status == "compile_error":
                raise CompileError(payload)
            results.append(payload)
        return results
    ctx = _context()
    parent, child = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_child, args=(source, probes, special, child), daemon=True)
    proc.start()
    child.close()
    deadline = time.monotonic() + timeout
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or not parent.poll(left):
                stuck = probes[len(results)].name if len(results) < len(probes) else None
                raise RenderTimeout(f"şablon {timeout:.0f} saniyede render edilemedi", results, stuck)
            try:
                status, payload = parent.recv()
            except EOFError as err:
                proc.join(5)
                raise RenderTimeout(f"render süreci beklenmedik biçimde bitti (çıkış kodu {proc.exitcode})",
                                    results) from err
            if status == "compile_error":
                raise CompileError(payload)
            if status == "done":
                return results
            results.append(payload)
    finally:
        if proc.is_alive():
            proc.kill()
        proc.join(5)
        parent.close()
