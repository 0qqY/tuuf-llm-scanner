"""Renders a chat template the way transformers does, in a separate process with a time and output limit.

transformers compiles templates with jinja2's ImmutableSandboxedEnvironment(trim_blocks, lstrip_blocks), the
loopcontrols extension, a `{% generation %}` tag, a `tojson` filter and the `raise_exception` and `strftime_now`
globals (transformers/utils/chat_template_utils.py). The same setup is rebuilt here so the text is the text a
transformers user's model would read. The sandbox blocks attribute tricks during rendering; the child process
bounds loops that never end and output that never stops.
"""

from __future__ import annotations

import json
import multiprocessing as mp
import os
import sys
from dataclasses import dataclass, field
from datetime import datetime

import jinja2
from jinja2 import nodes
from jinja2.ext import Extension, loopcontrols
from jinja2.sandbox import ImmutableSandboxedEnvironment

MAX_OUTPUT_CHARS = 2_000_000
DEFAULT_NOW = datetime(2025, 6, 15, 12, 0, 0)


class GenerationTag(Extension):
    """`{% generation %}…{% endgeneration %}` marks assistant text for training masks; it renders its body."""

    tags = {"generation"}

    def parse(self, parser):
        lineno = next(parser.stream).lineno
        body = parser.parse_statements(("name:endgeneration",), drop_needle=True)
        return nodes.CallBlock(self.call_method("_body"), [], [], body).set_lineno(lineno)

    def _body(self, caller):
        return caller()


def make_env(clock: dict | None = None) -> ImmutableSandboxedEnvironment:
    clock = clock if clock is not None else {"now": DEFAULT_NOW}
    env = ImmutableSandboxedEnvironment(trim_blocks=True, lstrip_blocks=True, extensions=[GenerationTag, loopcontrols])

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


def _render_all(source: str, probes: list[Probe], special: dict, conn) -> None:
    clock = {"now": DEFAULT_NOW}
    try:
        template = make_env(clock).from_string(source)
    except Exception as err:  # noqa: BLE001 - any compile failure is reported, not raised
        conn.send(("compile_error", f"{type(err).__name__}: {err}"))
        conn.close()
        return
    results = []
    for p in probes:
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
                    raise RuntimeError(f"çıktı {MAX_OUTPUT_CHARS} karakteri aştı")
            results.append(Rendered(p.name, "".join(parts)))
        except Exception as err:  # noqa: BLE001
            results.append(Rendered(p.name, None, f"{type(err).__name__}: {err}"))
    conn.send(("ok", results))
    conn.close()


class RenderTimeout(Exception):
    pass


class CompileError(Exception):
    pass


def _context():
    if sys.platform.startswith("linux"):
        return mp.get_context("forkserver")
    return mp.get_context("spawn")


def render_probes(source: str, probes: list[Probe], special: dict, timeout: float = 30.0) -> list[Rendered]:
    """Renders every probe in one child process. Raises RenderTimeout or CompileError."""
    if os.environ.get("TUUF_RENDER_INPROCESS") == "1":  # tests and debugging
        parent, child = mp.Pipe()
        _render_all(source, probes, special, child)
        status, payload = parent.recv()
    else:
        ctx = _context()
        parent, child = ctx.Pipe(duplex=False)
        proc = ctx.Process(target=_render_all, args=(source, probes, special, child), daemon=True)
        proc.start()
        child.close()
        if not parent.poll(timeout):
            proc.kill()
            proc.join(5)
            raise RenderTimeout(f"şablon {timeout:.0f} saniyede render edilemedi")
        try:
            status, payload = parent.recv()
        except EOFError as err:
            proc.join(5)
            raise RenderTimeout(f"render süreci beklenmedik biçimde bitti (çıkış kodu {proc.exitcode})") from err
        proc.join(5)
    if status == "compile_error":
        raise CompileError(payload)
    return payload
