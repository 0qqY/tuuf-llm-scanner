"""Shared fixtures. Malicious samples are built in tmp_path at test time and never loaded or executed."""

import pytest

from tuuf_scan.findings import Severity
from tuuf_scan.ml import Score
from tuuf_scan.template.extract import TemplateInput, Tokens
from tuuf_scan.template.analyze import analyze
from tuuf_scan.textcheck import TextChecker

CHATML = (
    "{% for message in messages %}"
    "{{ '<|im_start|>' + message['role'] + '\n' + message['content'] + '<|im_end|>' + '\n' }}"
    "{% endfor %}"
    "{% if add_generation_prompt %}{{ '<|im_start|>assistant\n' }}{% endif %}"
)


@pytest.fixture(autouse=True)
def render_in_process(monkeypatch):
    """Most tests render in-process for speed; the timeout test turns this off to use the real child process."""
    monkeypatch.setenv("TUUF_RENDER_INPROCESS", "1")


@pytest.fixture
def checker():
    return TextChecker(None)


def tokens(*special: str, **context: str) -> Tokens:
    return Tokens(dict(context), set(special) | {v for v in context.values()})


class FakeClassifier:
    """Stands in for B30: every text gets the same injection probability."""

    name = "fake"

    def __init__(self, value: float):
        self.value = value

    def score(self, texts):
        return [Score(self.value, t[:80], False) for t in texts]


def run_template(source: str, tok: Tokens | None = None, timeout: float = 30.0, classifier=None):
    t = TemplateInput("default", "tokenizer_config.json", "tokenizer_config.json → chat_template", source,
                      tok or tokens("<|im_start|>", "<|im_end|>", eos_token="<|im_end|>"))
    findings, _ = analyze(t, TextChecker(classifier), timeout)
    return findings


def rules(findings, min_severity=Severity.INFO) -> set[str]:
    return {f.rule for f in findings if f.severity >= min_severity}


def by_rule(findings, rule):
    return [f for f in findings if f.rule == rule]
