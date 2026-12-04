"""Patterns and the classifier behind one interface, so every scanner judges text the same way.

The classifier is optional (`--ml off`, or it could not be loaded); without it only the patterns speak. Scores are
cached by text, because the same system prompt or template text turns up in many files and probes.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import patterns
from .findings import Severity


@dataclass
class Verdict:
    matches: list[patterns.Match] = field(default_factory=list)
    score: float | None = None  # classifier probability of injection, None when there is no classifier
    excerpt: str = ""  # the window the classifier scored highest

    @property
    def pattern_severity(self) -> Severity:
        return patterns.strongest(self.matches)

    def flagged_by_ml(self, threshold: float) -> bool:
        return self.score is not None and self.score >= threshold

    def describe(self) -> str:
        parts = [f"{m.rule.tr} ({m.rule.id}): {m.text!r}" for m in self.matches]
        if self.score is not None:
            parts.append(f"sınıflandırıcı skoru {self.score:.3f}")
        return "; ".join(parts)


class TextChecker:
    def __init__(self, classifier=None, threshold: float = 0.3):
        self.classifier = classifier
        self.threshold = threshold
        self._scores: dict[str, tuple[float, str]] = {}

    @property
    def ml_name(self) -> str | None:
        return getattr(self.classifier, "name", None) if self.classifier else None

    def scores(self, texts: list[str]) -> list[tuple[float, str] | None]:
        if not self.classifier:
            return [None] * len(texts)
        todo = [t for t in dict.fromkeys(texts) if t not in self._scores and t.strip()]
        if todo:
            for t, s in zip(todo, self.classifier.score(todo)):
                self._scores[t] = (s.score, s.excerpt)
        return [self._scores.get(t) for t in texts]

    def check_many(self, texts: list[str], ml: bool = True, skip_rules: set[str] | None = None) -> list[Verdict]:
        scored = self.scores(texts) if ml else [None] * len(texts)
        out = []
        for t, s in zip(texts, scored):
            v = Verdict(patterns.match(t, skip=skip_rules))
            if s is not None:
                v.score, v.excerpt = s
            out.append(v)
        return out

    def check(self, text: str, ml: bool = True, skip_rules: set[str] | None = None) -> Verdict:
        return self.check_many([text], ml, skip_rules)[0]
