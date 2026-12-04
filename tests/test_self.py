"""The scanner's own files hold no literal invisible characters or look-alike letters: test samples are written as
\\u escapes, so the repo passes its own M2 check and GitHub shows no bidirectional-text warning."""

from pathlib import Path

from tuuf_scan.unicode import find_hidden

ROOT = Path(__file__).resolve().parent.parent


def test_repo_files_have_no_literal_hidden_characters():
    files = [p for d in ("src", "tests", "docs") for p in (ROOT / d).rglob("*") if p.suffix in (".py", ".md")]
    files += [ROOT / "README.md", ROOT / "pyproject.toml"]
    bad = []
    for p in files:
        text = p.read_text(encoding="utf-8")
        for h in find_hidden(text):
            bad.append(f"{p.relative_to(ROOT)}: {h.category} at {text.count(chr(10), 0, h.start) + 1}")
    assert not bad, bad
