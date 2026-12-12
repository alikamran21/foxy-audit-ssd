"""The SDK's source must parse on every Python it declares: `requires-python >=3.9`, with classifiers for 3.9 to 3.11.

L58 rework 1, R1 (foxy-extras plans/features-2027/f1-inspector.md, 5.7). CI and this laptop run Python 3.12 and 3.13
only, and since PEP 701 (3.12) an f-string's expression part may hold a backslash, reuse the f-string's own quote,
hold a comment or span lines. Before 3.12 each is a `SyntaxError` at import. `inspector/report.py` (now `output.py`) shipped two such
lines at `c6440f8c`, and every suite passed.

`ast.parse(..., feature_version=(3, 9))` does not catch them: CPython's parser takes PEP 701 f-strings whatever the
feature version (measured on 3.13.5, 2026-11-11). So this file reads the tokens: from 3.12, `tokenize` splits an
f-string into its literal and expression parts, and each pre-3.12 rule is checked on the expression parts. It stands
in for running the suite on 3.9 to 3.11, which needs an interpreter this laptop does not have and the owner's word
to install one.
"""
from __future__ import annotations

import ast
import io
import pathlib
import sys
import tokenize

import pytest

SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
needs_312 = pytest.mark.skipif(sys.version_info < (3, 12),
                               reason="before 3.12 an f-string is one token, and a file breaking these rules "
                                      "fails to import, which every other test sees")


def _quote(token: str) -> str:
    body = token.lstrip("rRbBuUfF")
    return body[:3] if body[:3] in ('"""', "'''") else body[:1]


def _ends(quote: str, enclosing: list) -> bool:
    """Would ``quote`` have ended one of the enclosing f-strings before 3.12?"""
    return any(quote == e or (len(e) == 1 and quote[0] == e) for e in enclosing)


def violations(text: str) -> list:
    """(line, rule) for each part of an f-string that Python 3.9 to 3.11 refuses."""
    out: list = []
    stack: list = []                     # the quote of each f-string the tokens are inside
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        line = tok.start[0]
        if tok.type == tokenize.FSTRING_START:
            quote = _quote(tok.string)
            if stack and _ends(quote, stack):
                out.append((line, "a nested f-string reuses an enclosing f-string's quote"))
            stack.append(quote)
        elif tok.type == tokenize.FSTRING_END:
            stack.pop()
        elif not stack:
            continue
        elif tok.type == tokenize.FSTRING_MIDDLE:
            if len(stack) > 1 and "\\" in tok.string:
                out.append((line, "a backslash in an expression part"))
        elif tok.type == tokenize.STRING:
            if "\\" in tok.string:
                out.append((line, "a backslash in an expression part"))
            if _ends(_quote(tok.string), stack):
                out.append((line, "an expression part reuses the f-string's quote"))
        elif tok.type == tokenize.COMMENT:
            out.append((line, "a comment in an expression part"))
        elif tok.type in (tokenize.NL, tokenize.NEWLINE) and len(stack[-1]) == 1:
            out.append((line, "a line break in a single-quoted f-string's expression part"))
    return out


@needs_312
@pytest.mark.parametrize("source, rule", [
    ("x = f'<td{\" class=\\\"off\\\"\" if a else \"\"}>'\n", "a backslash in an expression part"),
    ('x = f"{d["k"]}"\n', "an expression part reuses the f-string's quote"),
    ("x = f'''{d['''k''']}'''\n", "an expression part reuses the f-string's quote"),
    ('x = f"{f"{a}"}"\n', "a nested f-string reuses an enclosing f-string's quote"),
    ("x = f'{f\"{chr(10)}\\n\"}'\n", "a backslash in an expression part"),
    ("x = f'{a  # note\n}'\n", "a comment in an expression part"),
    ("x = f'{a +\nb}'\n", "a line break in a single-quoted f-string's expression part"),
])
def test_the_guard_finds_each_rule_python_3_9_holds(source, rule):
    assert rule in {r for _, r in violations(source)}, violations(source)


@needs_312
@pytest.mark.parametrize("source", [
    "x = f'<td{off if a else \"\"}>'\n",
    'x = f"{d[\'k\']}"\n',
    'x = f"""{d["k"]}"""\n',
    "x = f'{a!r:>{width}} \\n {b}'\n",
    "x = f'''{a +\nb}'''\n",
    "x = '{\"a\": 1}' + f'{a}'\n",
])
def test_the_guard_passes_what_python_3_9_accepts(source):
    assert violations(source) == []


def _sources() -> list:
    files = sorted(SRC.rglob("*.py"))
    assert len(files) > 40, "the sweep found the SDK's source"
    return files


def test_every_sdk_source_file_parses_with_python_3_9_grammar():
    """`feature_version` catches what it can: a `match` statement, a parenthesised `with`, and the like."""
    for path in _sources():
        ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 9))


@needs_312
def test_no_sdk_source_file_has_an_f_string_python_3_9_refuses():
    found = {f"{p.relative_to(SRC).as_posix()}:{line}: {rule}"
             for p in _sources() for line, rule in violations(p.read_text(encoding="utf-8"))}
    assert not found, "\n".join(sorted(found))
