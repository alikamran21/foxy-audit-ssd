"""The frozen health word list behind `health_info`, and the matcher that reads it (L64, ruleset 2026.11.1).

`health_info` is emitted when a health term from this list AND an identifier label are found on the same side of a
call (`pii.detect_pii`; plans/l64-health-data.md D2). A medical word alone emits nothing.

THE LIST IS DATA, FROZEN BY NAME AND DIGEST
===========================================
Each list is a generated module (`v1.py`, written by `tools/health_terms/build.py`, never edited) holding the terms
as a compressed literal, their sha256, their counts by kind, the sources they were derived from, and the figures
measured on the health test set's held-out split. A ruleset records the list by NAME and DIGEST, the way it records
the classifier's weights (`injection_models`), so a row replays under the list that ran. A new list is a new
module and a new ruleset; an old one stays in the wheel.

THE MATCHER
===========
One linear pass: the text is cut into `[A-Za-z0-9]+` tokens (so "Parkinson's" is `parkinson s` and "x-ray" is
`x ray`, exactly as the list's own terms were cut), each folded A to Z only (never `str.lower` or `casefold`,
whose Unicode tables move between Python versions and would make a replay disagree). A term is whole tokens:
single words in a set, multi-word terms in a token trie whose depth is the longest term, so the work per token is
bounded and nothing is a regex alternation over the list. An acronym line (`=COPD`) matches its token in upper
case only, so `COPD` is a term and `copd` is not.
"""

from __future__ import annotations

import base64
import hashlib
import re
import zlib

from . import v1

_REGISTRY = {v1.NAME: v1}
CURRENT = v1.NAME

#: The tokeniser, recorded in the ruleset definition: what a "token" is decides what can match.
TOKEN_RE = re.compile(r"[A-Za-z0-9]+")
#: How a token is compared, recorded as `fold` and `acronyms`. The replay refuses a definition recording anything
#: else (L64 rework 2, RW10), as it refuses an unknown word list.
FOLD = "ascii"
ACRONYM_CASE = "upper-case only"
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_END = ""


def get(name: str):
    """The list module registered under `name`; `KeyError` when this build does not carry it."""
    return _REGISTRY[name]


def current():
    return _REGISTRY[CURRENT]


def names() -> list:
    return sorted(_REGISTRY)


def text_of(module) -> str:
    """The list's text: one term per line, an acronym line starting `=`."""
    return zlib.decompress(base64.b85decode(module.TERMS_B85)).decode("utf-8")


def fold(text: str) -> str:
    return text.translate(_ASCII_LOWER)


class Matcher:
    """Whole-token matching of one list. Built once per list; read-only after."""

    __slots__ = ("_words", "_acronyms", "_trie")

    def __init__(self, text: str) -> None:
        self._words, self._acronyms, self._trie = set(), set(), {}
        for line in text.splitlines():
            if not line:
                continue
            if line.startswith("="):
                self._acronyms.add(line[1:])
                continue
            tokens = line.split(" ")
            if len(tokens) == 1:
                self._words.add(tokens[0])
                continue
            node = self._trie
            for token in tokens:
                node = node.setdefault(token, {})
            node[_END] = True

    def _scan(self, text: str, first: bool) -> list:
        found = []
        tokens = [(m.start(), m.end(), m.group()) for m in TOKEN_RE.finditer(text)]
        folded = [fold(raw) for _s, _e, raw in tokens]
        count = len(tokens)
        for i in range(count):
            start, end, raw = tokens[i]
            hit = None
            if raw in self._acronyms or folded[i] in self._words:
                hit = end
            node = self._trie.get(folded[i])
            j = i + 1
            while node is not None:
                if _END in node:
                    hit = tokens[j - 1][1] if hit is None else max(hit, tokens[j - 1][1])
                if j >= count:
                    break
                node = node.get(folded[j])
                j += 1
            if hit is not None:
                found.append((start, hit))
                if first:
                    return found
        return found

    def first(self, text: str):
        """The (start, end) of the first term in `text`, or None. Stops at the first."""
        found = self._scan(text, True)
        return found[0] if found else None

    def spans(self, text: str) -> list:
        """Every term's (start, end), by start; for `introspect.replay`, which shows the customer the spans."""
        return self._scan(text, False)


_MATCHERS: dict = {}


def matcher_for(module) -> Matcher:
    """The matcher for a list module, built once, after its text is checked against the digest it states."""
    key = (module.NAME, module.TERMS_SHA256)
    cached = _MATCHERS.get(key)
    if cached is None:
        text = text_of(module)
        if hashlib.sha256(text.encode("utf-8")).hexdigest() != module.TERMS_SHA256:
            raise ValueError("the health word list %s does not hash to the digest it states; a frozen list "
                             "module was edited" % module.NAME)
        cached = _MATCHERS[key] = Matcher(text)
    return cached


def matcher() -> Matcher:
    """The current list's matcher."""
    return matcher_for(current())
