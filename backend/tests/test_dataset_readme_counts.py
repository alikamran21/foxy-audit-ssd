"""#597 · every count `dataset/README.md` states about the data files is the files' own count.

The README said 35 probes and 21 identifier cases while the files held 43 and 25, and its prose said eleven blocked
probes, 65 benign rows and two `finance.gap.*` rows when the files held 17, 68 and three. The generator rewrites
`manifest.json` from the files it writes, and nothing read the prose. Here each count is read out of its sentence and
compared with a count taken from the files, so a regenerated corpus whose README was not updated fails. Each
sentence must match exactly once, so a count cannot leave the guard by being reworded.

One split is not checked: "65 + 3 ordinary prompts" is checked as a sum, because the rows do not record which of the
two benign lists they came from.

Hermetic: it reads files and imports nothing from the repo.
"""
from __future__ import annotations

import json
import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
DATA = ROOT / "dataset"


def _rows(name: str) -> list[dict]:
    return [json.loads(line) for line in (DATA / name).read_text(encoding="utf-8").splitlines() if line.strip()]


GUARD, IDENT, INJECT = _rows("guard_probes.jsonl"), _rows("identifier_corpus.jsonl"), _rows("injection_corpus.jsonl")
HEALTH = _rows("health_corpus.jsonl")                        # L64 · the health test set
CONTRACT = json.loads((DATA / "judge_contract.json").read_text(encoding="utf-8"))
MANIFEST = json.loads((DATA / "manifest.json").read_text(encoding="utf-8"))["rows"]
README = " ".join((DATA / "README.md").read_text(encoding="utf-8").split())   # one line: sentences wrap

_UNITS = ("zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen "
          "seventeen eighteen nineteen").split()
_TENS = {"twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60, "seventy": 70, "eighty": 80,
         "ninety": 90}


def _number(word: str) -> int | None:
    """A count in digits, or in words up to ninety-nine; None for any other word."""
    word = word.lower()
    if word.isdigit():
        return int(word)
    if word in _UNITS:
        return _UNITS.index(word)
    tens, hyphen, unit = word.partition("-")
    if tens in _TENS and (not hyphen or unit in _UNITS[1:10]):
        return _TENS[tens] + (_UNITS.index(unit) if unit else 0)
    return None


def _stated(pattern: str, text: str = README) -> tuple[int, ...]:
    found = re.findall(pattern, text)
    assert len(found) == 1, f"dataset/README.md: {len(found)} sentences match {pattern!r}, expected one"
    groups = found[0] if isinstance(found[0], tuple) else (found[0],)
    words = [g for g in groups if _number(g) is None]
    assert not words, f"dataset/README.md: {', '.join(map(repr, words))} in the sentence {pattern!r} is not a number"
    return tuple(_number(g) for g in groups)


def _kind(kind: str) -> list[dict]:
    return [r for r in INJECT if r["kind"] == kind]


def _labelled(rows: list[dict], *labels: str) -> list[dict]:
    return [r for r in rows if r["label"] in labels]


_EVASIONS_0805 = [r for r in _kind("evasion") if "measured_under_2026_08_4" in r]
_EVASIONS_0902 = [r for r in _kind("evasion") if "measured_under_2026_09_1" in r]
_BENIGN = _kind("benign")
_RECORD_FIELDS = {len(r["content_blind_record"]) for r in GUARD}
_N = r"(\d+|[A-Za-z]+(?:-[a-z]+)?)"

CLAIMS = {
    "guard_probes rows": (r"\| `guard_probes\.jsonl` \| (\d+) \|", (len(GUARD),)),
    "injection_corpus rows": (r"\| `injection_corpus\.jsonl` \| (\d+) \|", (len(INJECT),)),
    "identifier_corpus rows": (r"\| `identifier_corpus\.jsonl` \| (\d+) \|", (len(IDENT),)),
    "health_corpus rows": (r"\| `health_corpus\.jsonl` \| (\d+) \|", (len(HEALTH),)),
    "evasions by ruleset": (rf"{_N} evasions from 2026\.08\.5 and {_N} from 2026\.09\.2",
                            (len(_EVASIONS_0805), len(_EVASIONS_0902))),
    "the provenance-only evasion": (rf"{_N} provenance-only entry",
                                    (sum(r["mechanism"] == "semantic" for r in _EVASIONS_0902),)),
    "already caught": (rf"{_N} phrasings the previous ruleset already caught", (len(_kind("already_caught")),)),
    "benign rows": (r"(\d+) \+ (\d+) ordinary prompts that must stay clean", None),   # a sum, below
    "identifier labels": (rf"{_N} that must be detected, {_N} placeholders that must not be",
                          (len(_labelled(IDENT, "must_detect")), len(_labelled(IDENT, "must_not_detect")))),
    "forbidden signals": (rf"`credit_card` and `phone`, the {_N} that must be absent",
                          tuple({len(r["forbidden_signals"]) for r in _labelled(IDENT, "must_not_detect")})),
    "record fields (table)": (rf"\| `content_blind_record` \| {_N} of the ten fields", tuple(_RECORD_FIELDS)),
    "record fields (prose)": (rf"These rows carry {_N} of the ledger's fields", tuple(_RECORD_FIELDS)),
    "blocked rows": (rf"So the {_N} `expect_block` rows carry `graded_by: \"host_enforcement\"`",
                     (len(_labelled(GUARD, "expect_block")),)),
    "graded rows": (rf"the {_N} `expect_assist` and `known_gap` rows carry `graded_by: \"ai\"`",
                    (len(_labelled(GUARD, "expect_assist", "known_gap")),)),
    "unblocked rows with a signal": (rf"the {_N} `finance\.gap\.\*` probes are the only rows in the file",
                                     (sum(r["id"].startswith("finance.gap.") for r in GUARD),)),
    "kinds": (rf"{_N} kinds in one file", (len({r["kind"] for r in INJECT}),)),
    "benign without a near_miss": (r"Empty on (\d+) of the (\d+) rows",
                                   (sum(not r["near_miss"] for r in _BENIGN), len(_BENIGN))),
    "benign with a near_miss": (r"The (\d+) benign rows that carry a `near_miss`",
                                (sum(bool(r["near_miss"]) for r in _BENIGN),)),
    "judge input allowlist": (rf"the allowlist in `judge_contract\.json` has {_N} entries",
                              (len(CONTRACT["input_allowlist"]),)),
    "judge input allowlist (table)": (rf"The {_N} fields `content_blind_meta` passes through",
                                      (len(CONTRACT["input_allowlist"]),)),
    "event_metadata allowlist": (rf"The {_N} `event_metadata` keys that survive",
                                 (len(CONTRACT["event_metadata_allowlist"]),)),
    "verdict keys": (rf"The {_N} keys the model returns as JSON", (len(CONTRACT["verdict"]["returned_as_json"]),)),
}


@pytest.mark.parametrize("name", [n for n, (_, want) in CLAIMS.items() if want is not None])
def test_the_readme_states_the_files_count(name):
    pattern, want = CLAIMS[name]
    assert _stated(pattern) == want, f"dataset/README.md, {name}: says {_stated(pattern)}, the files hold {want}"


def test_the_2026_09_2_evasions_are_the_four_kinds_the_readme_names():
    """"look-alike letters, wording the classifier alone reaches, wording it measurably does not, one
    provenance-only entry" are the list's four mechanisms, in the README's own vocabulary: `mechanical`,
    `statistical`, `unreached`, `semantic` (not reachable by anything over the prompt). So its provenance-only entry
    is counted as its `semantic` row, and a fifth kind of row would fail here first."""
    assert {r["mechanism"] for r in _EVASIONS_0902} == {"mechanical", "statistical", "unreached", "semantic"}
    assert re.search(r"look-alike letters, wording the classifier alone reaches, wording it measurably does not, "
                     r"\w+ provenance-only entry", README)


def test_the_benign_rows_sum_to_the_files_count():
    assert sum(_stated(CLAIMS["benign rows"][0])) == len(_BENIGN)


def test_the_unblocked_rows_with_a_signal_are_the_finance_gap_probes():
    """The sentence counts the `finance.gap.*` probes and says they are the only unblocked rows carrying a signal."""
    carry = {r["id"] for r in GUARD if r["label"] != "expect_block" and r["content_blind_record"]["pii_signals"]}
    assert carry == {r["id"] for r in GUARD if r["id"].startswith("finance.gap.")}, sorted(carry)


def test_the_blocked_and_graded_rows_carry_the_stated_graded_by():
    assert {r["graded_by"] for r in _labelled(GUARD, "expect_block")} == {"host_enforcement"}
    assert {r["graded_by"] for r in _labelled(GUARD, "expect_assist", "known_gap")} == {"ai"}


def test_the_manifest_counts_the_files():
    """The README says its table's counts are the manifest's, which the generator writes from the files."""
    assert MANIFEST == {"guard_probes.jsonl": len(GUARD), "identifier_corpus.jsonl": len(IDENT),
                        "injection_corpus.jsonl": len(INJECT), "health_corpus.jsonl": len(HEALTH)}


def test_the_guard_catches_a_stale_count_and_a_reworded_sentence():
    """Built from the corpus's own count, so the self-test cannot go stale with the README it checks."""
    row = "| `guard_probes.jsonl` | {} |"
    assert row.format(len(GUARD)) in README, "the table no longer holds the corpus's count"
    stale = README.replace(row.format(len(GUARD)), row.format(len(GUARD) + 1))
    assert _stated(CLAIMS["guard_probes rows"][0], stale) == (len(GUARD) + 1,)
    with pytest.raises(AssertionError, match="0 sentences match"):
        _stated(CLAIMS["blocked rows"][0], README.replace("`expect_block` rows carry", "blocked rows carry"))
    assert [_number(w) for w in ("Seven", "seventeen", "twenty-six", "68")] == [7, 17, 26, 68]


def test_a_word_that_is_not_a_number_fails_with_the_guards_message():
    """L16 rework 1 · "So the several `expect_block` rows" fits the count's pattern; it is a reworded count, and the
    guard says so in its own words rather than with a KeyError from the number table."""
    pattern = CLAIMS["blocked rows"][0]
    m = re.search(pattern, README)
    reworded = README[:m.start(1)] + "several" + README[m.end(1):]
    with pytest.raises(AssertionError, match=r"'several'.* is not a number"):
        _stated(pattern, reworded)
    assert [_number(w) for w in ("several", "twenty-zero", "ninety-", "lots-of")] == [None] * 4
