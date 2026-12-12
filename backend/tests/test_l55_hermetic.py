"""L55 · Live proof's surfaces, the parts that need no database (f5-live-proof.md, Amendment 3).

- #671 (4): the backup runbook says an impossible date in the drill's pass line fails `restore`, and so does a pass
  time more than an hour ahead.
- D10: the proof thread's first pass waits one usage interval, so `run_once` (started with it) has recorded its steps
  before `retention` reads them; a deploy that adds a purge step does not turn `retention` red for one pass.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

BACKEND = Path(__file__).resolve().parents[1]


def test_the_backup_runbook_says_an_impossible_date_and_a_future_pass_time_fail():
    runbook = (BACKEND.parent / "deploy" / "BACKUP_RUNBOOK.md").read_text(encoding="utf-8")
    flat = " ".join(runbook.split())
    assert "an impossible date" in flat, "the runbook does not say an impossible date in the pass line fails"
    assert "more than an hour ahead" in flat, "the runbook does not say a pass time over an hour ahead fails"


def test_the_proof_thread_waits_one_usage_interval_before_its_first_pass(monkeypatch):
    from app import proof
    slept = {"s": 0.0, "at_first_pass": None}
    stopping = {"flag": False}

    def fake_pass(settings):
        slept["at_first_pass"] = slept["s"]
        stopping["flag"] = True

    def fake_sleep(seconds):
        slept["s"] += seconds

    monkeypatch.setattr(proof, "run_pass", fake_pass)
    monkeypatch.setattr(proof.time, "sleep", fake_sleep)
    proof.proof_loop(stopping, SimpleNamespace(usage_rollup_interval=300))
    assert slept["at_first_pass"] == 300, slept


def _luminance(hex_colour: str) -> float:
    c = [int(hex_colour.lstrip("#")[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    c = [v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4 for v in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def _ratio(a: str, b: str) -> float:
    x, y = _luminance(a), _luminance(b)
    return (max(x, y) + 0.05) / (min(x, y) + 0.05)


def test_the_shared_proof_pages_words_and_state_chips_read_and_stand_off_the_card():
    """L55 · the share link's page (`routers/proof.py`): every word on its card or its fill at 4.5:1, and each state
    chip's EDGE (its own ink, `border:1px solid currentColor`) at 3:1 on the card, because the chip fills are washes
    that stand only 1.1:1 off the card and would vanish on their own."""
    import re
    from app.routers import proof as page
    css = page._PAGE_STYLE
    tok = dict(re.findall(r"--([a-z]+):(#[0-9a-f]{6})", css))
    card = tok["card"]
    for word in ("ink", "muted", "fox"):
        assert _ratio(tok[word], card) >= 4.5, (word, _ratio(tok[word], card))
    for ink, fill in (("ok", "okbg"), ("bad", "badbg"), ("grey", "greybg")):
        assert _ratio(tok[ink], tok[fill]) >= 4.5, (ink, fill)
        assert _ratio(tok[ink], card) >= 3.0, (ink, "edge on the card")
    assert "border:1px solid currentColor" in css[css.index(".chip{"):css.index("}", css.index(".chip{"))]


def test_the_proof_thread_stops_during_its_first_wait(monkeypatch):
    from app import proof
    calls = []
    stopping = {"flag": False}

    def fake_sleep(seconds):
        stopping["flag"] = True

    monkeypatch.setattr(proof, "run_pass", lambda settings: calls.append(1))
    monkeypatch.setattr(proof.time, "sleep", fake_sleep)
    proof.proof_loop(stopping, SimpleNamespace(usage_rollup_interval=300))
    assert calls == []
