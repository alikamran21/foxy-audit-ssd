"""#586 · the operator alert lives in one helper, `notify.alert_operators_once`, not in three hand copies.

The staff chain's break (`usage._alert_admin_chain_break`), a missed backup (`backup_check.notify_if_backup_stale`)
and an anchoring stall (`anchor.notify_if_anchoring_stalled`) each wrote the same steps by hand: compare a durable
`ops.` marker, broadcast a critical staff "system" notice, write the marker, commit, then send the ALERT_EMAIL
message. A fourth alert copied from one of them could drop a step (the marker written after the email, or no marker
at all, so it pages every pass). Each caller now keeps its own words and log line and hands the rest to the helper.
This census reads the source; no database.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[1] / "app"
CALLERS = [("usage.py", "_alert_admin_chain_break"), ("backup_check.py", "notify_if_backup_stale"),
           ("anchor.py", "notify_if_anchoring_stalled"),
           # L52 · C and D4 (#662 item 4): a refund's cancel that failed for 48 hours; a purchase no price matches
           ("refund_cancels.py", "_alert_cancel_failed"), ("routers/billing.py", "_alert_unpriced_purchase")]
#: the steps the helper owns
STEPS = {"broadcast", "set_marker", "send_email", "layout"}


def _function(rel: str, name: str) -> ast.FunctionDef:
    tree = ast.parse((APP / rel).read_text(encoding="utf-8"))
    return next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name)


def _called(fn: ast.FunctionDef) -> set[str]:
    return {getattr(n.func, "attr", None) or getattr(n.func, "id", None)
            for n in ast.walk(fn) if isinstance(n, ast.Call)}


@pytest.mark.parametrize("rel,name", CALLERS)
def test_each_alert_hands_its_steps_to_the_one_helper(rel, name):
    called = _called(_function(rel, name))
    assert "alert_operators_once" in called, f"{rel}:{name} does not use notify.alert_operators_once"
    assert not called & STEPS, f"{rel}:{name} still does {sorted(called & STEPS)} by hand"


@pytest.mark.parametrize("rel,name", CALLERS)
def test_each_caller_hands_its_log_line_over_to_be_written_first(rel, name):
    """Code review of #586: the log line moved after the notice's commit, so a broadcast or a commit that failed lost
    the only record of the incident at the moment the alert channel itself was down. Each caller passes it as
    `announce`, which the helper writes before anything else can fail."""
    fn = _function(rel, name)
    call = next(n for n in ast.walk(fn) if isinstance(n, ast.Call)
                and (getattr(n.func, "attr", None) or getattr(n.func, "id", None)) == "alert_operators_once")
    assert "announce" in {kw.arg for kw in call.keywords}, f"{rel}:{name} logs after the alert, not before"


def test_the_announcement_is_written_even_when_the_notice_fails(monkeypatch):
    from app import notify, platform_config
    monkeypatch.setattr(platform_config, "get_marker", lambda db, key: None)

    def broken(*a, **k):
        raise RuntimeError("the notice could not be staged")

    monkeypatch.setattr(notify, "broadcast", broken)
    said = []
    with pytest.raises(RuntimeError):
        notify.alert_operators_once(object(), "", marker="ops.x", key="k", title="t", body="b", preheader="p",
                                    subject="s", target_type="x", announce=lambda: said.append("logged"))
    assert said == ["logged"]


def test_an_incident_already_alerted_announces_nothing(monkeypatch):
    from app import notify, platform_config
    monkeypatch.setattr(platform_config, "get_marker", lambda db, key: "k")
    said = []
    assert notify.alert_operators_once(object(), "", marker="ops.x", key="k", title="t", body="b", preheader="p",
                                       subject="s", target_type="x", announce=lambda: said.append(1)) is False
    assert said == []


def test_the_helper_does_every_step_once_in_order():
    """Marker check, the caller's log line, notice, marker, commit, then the email: the marker is written with the
    notice, so a restarted worker does not page again, and an email that fails does not undo either."""
    fn = _function("notify.py", "alert_operators_once")
    wanted = ["get_marker", "announce", "broadcast", "set_marker", "commit", "send_email"]
    calls = sorted((n for n in ast.walk(fn) if isinstance(n, ast.Call)), key=lambda n: (n.lineno, n.col_offset))
    names = [getattr(n.func, "attr", None) or getattr(n.func, "id", None) for n in calls]
    assert [n for n in names if n in wanted] == wanted, names
