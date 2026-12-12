"""#586 · where a workspace's notices go: `org_notifications.notify_address`, one rule at every send.

The policy PUT has judged only a CHANGED `notify_email` since L3 (both clients send the stored value back), so an
address saved before the check passes every save, and the three places that send to it (the escalation and breach
notices, and the member alerts that skip the workspace-level recipient) read it raw. A stored value that is not an
address now counts as none, as when none is set: the workspace contact hears. One rule decides what an address is,
the PUT's (`looks_like_email`). No database.
"""

from __future__ import annotations

import ast
import logging
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import org_notifications

APP = Path(__file__).resolve().parents[1] / "app"


def _policy(notify_email):
    return SimpleNamespace(notify_email=notify_email, org_id="o-1")


ORG = SimpleNamespace(contact_email="owner@corp.com", id="o-1")


def test_a_good_address_is_used():
    assert org_notifications.notify_address(_policy("alerts@corp.com"), ORG) == "alerts@corp.com"


@pytest.mark.parametrize("stored", [None, "", "   "])
def test_no_address_falls_back_to_the_contact(stored):
    assert org_notifications.notify_address(_policy(stored), ORG) == "owner@corp.com"


@pytest.mark.parametrize("stored", ["not-an-email", "alerts@corp", "@", "a@b"])
def test_a_malformed_address_counts_as_none_and_is_logged_without_itself(stored, caplog):
    with caplog.at_level(logging.WARNING, logger="foxy.org_notify"):
        assert org_notifications.notify_address(_policy(stored), ORG) == "owner@corp.com"
    assert any("notify_email" in r.getMessage() for r in caplog.records)
    assert stored not in caplog.text


def test_no_policy_and_no_workspace_is_nobody():
    assert org_notifications.notify_address(None, None) is None


def test_the_put_and_the_send_share_the_rule():
    src = (APP / "routers" / "policies.py").read_text(encoding="utf-8")
    assert "looks_like_email(" in src, "policies.update_policies judges an address with its own rule"


@pytest.mark.parametrize("rel,name", [("org_notifications.py", "send_escalation_notice"),
                                      ("org_notifications.py", "send_breach_notice"),
                                      ("user_notifications.py", "send_breach_alert")])
def test_every_send_asks_the_helper_and_reads_no_notify_email_itself(rel, name):
    tree = ast.parse((APP / rel).read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name)
    calls = {getattr(n.func, "attr", None) or getattr(n.func, "id", None)
             for n in ast.walk(fn) if isinstance(n, ast.Call)}
    reads = [n.lineno for n in ast.walk(fn) if isinstance(n, ast.Attribute) and n.attr == "notify_email"]
    assert "notify_address" in calls, f"{rel}:{name} does not ask notify_address"
    assert not reads, f"{rel}:{name} reads notify_email itself (line {reads})"


def test_a_malformed_address_is_warned_about_once_per_breach(caplog):
    """#592 · a breach reaches `notify_address` twice: the workspace notice (`send_breach_notice`), which sends to
    it, and the member alerts (`send_breach_alert`), which only skip that recipient. Both warned. The skip asks
    with `warn=False`: the same answer, no second line."""
    with caplog.at_level(logging.WARNING, logger="foxy.org_notify"):
        assert org_notifications.notify_address(_policy("not-an-email"), ORG, warn=False) == "owner@corp.com"
    assert caplog.records == []
    tree = ast.parse((APP / "user_notifications.py").read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "send_breach_alert")
    (call,) = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and getattr(n.func, "attr", None) == "notify_address"]
    assert [(k.arg, getattr(k.value, "value", None)) for k in call.keywords] == [("warn", False)]
