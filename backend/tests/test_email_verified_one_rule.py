"""#580 · one rule for `email_verified`, at both doors that read an identity provider's claims.

Google sign-in refused `verified not in (True, "true")`, which let `1` (and `1.0`) through, because `1 == True` in
Python; company SSO refused them (`verified is True or verified == "true"`). Both now ask `oidc.email_verified`: the
JSON `true` (OIDC Core 5.1) or the string "true" some providers send, and nothing else. Google's ID tokens carry the
JSON `true`, so no real Google user is affected. No database.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from app import oidc

ROUTERS = Path(__file__).resolve().parents[1] / "app" / "routers"


@pytest.mark.parametrize("value", [True, "true"])
def test_the_json_true_and_the_string_true_are_verified(value):
    assert oidc.email_verified({"email_verified": value}) is True


@pytest.mark.parametrize("value", [1, 1.0, "1", "True", "TRUE", "yes", False, "false", 0, None, [], {}],
                         ids=lambda v: repr(v))
def test_nothing_else_is(value):
    assert oidc.email_verified({"email_verified": value}) is False


def test_a_missing_claim_is_not_verified():
    assert oidc.email_verified({}) is False


@pytest.mark.parametrize("router", ["auth_google.py", "sso.py"])
def test_both_doors_ask_the_one_helper_and_compare_nothing_themselves(router):
    tree = ast.parse((ROUTERS / router).read_text(encoding="utf-8"))
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", None) == "email_verified"
             and getattr(n.func.value, "id", None) == "oidc"]
    assert calls, f"{router} does not ask oidc.email_verified"
    reads = [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and n.value == "email_verified"]
    assert not reads, f"{router} still reads the claim itself (line {reads[0].lineno})" if reads else ""
