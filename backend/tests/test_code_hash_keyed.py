"""#589 · every emailed code `mfa.py` stores is a KEYED hash, never a plain SHA-256 of six digits.

A six-digit code has a million values, so a plain SHA-256 of it is reversed by trying them all in well under a
second: anyone who could read a code table (a database role, a backup, a snapshot) could confirm a live staff
step-up. `mfa.hash_code` is the one hasher for every purpose (the sign-in codes and their challenges, customer and
staff; the step-up, MFA-enable and key-regeneration rows; the desktop handoff's code), and it is now HMAC-SHA-256
under the server's API_KEY_PEPPER with a fixed label, so the database alone recovers nothing.

No bridge for codes in flight (MAIN's call, 2026-10-20): a hash written before the deploy, a plain SHA-256, no longer
matches, so a code sent in the five minutes before the restart is refused and the person asks for a new one. These
tests run without a database.
"""

from __future__ import annotations

import ast
import hashlib
import hmac
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app import mfa
from app.config import get_settings

APP = Path(__file__).resolve().parents[1] / "app"
#: The label the code hash is derived under. Pinned here on purpose: changing it in `mfa.py` makes every code in
#: flight unmatchable, which only a deploy note should ever do. It opens with 0xff, a byte no UTF-8 text contains.
LABEL = b"\xfffoxy-audit emailed code v1:"
CODES = ["000000", "123456", "999999", "424242"]


def _keyed(pepper: str, code: str) -> str:
    return hmac.new(pepper.encode("utf-8"), LABEL + code.encode("utf-8"), hashlib.sha256).hexdigest()


@pytest.fixture
def pepper(monkeypatch):
    monkeypatch.setattr(get_settings(), "api_key_pepper", "pepper-for-589")
    return "pepper-for-589"


@pytest.mark.parametrize("code", CODES)
def test_a_code_is_never_stored_as_its_plain_sha256(pepper, code):
    assert mfa.hash_code(code) != hashlib.sha256(code.encode("utf-8")).hexdigest()


@pytest.mark.parametrize("code", CODES)
def test_a_code_is_hmac_sha256_under_the_pepper_and_the_label(pepper, code):
    assert mfa.hash_code(code) == _keyed(pepper, code)


def test_the_hash_moves_with_the_pepper(monkeypatch):
    monkeypatch.setattr(get_settings(), "api_key_pepper", "pepper-one")
    one = mfa.hash_code("123456")
    monkeypatch.setattr(get_settings(), "api_key_pepper", "pepper-two")
    assert mfa.hash_code("123456") != one, "the database alone must not be enough to reverse a code"


def test_no_text_hashed_under_the_pepper_can_stand_in_for_a_code_hash(pepper):
    """Security review of #589: `auth.hash_key` is HMAC-SHA-256 under the same pepper with no label, and it is applied
    to text a stranger chooses (the traffic middleware hashes every request's User-Agent, unauthenticated). With an
    ASCII label, a User-Agent of `<label>123456` stored `hash_code("123456")` in `traffic_events`, so a million
    requests planted the whole table for a database reader. The label opens with 0xff, which no UTF-8 encoding of any
    text contains, so no `hash_key` input is a code hash's message."""
    import inspect

    from app.auth import hash_key
    assert LABEL.startswith(b"\xff")
    for code in CODES:
        planted = LABEL[1:].decode("ascii") + code
        assert hash_key(planted) != mfa.hash_code(code), "a User-Agent can plant this code's hash"
        assert hash_key(LABEL.decode("latin-1") + code) != mfa.hash_code(code)
    # The property rests on hash_key encoding its text as STRICT UTF-8 (no `errors=`, so a lone surrogate raises
    # rather than becoming a 0xff byte): read from hash_key itself (code review).
    src = inspect.getsource(hash_key)
    assert 'token.encode("utf-8")' in src and "errors" not in src, "hash_key no longer encodes strict UTF-8"


def test_the_hash_still_fits_every_code_column(pepper):
    """`String(64)` on every code column: the keyed hash is 64 hex characters too, so no migration."""
    value = mfa.hash_code("123456")
    assert len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def test_a_code_and_a_challenge_still_match_their_own_hash(pepper):
    later = datetime.now(timezone.utc) + timedelta(minutes=5)
    assert mfa.code_matches(mfa.hash_code("123456"), later, "123456")
    assert not mfa.code_matches(mfa.hash_code("123456"), later, "123457")
    challenge = mfa.new_challenge()
    assert mfa.challenge_matches(mfa.hash_code(challenge), challenge)


def test_a_hash_written_before_the_deploy_no_longer_matches(pepper):
    """No bridge (MAIN's call): the old plain SHA-256 of a code in flight is refused like a wrong code."""
    later = datetime.now(timezone.utc) + timedelta(minutes=5)
    old = hashlib.sha256(b"123456").hexdigest()
    assert not mfa.code_matches(old, later, "123456")
    challenge = mfa.new_challenge()
    assert not mfa.challenge_matches(hashlib.sha256(challenge.encode("utf-8")).hexdigest(), challenge)


#: Where an emailed code or a login challenge is kept.
_CODE_COLUMNS = {"mfa_code_hash", "code_hash", "mfa_challenge_hash"}
#: Not an emailed code: a campaign's offer code is typed by no one who was emailed it, and is already an HMAC
#: under the pepper (`billing._offer_code_hash`); `test_code_census.py` leaves it out for the same reason.
_NOT_EMAILED = {"EvaluationCampaign"}


def _writes(tree: ast.AST):
    """Every value written to a code column: `x.<col> = v` and `Model(<col>=v)`."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Attribute) and target.attr in _CODE_COLUMNS:
                    yield node.lineno, target.attr, node.value
        elif isinstance(node, ast.Call) and getattr(node.func, "id", None) not in _NOT_EMAILED:
            for kw in node.keywords:
                if kw.arg in _CODE_COLUMNS:
                    yield node.lineno, kw.arg, kw.value


def _through_the_one_hasher(value: ast.AST) -> bool:
    if isinstance(value, ast.Constant) and value.value is None:
        return True                                     # clearing a code
    return (isinstance(value, ast.Call)
            and (getattr(value.func, "attr", None) == "hash_code" or getattr(value.func, "id", None) == "hash_code"))


def test_every_code_column_is_written_through_hash_code_or_cleared():
    """One hasher for every purpose: no writer in backend/app stores a code or a challenge any other way."""
    offenders, seen = [], 0
    for path in sorted(APP.rglob("*.py")):
        rel = path.relative_to(APP.parent).as_posix()
        if rel.startswith("app/bundled/"):
            continue
        for lineno, col, value in _writes(ast.parse(path.read_text(encoding="utf-8"))):
            seen += 1
            if not _through_the_one_hasher(value):
                offenders.append(f"{rel}:{lineno} {col} = {ast.unparse(value)}")
    assert seen >= 8, f"the scan found only {seen} writes to a code column; it is no longer seeing them"
    assert not offenders, "a code column written without mfa.hash_code:\n  " + "\n  ".join(offenders)
