"""L27 · #614 · every 401 that says a session is gone raises `auth.SessionGone`, so it carries `code: session_gone`.

MAIN's D3 (a): both pages key on the code alone, so a 401 written with one of the four sentences that forgets the code
would end the redirect silently, the very failure the code was added to prevent. READ, not grepped: every `raise` in
`backend/app` is parsed, and every one that answers 401 with one of the four sentences must be a `SessionGone`. The
sentences are the ones the pages matched before L27 and the desktop still matches one of (`SESSION_EXPIRED_DETAIL`).
A planted copy proves the reading; a floor proves it reads the real sites.

    python -m pytest backend/tests/test_l27_session_gone_raises.py -q
"""
from __future__ import annotations

import ast
import pathlib

APP = pathlib.Path(__file__).resolve().parents[1] / "app"
FOUR = {"Not authenticated", "Session expired or revoked", "Session user no longer exists", "Account disabled"}


def _raises(src: str, path: str = "<planted>") -> list[tuple[str, int, str, str]]:
    """(file, line, the exception's name, its detail) for every `raise X(...)` answering 401 with a literal detail."""
    out = []
    for node in ast.walk(ast.parse(src)):
        if not (isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call)):
            continue
        call = node.exc
        name = call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", "")
        kw = {k.arg: k.value for k in call.keywords}
        status = kw.get("status_code", call.args[0] if call.args else None)
        detail = kw.get("detail", call.args[1] if len(call.args) > 1 else None)
        # SessionGone takes the sentence alone (its status is 401)
        if name == "SessionGone":
            status = ast.Constant(401)
            detail = kw.get("detail", call.args[0] if call.args else None)
        if isinstance(status, ast.Constant) and status.value == 401 and isinstance(detail, ast.Constant):
            out.append((path, node.lineno, name, detail.value))
    return out


def _app_sites() -> list:
    return [s for f in sorted(APP.rglob("*.py"))
            for s in _raises(f.read_text(encoding="utf-8"), str(f.relative_to(APP)))]


def test_every_dead_session_401_raises_session_gone():
    wrong = [f"{p}:{n} raises {name}({d!r})" for p, n, name, d in _app_sites() if d in FOUR and name != "SessionGone"]
    assert wrong == [], "a session-gone 401 without the code: %s" % wrong


def test_session_gone_says_only_the_four_sentences():
    other = [f"{p}:{n} {d!r}" for p, n, name, d in _app_sites() if name == "SessionGone" and d not in FOUR]
    assert other == [], "SessionGone with a sentence the pages and the desktop never read: %s" % other


def test_the_scan_reads_the_real_sites():
    """`session_user` (6) and `require_staff` (5): eleven sites. Twelve at L27; L33 (#618) moved `resolve_org`'s
    held workspace to `WorkspaceHeld`, a 403 with the hold's sentence."""
    gone = [s for s in _app_sites() if s[2] == "SessionGone"]
    assert len(gone) >= 11, gone

    assert {d for *_, d in gone} == FOUR


def test_a_planted_plain_401_is_caught():
    planted = ("def f():\n    raise HTTPException(status_code=401, detail='Session expired or revoked')\n"
               "def g():\n    raise SessionGone('Account disabled')\n"
               "def h():\n    raise HTTPException(401, 'Not authenticated')\n")
    got = [(name, d) for _, _, name, d in _raises(planted)]
    assert got == [("HTTPException", "Session expired or revoked"), ("SessionGone", "Account disabled"),
                   ("HTTPException", "Not authenticated")], got
