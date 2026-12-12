"""#421 · every place that makes a dashboard session says whether the sign-in PROVED the person.

`users.last_verified_login_at` is what the handoff's 7-day rule reads (R1), and only a proved sign-in may move it
(R2): a password (after its code under MFA), Google, company SSO, or a handoff that passed the code — never a
handoff that did not need one, or the SDK key could keep its own admin fresh forever. The stamp is written in ONE
place, `_establish_session`, and its `proved` argument has NO default, so a new session site cannot forget to
choose. Read from the source with `ast`; nothing is imported, so this runs without a database.
"""

from __future__ import annotations

import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "app"


def _calls():
    """(file, enclosing function, call node) for every `_establish_session(...)` in the app."""
    for path in sorted(APP.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in ast.walk(fn):
                if isinstance(node, ast.Call):
                    f = node.func
                    name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
                    if name == "_establish_session":
                        yield path.relative_to(APP.parent).as_posix(), fn.name, node


def test_the_scan_finds_the_five_sign_in_paths():
    """S1 counted five places that make a session: the password login, its MFA step, the handoff, Google and
    SSO. The handoff makes it in two branches (with and without the code), so this counts the FUNCTIONS. A sixth
    sign-in path has to be added here on purpose — and has to say whether it proves the person."""
    paths = {(p, fn) for p, fn, _n in _calls()}
    assert paths == {("app/routers/auth_human.py", "login"), ("app/routers/auth_human.py", "mfa_verify"),
                     ("app/routers/auth_human.py", "redeem_handoff"), ("app/routers/auth_google.py", "google_auth"),
                     ("app/routers/sso.py", "_sso_sign_in")}, sorted(paths)


def test_every_session_site_says_whether_the_sign_in_was_proved():
    missing = [f"{p}:{n.lineno}" for p, _fn, n in _calls() if not any(k.arg == "proved" for k in n.keywords)]
    assert not missing, f"session sites that do not pass proved=: {missing}"


def test_proved_has_no_default():
    src = (APP / "routers" / "auth_human.py").read_text(encoding="utf-8")
    fn = next(n for n in ast.walk(ast.parse(src))
              if isinstance(n, ast.FunctionDef) and n.name == "_establish_session")
    names = [a.arg for a in fn.args.kwonlyargs]
    assert "proved" in names, "proved is not a keyword-only argument of _establish_session"
    default = fn.args.kw_defaults[names.index("proved")]
    assert default is None, "proved has a default, so a new session site could forget to choose"
