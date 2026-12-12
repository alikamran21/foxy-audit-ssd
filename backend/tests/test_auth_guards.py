"""Structural guards for #418 and #417 (iris-b2a). Hermetic: `ast` only, no DB.

Three rules a later reader could break without any behavioural test noticing
until something real went wrong:

  * A2 · every desktop call that mints `/v1/auth/handoff` forces the Bearer key.
    The mint takes the org API key now; a desktop that holds a session cookie
    sends ONLY the cookie unless told otherwise (`foxy_client.py`), and the
    `except` around the call would swallow the 401 — every signed-in user who
    clicked "open the web dashboard" would land on the login page, silently.
    It lives here because `.venv-backend` cannot collect the desktop suite.
  * A5 · who may WRITE a session identity (`user_id`, `staff_user_id`) and who
    may READ one to decide who someone is. A new reader is a new way around the
    live-session check — the shape #418 had, three times over.
  * B3 · every `ApiKey(` in `backend/app` AND `backend/scripts` records the
    `pepper_id` its hash was made under. A guard over `backend/app` alone would
    miss both seed scripts. And every matcher of `ApiKey.key_hash` goes through
    the candidate hashes, never an equality (rework 1: `verify_anchor.py`).
"""

from __future__ import annotations

import ast
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
REPO = BACKEND.parent


def _modules(root: Path):
    for path in sorted(root.rglob("*.py")):
        yield path, ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _call_name(func) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


# ══ A2 ════════════════════════════════════════════════════════════════════════

def test_every_desktop_handoff_mint_forces_the_bearer_key():
    mints, bare = [], []
    for path, tree in _modules(REPO / "desktop"):
        if path.parent != REPO / "desktop":
            continue                                   # desktop/*.py, as the app ships
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if not any(isinstance(arg, ast.Constant) and arg.value == "/v1/auth/handoff"
                       for arg in node.args):
                continue
            site = f"{path.relative_to(REPO).as_posix()}:{node.lineno}"
            mints.append(site)
            forced = any(kw.arg == "force_bearer" and isinstance(kw.value, ast.Constant)
                         and kw.value.value is True for kw in node.keywords)
            if not forced:
                bare.append(site)
    # A floor, so a scanner that stopped finding the mints cannot pass vacuously:
    # foxy_client.sign_in_with_org_key and omni_fox.open_web_dashboard.
    assert len(mints) >= 2, mints
    assert bare == [], f"handoff mints that would send only the cookie: {bare}"


# ══ A5 ════════════════════════════════════════════════════════════════════════

_IDENTITY_KEYS = {"user_id", "staff_user_id"}

#: The only functions that may WRITE a session identity: the two logins.
_WRITERS = {("routers/auth_human.py", "_establish_session"),
            ("routers/auth_staff.py", "_establish_staff_session")}

#: The only functions that may READ one: the shared checks, and the two logouts
#: (which end a session and so must name it).
_READERS = {("auth.py", "session_user"), ("auth.py", "require_staff"),
            ("routers/auth_human.py", "logout"), ("routers/auth_staff.py", "staff_logout")}


def _is_session(node) -> bool:
    """`<anything>.session` — `request.session`, `self.request.session`."""
    return isinstance(node, ast.Attribute) and node.attr == "session"


def _identity_accesses(tree):
    """Yield (function name, 'read' | 'write', lineno) for every access to a
    session identity key, attributed to its innermost enclosing function."""
    def visit(node, function):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
        if isinstance(node, ast.Subscript) and _is_session(node.value) \
                and isinstance(node.slice, ast.Constant) and node.slice.value in _IDENTITY_KEYS:
            yield function, ("read" if isinstance(node.ctx, ast.Load) else "write"), node.lineno
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and _is_session(node.func.value):
            method = node.func.attr
            keys = {a.value for a in node.args if isinstance(a, ast.Constant)}
            keys |= {kw.arg for kw in node.keywords if kw.arg}
            for arg in node.args:
                if isinstance(arg, ast.Dict):
                    keys |= {k.value for k in arg.keys if isinstance(k, ast.Constant)}
            if keys & _IDENTITY_KEYS:
                kind = "read" if method == "get" else "write"
                yield function, kind, node.lineno
        for child in ast.iter_child_nodes(node):
            yield from visit(child, function)

    yield from visit(tree, "<module>")


def _identity_sites():
    writes, reads = {}, {}
    for path, tree in _modules(BACKEND / "app"):
        where = path.relative_to(BACKEND / "app").as_posix()
        for function, kind, line in _identity_accesses(tree):
            (writes if kind == "write" else reads).setdefault((where, function), []).append(line)
    return writes, reads


def test_only_the_logins_write_a_session_identity():
    writes, _reads = _identity_sites()
    assert set(writes) == _WRITERS, (
        f"session identity written outside the two logins: {sorted(set(writes) - _WRITERS)}; "
        f"missing: {sorted(_WRITERS - set(writes))}")


def test_only_the_shared_checks_and_the_logouts_read_a_session_identity():
    _writes, reads = _identity_sites()
    strays = {site: lines for site, lines in reads.items() if site not in _READERS}
    assert strays == {}, (
        "a function decides who someone is from the cookie without the live-session "
        f"check (#418): {strays}")
    # The floor: the checks themselves must still be found, or the scan is blind.
    assert {("auth.py", "session_user"), ("auth.py", "require_staff")} <= set(reads), reads


# ══ B3 ════════════════════════════════════════════════════════════════════════

def test_every_api_key_row_records_the_pepper_it_was_hashed_under():
    sites, missing = [], []
    for root in (BACKEND / "app", BACKEND / "scripts"):
        for path, tree in _modules(root):
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and _call_name(node.func) == "ApiKey":
                    site = f"{path.relative_to(BACKEND).as_posix()}:{node.lineno}"
                    sites.append(site)
                    if not any(kw.arg == "pepper_id" for kw in node.keywords):
                        missing.append(site)
    # Seven at the base (keys.py x3, auth_google, billing, seed_org, seed_judges).
    assert len(sites) >= 7, sites
    assert missing == [], f"ApiKey rows that do not record their pepper: {missing}"


def _is_key_hash(node) -> bool:
    """`ApiKey.key_hash` — the peppered column, never `Organization.api_key_hash`."""
    return (isinstance(node, ast.Attribute) and node.attr == "key_hash"
            and isinstance(node.value, ast.Name) and node.value.id == "ApiKey")


def test_every_api_key_matcher_goes_through_the_candidates():
    """B3 · a presented key is matched by `candidate_key_hashes` (the current
    pepper's hash, then the previous one's), never `ApiKey.key_hash == ...`: an
    equality finds only the current pepper, so during an open rotation it cannot
    see a key still under the previous one. `verify_anchor.py:38` was the third
    such matcher, outside `backend/app`. The legacy `Organization.api_key_hash`
    compares are plain SHA-256 and are not this column."""
    equalities, matchers = [], []
    for root in (BACKEND / "app", BACKEND / "scripts"):
        for path, tree in _modules(root):
            where = path.relative_to(BACKEND).as_posix()
            for node in ast.walk(tree):
                if isinstance(node, ast.Compare) and any(
                        isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops) \
                        and any(_is_key_hash(side) for side in (node.left, *node.comparators)):
                    equalities.append(f"{where}:{node.lineno}")
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                        and node.func.attr == "in_" and _is_key_hash(node.func.value):
                    matchers.append(f"{where}:{node.lineno}")
    # The floor: require_org, the rotation and verify_anchor.
    assert len(matchers) >= 3, matchers
    assert equalities == [], f"ApiKey.key_hash matched by equality, not by candidates: {equalities}"
