"""#458 · #448 · an emailed code is checked in ONE place, and every route that sends or checks one is rate-limited.

At 26292e71 the seven routes that check an emailed code did it three ways: `mfa.code_valid` (both MFA enrolments,
the customer login, the staff step-up and the key regeneration), `row.code_hash != mfa.hash_code(...)` (the customer
step-up, not in constant time), and an inline `hmac.compare_digest` (the staff login). None of them counted a wrong
guess, and eight of the routes that send or check a code had no rate limit. Now `mfa.check_code` is the one checker
(D2): it locks the code's row, compares in constant time, counts, and burns the code at the fifth wrong guess. This
census holds that from the source with `ast`; nothing is imported, so it runs without a database.

  * A code comparison is an `==`, `!=`, `in` or `compare_digest` that touches a code hash (`mfa_code_hash`,
    `code_hash`, `mfa_challenge_hash`, or a `hash_code(...)` of what was typed), or any call to `code_matches`
    or `code_valid`. It appears in four places only: `mfa.code_matches` (the comparison), `mfa.weigh_code` (its
    one caller, which `mfa.check_code` wraps with a commit for the routes that record no admin action),
    `mfa.challenge_matches` (#467, the login challenge's comparison), and the desktop handoff's redeem, which kept
    its own lock, cap and 429 from iris-b2d (#421) and is named here on purpose. The two comparers compare with
    `hmac.compare_digest` and nothing else.
  * #467 · the login code (the `mfa_code_hash` slot the password step fills) is weighed in two routes only, the
    customer's and the staff code step, and in each only on the account `mfa.challenged` returned earlier in the
    same function: no route checks a login code without first matching the challenge issued with it.
  * A route that sends a code (`issue_code`, `issue_row_code`, the staff login's `_issue_mfa_code`, the handoff's
    `_issue_handoff_code`, or a `new_otp()` made inline, as the key regeneration's was) or checks one
    (`check_code`, `code_matches`, `code_valid`, or a `hash_code(...)` compared inline), itself or through a
    helper in its own module, carries `@limiter.limit` (D3). Offer codes (`EvaluationCampaign.code_hash`) are looked up with `.in_()`,
    are typed by no one who was emailed them, and are not what this census is about.
"""

from __future__ import annotations

import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "app"

#: where a code's hash is kept: the login slot on the account, and the rows of their own; and #467, the login
#: challenge issued with the login code
CODE_HASHES = {"mfa_code_hash", "code_hash", "mfa_challenge_hash"}
#: what hashes a typed code to compare it
HASHERS = {"hash_code", "_hash_code"}
#: calls that compare a code whatever their arguments
COMPARERS = {"code_matches", "code_valid"}
#: calls that send a code, the generators included, so a route that makes one inline is still found
SENDS = {"issue_code", "issue_row_code", "_issue_mfa_code", "_issue_handoff_code", "new_otp", "_new_otp"}
#: calls that check one, the hashers included, for a route that compares one inline
CHECKS = {"weigh_code", "check_code", "code_matches", "code_valid", *HASHERS}
#: the checker: `weigh_code`, and `check_code`, which is it plus a commit (rework 1)
CHECKERS = {"weigh_code", "check_code"}
#: the four places a code may be compared
ALLOWED = {("app/mfa.py", "code_matches"), ("app/mfa.py", "weigh_code"), ("app/mfa.py", "challenge_matches"),
           ("app/routers/auth_human.py", "redeem_handoff")}
#: #467 · the comparers, which compare in constant time
COMPARERS_IN_MFA = ("code_matches", "challenge_matches")
#: #467 · the login code's slot, and the routes that weigh it, each on the account whose challenge it is
LOGIN_SLOT = "mfa_code_hash"
_ROUTE_VERBS = {"get", "post", "put", "patch", "delete"}


def _name(func) -> str | None:
    return func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None


def _touches_a_code_hash(node) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute) and sub.attr in CODE_HASHES:
            return True
        if isinstance(sub, ast.Name) and sub.id in CODE_HASHES:
            return True
        if isinstance(sub, ast.Call) and _name(sub.func) in HASHERS:
            return True
    return False


def _modules():
    for path in sorted(APP.rglob("*.py")):
        yield path.relative_to(APP.parent).as_posix(), ast.parse(path.read_text(encoding="utf-8"))


class _Comparisons(ast.NodeVisitor):
    """Every code comparison in one module, with the innermost function it sits in."""

    def __init__(self):
        self.stack: list[str] = []
        self.found: list[tuple[str, int, str]] = []

    def _function(self, node):
        if node.name == "code_valid":
            self.found.append((node.name, node.lineno, "the old checker, defined again"))
        self.stack.append(node.name)
        self.generic_visit(node)
        self.stack.pop()

    visit_FunctionDef = visit_AsyncFunctionDef = _function

    def visit_Compare(self, node):
        if (any(isinstance(op, (ast.Eq, ast.NotEq, ast.In, ast.NotIn)) for op in node.ops)
                and any(_touches_a_code_hash(side) for side in [node.left, *node.comparators])):
            self.found.append((self.stack[-1] if self.stack else "<module>", node.lineno, ast.unparse(node)))
        self.generic_visit(node)

    def visit_Call(self, node):
        name = _name(node.func)
        if name in COMPARERS or (name == "compare_digest" and any(_touches_a_code_hash(a) for a in node.args)):
            self.found.append((self.stack[-1] if self.stack else "<module>", node.lineno, ast.unparse(node)))
        self.generic_visit(node)


def _comparisons() -> list[tuple[str, str, int, str]]:
    found = []
    for path, tree in _modules():
        visitor = _Comparisons()
        visitor.visit(tree)
        found += [(path, fn, line, text) for fn, line, text in visitor.found]
    return found


def test_no_code_is_compared_outside_the_checker():
    stray = [f"{p}:{line} in {fn}(): {text}" for p, fn, line, text in _comparisons() if (p, fn) not in ALLOWED]
    assert not stray, ("an emailed code compared outside mfa.check_code, with no cap and no lock: route it "
                       f"through mfa.check_code instead: {stray}")


def test_the_census_sees_the_four_places_a_code_is_compared():
    """So the scan above cannot pass by finding nothing: it sees the comparison, the checker, the challenge's
    comparison and the handoff."""
    assert {(p, fn) for p, fn, _line, _text in _comparisons()} == ALLOWED


def test_the_comparers_compare_in_constant_time():
    """#467 · `code_matches` and `challenge_matches` compare a hash with `hmac.compare_digest`, never `==`: an
    early-exit comparison would tell a guesser, by its timing, how much of a hash they had right."""
    found: dict[str, list[str]] = {name: [] for name in COMPARERS_IN_MFA}
    for p, fn, _line, text in _comparisons():
        if p == "app/mfa.py" and fn in found:
            found[fn].append(text)
    for name, texts in found.items():
        assert texts, f"mfa.{name} compares nothing the census can see"
        assert all(t.startswith("hmac.compare_digest(") for t in texts), (
            f"mfa.{name} compares a hash with something other than hmac.compare_digest: {texts}")


def _routes():
    """(module, function, route decorators' calls, whether it is rate-limited) for every route handler, and the
    module's own functions by name, to follow a route into its helpers."""
    for path, tree in _modules():
        if not path.startswith("app/routers/"):
            continue
        functions = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        for fn in functions.values():
            calls = [d for d in fn.decorator_list if isinstance(d, ast.Call)]
            if not any(isinstance(d.func, ast.Attribute) and d.func.attr in _ROUTE_VERBS for d in calls):
                continue
            limited = any(isinstance(d.func, ast.Attribute) and d.func.attr == "limit"
                          and _name(d.func.value) == "limiter" for d in calls)
            yield path, fn, limited, functions


def _reaches(fn, functions, wanted: set[str], seen: set[str] | None = None) -> bool:
    """Does `fn` call something in `wanted`, itself or through a function of its own module?"""
    seen = set() if seen is None else seen
    seen.add(fn.name)
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            name = _name(node.func)
            if name in wanted:
                return True
            if isinstance(node.func, ast.Name) and name in functions and name not in seen:
                if _reaches(functions[name], functions, wanted, seen):
                    return True
    return False


def _code_routes() -> dict[tuple[str, str], bool]:
    return {(path, fn.name): limited for path, fn, limited, functions in _routes()
            if _reaches(fn, functions, SENDS | CHECKS)}


def test_every_route_that_sends_or_checks_a_code_is_rate_limited():
    bare = sorted(f"{p} {fn}()" for (p, fn), limited in _code_routes().items() if not limited)
    assert not bare, f"routes that send or check an emailed code with no @limiter.limit: {bare}"


def test_the_census_sees_every_route_that_sends_or_checks_a_code():
    """The seventeen, by name, so a route that stops being found is a failure and not a quiet pass. A new one has
    to be added here on purpose, and the guard above decides whether it is limited. #501 and #502 added the two
    sign-in doors that now send the sign-in code to a user with MFA on: company SSO and Google."""
    human, staff, keys = "app/routers/auth_human.py", "app/routers/auth_staff.py", "app/routers/keys.py"
    google, sso = "app/routers/auth_google.py", "app/routers/sso.py"
    assert set(_code_routes()) == {
        (human, "login"), (human, "mfa_verify"), (human, "step_up_request"), (human, "step_up_confirm"),
        (human, "mfa_enroll"), (human, "mfa_enable"), (human, "redeem_handoff"),
        (google, "google_auth"), (sso, "sso_callback"),
        (keys, "regenerate_request"), (keys, "regenerate_confirm"),
        (staff, "staff_login"), (staff, "staff_mfa"), (staff, "step_up_request"), (staff, "step_up_confirm"),
        (staff, "mfa_enable"), (staff, "mfa_confirm"),
    }, sorted(_code_routes())


def test_every_route_that_checks_a_code_goes_through_the_checker():
    """The seven check routes of the plan go through the checker: the customer's through `check_code`, the staff
    routes through `weigh_code`, recording before they commit. The handoff keeps `code_matches` (above)."""
    checking = {(path, fn.name) for path, fn, _limited, functions in _routes()
                if _reaches(fn, functions, CHECKERS)}
    human, staff, keys = "app/routers/auth_human.py", "app/routers/auth_staff.py", "app/routers/keys.py"
    assert checking == {(human, "mfa_verify"), (human, "step_up_confirm"), (human, "mfa_enable"),
                        (keys, "regenerate_confirm"),
                        (staff, "staff_mfa"), (staff, "step_up_confirm"), (staff, "mfa_confirm")}, sorted(checking)


def _checker_calls(fn):
    """The checker calls in `fn`, each with its slot: the `hash_attr` it weighs."""
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and _name(node.func) in CHECKERS:
            slot = next((k.value for k in node.keywords if k.arg == "hash_attr"), None)
            yield node, slot


def _functions():
    """Every function in app/ that may call a checker: all of them but the checkers themselves (`check_code` is
    `weigh_code` plus a commit, and passes its caller's slot through)."""
    for path, tree in _modules():
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not (
                    path == "app/mfa.py" and node.name in CHECKERS):
                yield path, node


def test_every_checker_call_names_its_slot():
    """A slot passed as anything but a literal would hide a login-code check from the census below."""
    hidden = [f"{p}:{call.lineno} in {fn.name}(): {ast.unparse(call)}" for p, fn in _functions()
              for call, slot in _checker_calls(fn)
              if not (isinstance(slot, ast.Constant) and isinstance(slot.value, str))]
    assert not hidden, f"checker calls whose hash_attr is not a string literal: {hidden}"


def test_no_login_code_is_weighed_before_its_challenge_is_matched():
    """#467 · the login code is weighed only on the account `mfa.challenged` returned, earlier in the same
    function, and the name it is weighed on is bound by nothing else, so no fallback can hand it another account.
    At 17d454a4 both code steps weighed it on whichever account the email found."""
    weighing, wrong = set(), []
    for p, fn in _functions():
        for call, slot in _checker_calls(fn):
            if not (isinstance(slot, ast.Constant) and slot.value == LOGIN_SLOT):
                continue
            weighing.add((p, fn.name))
            subject = call.args[1] if len(call.args) > 1 else None
            if not isinstance(subject, ast.Name):
                on = ast.unparse(subject) if subject else "nothing"
                wrong.append(f"{p}:{call.lineno} {fn.name}(): the login code is weighed on {on}, not on a name")
                continue
            binds = [n for n in ast.walk(fn) if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr))
                     and any(isinstance(t, ast.Name) and t.id == subject.id
                             for t in (n.targets if isinstance(n, ast.Assign) else [n.target]))]
            by_challenge = [n for n in binds if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call)
                            and _name(n.value.func) == "challenged"]
            if not by_challenge or len(by_challenge) != len(binds):
                wrong.append(f"{p}:{call.lineno} {fn.name}(): {subject.id!r} is bound by "
                             f"{[ast.unparse(n) for n in binds] or 'nothing'}, not by mfa.challenged alone")
            elif min(n.lineno for n in by_challenge) > call.lineno:
                wrong.append(f"{p}:{call.lineno} {fn.name}(): the code is weighed before mfa.challenged runs")
    assert not wrong, wrong
    assert weighing == {("app/routers/auth_human.py", "mfa_verify"), ("app/routers/auth_staff.py", "staff_mfa")}, (
        f"the login code is weighed in {sorted(weighing)}; a new place has to match a challenge first and be "
        "named here on purpose")
