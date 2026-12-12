"""L35 · the app's own demo offers say live demos restart in March 2027.

L34 put the sale pages' words: live demos are paused until March 2027, and a request sent now is in the first round
when they restart. The three sentences the backend writes for a customer still offered a demo as if it opened now:
the plan page's heading pair for a workspace with no plan (`_CHOOSE_A_PLAN_MESSAGE`), the pair once a demo was
requested (`_DEMO_REQUESTED_MESSAGE`), and the sign-up's locked `message`. Staff still approve a demo and its grant is
still 7 days; only what the customer is told changed.

Both consoles split the first two at the first ". " (the first sentence is the heading), so each first sentence is
kept as it was. No database: the source is read with `ast`, so a comment can never satisfy or fail a check, and
docstrings are left out (they are for whoever reads the code, not for a customer).

Rework 1 (MAIN's gate, 2026-10-29): the date is said once per surface, by the server's sentence, so each of the
three names it once; the requested pair asks for no request (one was made) and promises no length (a demo's
window can be any length).

L36 (#630): B1 and B2 are composed from `billing_state.DEMOS_RESTART`, so they are read from the module as it runs (an
f-string is not a literal); the sign-up's message names no date (welcome.html's own line does); B2 ends at its second
sentence, and "You can choose a plan now instead." is added only while checkout is open (test_l36_after_l35.py).
"""
import ast
from pathlib import Path

from app import billing_state as bs

BACKEND = Path(__file__).resolve().parents[1]
FILES = (BACKEND / "app" / "billing_state.py", BACKEND / "app" / "routers" / "billing.py")

B1 = "Choose a plan to open your workspace. Pick Pro or Max, or request a demo: live demos restart in March 2027."
B2 = ("Your demo request is with our team. You are in the first round when live demos restart in March 2027, and "
      "this page gives way to your dashboard once we open your demo.")
#: L36 (W1): welcome.html's `#sub` line says when demos open, so the server's sentence no longer does.
B3 = "Check your email to set your password. Then sign in and choose a plan, or request a demo."

#: What a customer must no longer read: a demo offered as if it opened now.
OLD = ("book a demo", "7-day demo", "opens this workspace for 7 days")


def _strings(path: Path) -> list[str]:
    """Every string literal the module can hand out: docstrings and bare string statements left out."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    bare = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
    return [n.value for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in bare]


def _assigned(name: str) -> str:
    """The module's own value (L36: composed from `DEMOS_RESTART`, so not a literal any more)."""
    return getattr(bs, name)


def test_the_choose_a_plan_pair_says_demos_restart_in_march_2027():
    assert _assigned("_CHOOSE_A_PLAN_MESSAGE") == B1


def test_the_demo_requested_pair_puts_the_customer_in_the_first_round():
    assert _assigned("_DEMO_REQUESTED_MESSAGE") == B2


def test_the_signups_locked_message_is_b3():
    assert B3 in _strings(FILES[1])


def test_each_first_sentence_is_still_the_heading_it_was():
    """Both consoles show the text before the first ". " as the heading; L35 changed only what follows it."""
    assert _assigned("_CHOOSE_A_PLAN_MESSAGE").split(". ", 1)[0] == "Choose a plan to open your workspace"
    assert _assigned("_DEMO_REQUESTED_MESSAGE").split(". ", 1)[0] == "Your demo request is with our team"


def test_each_sentence_says_the_date_once():
    signup = [s for s in _strings(FILES[1]) if s.startswith("Check your email to set your password. Then sign in")]
    assert len(signup) == 1, signup
    for words in (_assigned("_CHOOSE_A_PLAN_MESSAGE"), _assigned("_DEMO_REQUESTED_MESSAGE")):
        assert words.count("2027") == 1, words
    assert "2027" not in signup[0], "L36: welcome.html's own line says the date; the sign-up's sentence does not"


def test_the_requested_pair_asks_for_no_request_and_names_no_length():
    words = _assigned("_DEMO_REQUESTED_MESSAGE").lower()
    assert "request a demo" not in words, words
    assert "7 days" not in words and "7-day" not in words, words


def test_no_string_these_files_hand_out_offers_a_demo_as_open_now():
    found = [(p.name, s) for p in FILES for s in _strings(p) for old in OLD if old in s.lower()]
    assert not found, found
