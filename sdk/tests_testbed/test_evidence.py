"""T4 — tracing one turn to its ledger row, and the four honest states.

The phase this file guards exists because a verify control that fakes a result
is the worst thing an audit product could ship. So the guards are almost all
about REFUSING to answer: that EVERY ONE of `explain`'s outcomes reaches a
reader as its own word and not as a tick and a cross, that "no key" and "no
export" and "no receipt" stay three different sentences, and that the one field
the SDK made three-state does not collapse into a boolean on the way to a
screen.

⚠ THIS PARAGRAPH USED TO SAY "eight outcomes ... as eight words", and it was the
FOURTH copy of that count to go stale when S14 took the vocabulary to ten. The
number is gone rather than corrected: `introspect.STATUSES` is the authority,
`test_every_status_the_sdk_can_return_has_a_family` below is what enforces it,
and page.html's copy is pinned by a test that DERIVES both counts. Prose that
restates a number no test reads is prose that will be wrong again.

⚠ EVERY STATE HERE IS REACHED BY DRIVING THE ENGINE, not by constructing an
`Evidence` and asserting its fields back. A hand-built record proves the
renderer can draw a shape; only a real turn proves the shape is ever produced.
"""

from __future__ import annotations

import json
import os
import pathlib

import pytest

from foxy_audit import FoxyClient
from foxy_audit.introspect import STATUSES
from foxy_testbed.core import (Assistant, EVIDENCE_EXPLAINED,
                               EVIDENCE_NO_EXPORT, EVIDENCE_NO_LEDGER,
                               EVIDENCE_NO_RECEIPT, EVIDENCE_STATES,
                               EXPLAIN_FAMILIES, Evidence, FAMILY_ANSWERED,
                               FAMILY_CANNOT, FAMILY_DISAGREED,
                               family_of_status)
from foxy_testbed.sectors import get_sector

#: Carries a PHI identifier the `hipaa` tag really does detect, so a real replay
#: has a real span to match. The address is a documentation domain (RFC 2606).
PHI_PROMPT = "Draft a note for the patient at alice@example.org about their MRI."


def _keyed(tmp_path, sector="healthcare"):
    """An assistant whose client has a key, so the SDK reports ``submitted``.

    ⚠ THE SPOOL IS CHOSEN AT CONSTRUCTION, NOT SWAPPED AFTERWARDS. A keyed
    ``FoxyClient`` opens its spool, persists a client_id, and runs
    ``dispatch.resume`` / ``org_policy.register`` INSIDE ``__init__`` -- so
    replacing ``cfg`` on the built client, which is what this helper used to do,
    redirects everything except the part that already happened. It looked safe
    only because a sibling ``conftest`` fixture sets ``FOXY_SPOOL_PATH``; strip
    that away and the helper writes to the developer's home directory, and a
    test their home directory can influence is a test whose result it can
    decide. Passing the client in is the seam ``Assistant`` documents for
    exactly this ("a caller who genuinely wants a keyed client passes one in").
    """
    client = FoxyClient(api_key="test-key-not-a-real-one",
                        spool_path=str(tmp_path / "spool.db"))
    return Assistant(sector, client=client)


def _export_from_receipt(assistant, tmp_path):
    """A `/v1/logs/export?format=json` document for the turn just run.

    Built from the RECEIPT the SDK actually emitted rather than hand-written, so
    the row and the event it describes cannot drift apart — which is the whole
    reason the receipt is built from the payload and not from the arguments.

    ⚠ ``decision`` IS CARRIED, AND DROPPING IT MADE THIS A COPY OF A ROW THE
    BACKEND NEVER STORES. `client.log_interaction` writes `decision` into
    `event_metadata` alongside `policy_rules`, and from S14 that key is what
    tells `explain` a guarded-but-clean row ("the guard ran and nothing fired")
    from an observe row ("no guard ran"). A document without it pinned
    `provenance_ambiguous` on a turn whose real ledger row answers
    `no_rules_fired` — guard-lie #5, a test of a copy rather than of the thing.

    Keys are included only when the receipt has a value, exactly as
    `log_interaction` does: a real clean block-mode row carries
    ``{"decision": "allowed", "policy_rules": []}`` and no provenance, and a
    real observe row carries no ``event_metadata`` at all.
    """
    receipt = assistant._receipts[-1]
    metadata = {key: receipt[key]
                for key in ("decision", "policy_rules", "blocked_reason",
                            "ruleset_version", "ruleset_hash")
                if receipt[key] is not None}
    row = {
        "event_id": receipt["event_id"],
        "policy_tag": receipt["policy_tag"],
        "commitment_alg": receipt["commitment_alg"],
        "prompt_hash": receipt["prompt_hash"],
    }
    if metadata:
        row["event_metadata"] = metadata
    document = {"logs": [row]}
    path = tmp_path / "export.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path, document


# ══ the suite stays out of the developer's home ═════════════════════════════
def test_a_keyed_helper_never_opens_the_real_spool(tmp_path, monkeypatch):
    """⚠ OBSERVED ON WHAT THE CONSTRUCTOR OPENED, not on where `cfg` ends up.

    A keyed `FoxyClient` opens its spool, persists a client_id and runs
    `dispatch.resume` / `org_policy.register` INSIDE `__init__`. The helper used
    to build the client and THEN replace `cfg`, which redirects everything except
    the part that already happened -- and `cfg.spool_path` reads correct
    afterwards either way, so asserting on it proves nothing. Every `EventSpool`
    built during the call is recorded instead.

    ⚠ AND `FOXY_SPOOL_PATH` IS UNSET FOR THE DURATION. The sibling conftest
    fixture sets it, which is what made the old helper LOOK safe; with it gone
    the post-hoc swap falls back to `Path.home()/".foxy-audit"` and this fires.
    Removing that env var is the whole reason this test can see the defect.

    ⚠ IT ASSERTS ON PATHS, NOT ON FILE MTIMES. A guard that stats the real spool
    is a guard any other process holding a keyed client can fail -- which is
    exactly what happened while this finding was being investigated, and is the
    same non-determinism as the hardcoded-port trap (#236).

    ⚠ THE RECORDER FORWARDS `*args, **kwargs`, AND THE FIRST ONE DID NOT.
    It was `def record(self, path=None)`, written against the one-argument call
    in `FoxyClient.__init__`. `dispatch._spool_for` then grew
    `EventSpool(path, max_rows=..., receipt_ttl=...)`, and every submit-side
    open began raising `TypeError` instead of being recorded -- SILENTLY,
    because the SDK keeps telemetry errors out of the host application, so
    `assistant.ask()` swallowed it and this test stayed green while observing
    only half of what it claims to observe. A recorder must accept whatever the
    real constructor accepts, or it stops being a recorder the moment the
    signature moves, and says nothing when it does.

    Hence the second assertion: the submit path opens with the dispatcher's
    settings as keywords and the constructor path opens with none, so "at least
    one open carried them" is the observable that separates "we saw every open"
    from "we saw the ones taken before `ask()`". It is what goes red on the
    drifted stub, and going red is the whole point of it being here.
    """
    from foxy_audit import spool as spool_module

    monkeypatch.delenv("FOXY_SPOOL_PATH", raising=False)
    opened = []
    original = spool_module.EventSpool.__init__

    def record(self, *args, **kwargs):
        original(self, *args, **kwargs)
        opened.append((str(self.path), dict(kwargs)))

    monkeypatch.setattr(spool_module.EventSpool, "__init__", record)

    assistant = _keyed(tmp_path)
    assistant.ask(PHI_PROMPT)

    assert opened, "no spool was opened at all; this guard would prove nothing"
    assert any(kwargs for _path, kwargs in opened), (
        "no spool was opened with the dispatcher's settings, so the submit-side "
        "open was never observed and this guard covers only the opens that "
        "happen before `ask()`. That is the shape the drifted recorder had: "
        "a TypeError the SDK swallows, and a silently narrower guard.\n"
        "{0!r}".format(opened))
    # ⚠ `~/.foxy-audit`, NOT `~`. On Windows `tmp_path` lives UNDER the home
    # directory, so a guard written against `Path.home()` fails a correct
    # implementation -- caught by running it. The SDK's own default
    # location is the thing that must never be opened.
    real = pathlib.Path.home() / ".foxy-audit"
    for path, _kwargs in opened:
        assert str(tmp_path) in path, (
            "a spool was opened at {0!r}, outside the test's tmp_path -- the "
            "client was built before the path was chosen".format(path))
        assert str(real) not in path, (
            "the suite opened the real spool: {0!r}".format(path))


# ══ the suite stays off the developer's backend and out of the dispatcher ═══
# #241. Both halves were measured at 86a53ed with a counting sink on the default
# port: 482 passed, 22 POSTs received on 127.0.0.1:8000, 24 paths left in the
# shared dispatcher at session end. The conftest beside this file shadowed the
# SDK conftest's fixture BY NAME and so carried neither protection.
def _the_conftest_beside_this_file(request):
    """``tests_testbed/conftest.py``, THE REGISTERED MODULE OBJECT, by path.

    Not ``import conftest``: two files answer to that name and ``sys.path``
    decides which (see ``sdk/tests/test_response_policy.py``). Not a fresh load
    from the path either -- that would prove a copy of the pair works, not that
    the fixture the suite actually runs has it. Pytest registers every conftest
    as a plugin, so the one governing this directory is found by its ``__file__``.
    """
    here = os.path.normcase(os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "conftest.py"))
    for plugin in request.config.pluginmanager.get_plugins():
        file = getattr(plugin, "__file__", None)
        if file and os.path.normcase(os.path.abspath(file)) == here:
            return plugin
    raise AssertionError("tests_testbed/conftest.py is not a registered plugin")


def test_a_keyed_helper_never_posts_to_the_default_endpoint(tmp_path, monkeypatch):
    """COUNTED AT THE TRANSPORT, not read off ``cfg``.

    ``_keyed()`` builds a client with a key and no endpoint, so before the pin
    it resolved to ``config.DEFAULT_ENDPOINT`` -- ``127.0.0.1:8000``, where
    ``backend/docker compose`` serves -- and a developer with their stack up
    wrote 22 synthetic events into a real hash chain per run. The row is
    flushed through the dispatcher for real here, with ``requests.post``
    replaced by a recorder that refuses every call, so the URL the SDK would
    have POSTed to is what is asserted on -- and the guard is void unless at
    least one POST was attempted.
    """
    import requests
    from foxy_audit import config, dispatch

    seen: list[str] = []

    def refused(url, *args, **kwargs):
        seen.append(url)
        raise requests.ConnectionError("nothing serves here, by design")

    monkeypatch.setattr(dispatch.requests, "post", refused)

    assistant = _keyed(tmp_path)
    cfg = assistant._client.cfg
    assert cfg.endpoint != config.DEFAULT_ENDPOINT, (
        "the keyed client resolved to the default endpoint -- the conftest pin "
        "on FOXY_BACKEND_URL is not in force")
    turn = assistant.ask(PHI_PROMPT)
    assert turn.submitted is True

    dispatch._DISPATCHER._flush_spool({cfg.spool_path}, ignore_lease=True)

    assert seen, "no POST was attempted, so this guard would prove nothing"
    for url in seen:
        assert not url.startswith(config.DEFAULT_ENDPOINT), (
            "the suite POSTed to the default endpoint: {0!r}".format(url))
        assert url.startswith(cfg.endpoint), (
            "a POST went somewhere other than the pinned endpoint: "
            "{0!r}".format(url))


def test_the_teardown_rolls_the_shared_dispatcher_back(tmp_path, request):
    """The rollback is exercised DIRECTLY, on a path a keyed client really
    added -- a test cannot observe its own teardown, and a guard that waits to
    notice accumulation only fails when it happens to run late enough."""
    from foxy_audit import dispatch

    conftest = _the_conftest_beside_this_file(request)
    paths = dispatch._DISPATCHER._paths
    before = conftest.snapshot_dispatcher_paths()

    _keyed(tmp_path)
    added = paths - before
    assert added, ("a keyed client registered no spool path, so there is "
                   "nothing to roll back and this proves nothing")

    conftest.rollback_dispatcher_paths(before)
    assert not (paths & added), "the teardown does not roll back"
    assert before <= paths, "the teardown discards more than it added"


def test_a_fresh_home_gains_no_spool_from_this_suite(tmp_path):
    """THE ROLLBACK ABOVE HAD A COST, AND IT WAS THE DEVELOPER'S REAL SPOOL
    (#241 round 2). The rollback leaves ``_DISPATCHER._paths`` EMPTY at the
    test boundary -- the same boundary at which ``monkeypatch`` restores
    ``FOXY_SPOOL_PATH`` -- and the delivery thread outlives both.
    ``_flush_spool`` reads ``tuple(paths or self._paths or {None})``, ``None``
    means ``default_path()``, and with the variable unset that is
    ``~/.foxy-audit/spool.sqlite3``. The ``atexit`` drain took the same route.
    Measured at ``6c96ab2``: a 45056-byte spool in an EMPTY home after one run
    of ``test_verify_surfaces.py``; none at ``86a53ed``, where the paths were
    never rolled back and so were never empty.

    Observed the only way it can be: a child interpreter, its home pointed at
    an empty directory, the variable unset, running a real file of this suite
    that builds keyed clients -- and then the home is inspected. Not this file,
    so there is no recursion to defend against. The child's own pass is
    asserted first: a red child proves nothing about its home.

    ⚠ ``--confcutdir`` AT THIS DIRECTORY, so the child collects ONLY the
    conftest beside this file. Under the default rootdir (``sdk/``) the SDK
    conftest is collected too and its own process-wide pin covers this suite,
    which made this guard pass with the testbed's pin deleted -- measured. The
    conftest here states that it does not rely on the outer one being
    collected; this is the invocation under which that sentence is tested.
    """
    import subprocess
    import sys

    home = tmp_path / "home"
    home.mkdir()
    env = {key: value for key, value in os.environ.items()
           if key not in ("FOXY_SPOOL_PATH", "FOXY_BACKEND_URL")}
    # ``Path.home()`` reads USERPROFILE on Windows and HOME elsewhere; both are
    # set so the guard means the same thing on the runner and on this machine.
    env.update({"HOME": str(home), "USERPROFILE": str(home),
                "PYTHONIOENCODING": "utf-8"})
    sdk = pathlib.Path(__file__).resolve().parents[1]
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
         "--confcutdir", str(sdk / "tests_testbed"),
         str(sdk / "tests_testbed" / "test_verify_surfaces.py")],
        cwd=str(sdk), env=env, capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
    assert " passed" in proc.stdout, proc.stdout[-500:]

    grown = sorted(p.relative_to(home).as_posix() for p in home.rglob("*"))
    assert not (home / ".foxy-audit").exists(), (
        "the suite wrote into the developer's home: {0!r}".format(grown))


@pytest.fixture(scope="module", autouse=True)
def _this_module_leaves_no_dispatcher_paths_behind():
    """THE TEARDOWN ITSELF, observed. A module-scoped fixture is torn down
    after every function-scoped one in the module, so what it sees is the
    shared dispatcher after the autouse rollback has run for the last test --
    the thing the guard above can only exercise by hand. Reported as an error
    on the module's last test if any keyed client's path survived."""
    from foxy_audit import dispatch

    before = set(dispatch._DISPATCHER._paths)
    yield
    left = dispatch._DISPATCHER._paths - before
    assert not left, (
        "{0} spool path(s) from this module are still registered in the shared "
        "dispatcher after teardown: {1!r}".format(len(left), sorted(map(str, left))))


# ══ the receipt ═════════════════════════════════════════════════════════════
def test_a_keyless_turn_still_names_its_row_but_says_nothing_shipped():
    """Honest state 1, and the distinction it rests on.

    The id is REAL — the SDK mints one whether or not the event ships — so a
    surface that read "there is an event_id" as "there is a row" would report a
    ledger row for every offline turn this testbed has ever run.
    """
    assistant = Assistant(get_sector("healthcare"))
    turn = assistant.ask(PHI_PROMPT)
    assert turn.event_id
    assert turn.submitted is False

    evidence = assistant.verify(turn, PHI_PROMPT)
    assert evidence.state == EVIDENCE_NO_LEDGER
    assert evidence.status == "", "no explain ran, so there is no status to show"
    # It names the fix. An empty state that only reports a failure leaves the
    # reader with nothing to do, and this one has a one-flag answer.
    assert "--foxy-key" in evidence.message


def test_a_turn_with_no_receipt_is_not_reported_as_having_no_row(tmp_path):
    """⚠ THE FOURTH STATE, AND THE PLAN DID NOT KNOW IT NEEDED ONE.

    The SDK documents one class of event that emits no receipt at all: under
    `audit_required=True` a server receipt that misses its deadline raises while
    the row is ALREADY durable in the spool and will be delivered later. Calling
    that "never shipped to a ledger" would be a false claim about a row that
    exists — so it is its own state, with its own sentence.
    """
    assistant = _keyed(tmp_path)
    turn = assistant.ask(PHI_PROMPT)
    receiptless = type(turn)(**{**turn.__dict__, "event_id": ""})

    evidence = assistant.verify(receiptless, PHI_PROMPT)
    assert evidence.state == EVIDENCE_NO_RECEIPT
    assert evidence.state != EVIDENCE_NO_LEDGER
    lowered = evidence.message.lower()
    assert "not the same as there being no row" in lowered


def test_the_receipt_is_read_off_the_sdk_and_not_re_derived(tmp_path):
    """The id on the turn is the id the SDK put in the payload it wrote."""
    assistant = _keyed(tmp_path)
    turn = assistant.ask(PHI_PROMPT)
    assert assistant._receipts, "the SDK emitted no receipt at all"
    assert turn.event_id == assistant._receipts[-1]["event_id"]
    assert turn.submitted == assistant._receipts[-1]["submitted"] is True


def test_the_receipts_do_not_accumulate_across_turns(tmp_path):
    """Cleared per turn: the id this turn asks about is the one it produced."""
    assistant = _keyed(tmp_path)
    first = assistant.ask(PHI_PROMPT)
    second = assistant.ask("What does minimum necessary require?")
    assert len(assistant._receipts) == 1
    assert second.event_id != first.event_id


# ══ the three states, driven ════════════════════════════════════════════════
def test_a_shipped_turn_with_no_export_asks_for_the_document_by_name(tmp_path):
    """Honest state 2. Naming the endpoint is the whole content of it."""
    assistant = _keyed(tmp_path)
    turn = assistant.ask(PHI_PROMPT)
    assert turn.submitted is True

    evidence = assistant.verify(turn, PHI_PROMPT)
    assert evidence.state == EVIDENCE_NO_EXPORT
    assert "/v1/logs/export?format=json" in evidence.message
    assert "--export" in evidence.message


def test_an_export_present_runs_the_real_replay(tmp_path):
    """Honest state 3, against a document built from the SDK's own receipt."""
    assistant = _keyed(tmp_path)
    turn = assistant.ask(PHI_PROMPT)
    export, _ = _export_from_receipt(assistant, tmp_path)

    evidence = assistant.verify(turn, PHI_PROMPT, export=str(export))
    assert evidence.state == EVIDENCE_EXPLAINED
    assert evidence.status == "explained"
    assert evidence.commitment_verified is True
    assert evidence.ruleset_verified is True
    assert evidence.match_count >= 1
    assert evidence.family == FAMILY_ANSWERED


def test_an_unreadable_export_is_not_reported_as_a_verdict(tmp_path):
    """A file that will not parse says nothing about the row.

    ⚠ AND THE MESSAGE CARRIES THE EXCEPTION TYPE, NEVER ITS TEXT. A JSON decoder
    quotes the fragment it choked on, and this sentence is rendered on a page and
    printed to a terminal — an export is the customer's own ledger.
    """
    assistant = _keyed(tmp_path)
    turn = assistant.ask(PHI_PROMPT)
    broken = tmp_path / "broken.json"
    broken.write_text('{"logs": [ THIS IS NOT JSON', encoding="utf-8")

    evidence = assistant.verify(turn, PHI_PROMPT, export=str(broken))
    assert evidence.state == EVIDENCE_NO_EXPORT
    assert evidence.status == "", "nothing was replayed, so there is no status"
    assert "THIS IS NOT JSON" not in evidence.message
    # ⚠ PINNED TO "THE TYPE, AND ONLY THE TYPE". Asserting the absence of the
    # document text alone could not fail: `str(JSONDecodeError)` reports a line
    # and a column and never the bytes it choked on (measured). So the shape is
    # what is pinned -- swapping `type(exc).__name__` for `exc` puts the
    # decoder's own words into a message rendered on a page, and THAT is the
    # change this notices.
    assert "JSONDecodeError" in evidence.message
    assert "Expecting value" not in evidence.message


def test_a_clean_row_records_no_ruleset_and_explain_says_so(tmp_path):
    """⚠ AN SDK FINDING, PINNED RATHER THAN PAPERED OVER — AND S14 FIXED HALF.

    A BLOCKED turn's row carries ``ruleset_version`` and ``ruleset_hash``; an
    ALLOWED one carries neither, because provenance rides only with the rule ids
    it explains. That BEHAVIOUR is correct and has not changed.

    What changed is the sentence. Until 1.13.0 `explain` answered
    ``ruleset_unrecorded`` here, whose message says the row "was written before
    SDK 1.7.0" -- about a row written today. It now answers ``no_rules_fired``
    and says the guard ran and nothing matched.

    ⚠ THIS TEST DID NOT CATCH THAT, AND THAT IS THE OTHER FINDING. Its docstring
    claimed to pin the message and its body never called `explain` at all, so it
    stayed green straight through both the defect and the fix. It drives the
    tool now, in both directions.

    The testbed still does NOT correct the SDK. `Turn.ruleset_version` is
    populated (from `check`), so it would have been easy to substitute it into
    the export and get a green `explained` -- and that would be inventing
    evidence about which rules a ledger row recorded, which is the one thing
    this phase must never do. The surfaces render what the tool returned.
    """
    assistant = _keyed(tmp_path)

    clean_prompt = "What does minimum necessary require for a vendor?"
    allowed = assistant.ask(clean_prompt)
    assert allowed.decision == "allowed"
    clean_receipt = assistant._receipts[-1]
    assert clean_receipt["ruleset_version"] is None
    assert clean_receipt["ruleset_hash"] is None
    # the ENGINE knows the version; the ROW does not record it
    assert allowed.ruleset_version

    # THE MESSAGE, driven — not described in a docstring and left unchecked.
    export, _ = _export_from_receipt(assistant, tmp_path)
    evidence = assistant.verify(allowed, clean_prompt, export=str(export))
    assert evidence.status == "no_rules_fired", evidence.message
    assert "before SDK 1.7.0" not in evidence.message, (
        "explain is dating a row it has no date for -- #239 is back")
    assert "nothing matched" in evidence.message
    assert evidence.family == FAMILY_CANNOT, (
        "a row nothing re-derived must not wear the answered mark")

    blocked = assistant.ask(PHI_PROMPT)
    assert blocked.decision == "blocked"
    assert assistant._receipts[-1]["ruleset_version"], (
        "a blocked row stopped recording provenance -- that is a regression, "
        "not the gap this test documents")


def test_verify_replays_with_the_key_the_row_was_committed_with(tmp_path,
                                                                monkeypatch):
    """🔴 A CONFIDENT WRONG VERDICT, AND THE WORST ONE THIS SURFACE CAN GIVE.

    `log_interaction` commits with `cfg.commitment_key or cfg.api_key`, and
    `foxy explain` replays with `arg or cfg.commitment_key or cfg.api_key`.
    `verify` stopped one term short, so it replayed with a DIFFERENT key from the
    one the row was written with -- and a key mismatch does not surface as "could
    not check". It surfaces as `hash_mismatch`, which is in the DISAGREED family
    and whose message reads "The row is intact; this is simply not the prompt it
    covers." A false accusation against an intact row, from the phase built so
    that cannot happen.

    ⚠ THE TRIGGER IS AN EMPTY VALUE, NOT AN ABSENT ONE. `FoxyConfig.resolve`
    reads `FOXY_COMMITMENT_KEY` with a "" default, so setting it EMPTY means no
    key was named. Until 1.18.0 the row was then keyed with the API key; since
    #460 it is keyed with the SDK's own key file, and a verify that replayed with
    the API key would accuse every new row. So this sets it empty and asserts the
    resolution (the key file's key, not the API key) rather than only the
    outcome.
    """
    monkeypatch.setenv("FOXY_COMMITMENT_KEY", "")
    monkeypatch.delenv("FOXY_SALT_SIDECAR", raising=False)
    monkeypatch.delenv("FOXY_COMMITMENT_KEY_FILE", raising=False)

    assistant = _keyed(tmp_path)
    cfg = assistant._client.cfg
    assert cfg.commitment_key and cfg.commitment_key != cfg.api_key, (
        "the empty-variable case did not reach the key file")
    assert cfg.api_key, "there is no api_key to confuse it with; nothing is proved"

    turn = assistant.ask(PHI_PROMPT)
    export, _ = _export_from_receipt(assistant, tmp_path)
    evidence = assistant.verify(turn, PHI_PROMPT, export=str(export))

    assert evidence.status != "hash_mismatch", (
        "verify replayed with a different key from the one the row was "
        "committed with, and accused an intact row")
    assert evidence.status == "explained"
    assert evidence.commitment_verified is True

    # and an explicit argument still wins over both, as it does in `foxy explain`
    wrong = assistant.verify(turn, PHI_PROMPT, export=str(export),
                             commitment_key="a-different-key-entirely")
    assert wrong.status == "hash_mismatch", (
        "an explicit commitment_key stopped being honoured")


# ══ the vocabulary ══════════════════════════════════════════════════════════
def test_every_status_the_sdk_can_return_has_a_family():
    """⚠ THE GUARD THAT KEEPS A NEW SDK OUTCOME FROM RENDERING AS NOTHING.

    `introspect.STATUSES` is the SDK's own list and it is the authority. The map
    is checked against it rather than against a copy written here, because a
    second list of the eight would be a second list to go stale — and the day
    the SDK adds a ninth, this is what says so.
    """
    assert set(EXPLAIN_FAMILIES) == set(STATUSES), (
        "foxy_audit.introspect.STATUSES and EXPLAIN_FAMILIES disagree. Decide "
        "which family the new outcome belongs to; do not let it default.")


def test_each_family_holds_exactly_the_statuses_it_is_meant_to():
    """⚠ RENAMED AT S14, BECAUSE THE OLD NAME WAS NOT TRUE OF THE ASSERTION.

    It read `test_the_four_the_sdk_calls_i_cannot_are_the_four_marked_cannot`,
    and the SDK's narrative "I cannot" list and this map's `cannot` family have
    never been the same set — they differed by two before this phase and by
    three after it. A guard whose name describes a different property from the
    one it checks is one nobody can read the failure of, which is guard-lie #3
    in a new coat.

    What is actually pinned is the map itself, member by member, so that a new
    outcome cannot be quietly filed under the calm mark. The reasons for each
    of the three divergences live on `EXPLAIN_FAMILIES` in `core.py`.

    ⚠ ANSWERED IS THE ONE THAT MATTERS. It means a replay RAN, against the
    definition the row named. Everything else understates, which is the safe
    direction; `no_rules_fired` is deliberately here rather than there even
    though its news is good, because nothing re-derived it.
    """
    answered = {s for s, f in EXPLAIN_FAMILIES.items() if f == FAMILY_ANSWERED}
    assert answered == {"explained", "no_matches"}
    disagreed = {s for s, f in EXPLAIN_FAMILIES.items() if f == FAMILY_DISAGREED}
    assert disagreed == {"hash_mismatch", "ruleset_mismatch"}
    cannot = {s for s, f in EXPLAIN_FAMILIES.items() if f == FAMILY_CANNOT}
    # `export_unreadable` (S17, #245) is `row_not_found` split in two: the file
    # is not a /v1/logs/export document, so there was no export to have found a
    # row in. Same family -- nothing could be checked either way -- and a
    # different word, because the remedy differs and the word is what a
    # consumer switches on.
    # `key_not_supplied` (L40 rework 1): the row names its key and none supplied
    # is it, so the text was never compared -- `salt_unavailable`'s case.
    assert cannot == {"row_not_found", "export_unreadable", "salt_unavailable",
                      "key_not_supplied", "unknown_ruleset", "ruleset_unrecorded",
                      "no_rules_fired", "provenance_ambiguous"}


def test_an_unmapped_status_falls_to_cannot_and_never_to_answered():
    """The understating direction. A future outcome this build has never seen
    must not draw the calm mark."""
    assert family_of_status("something_the_sdk_added_later") == FAMILY_CANNOT
    assert family_of_status("") == FAMILY_CANNOT


def test_a_state_where_explain_never_ran_carries_no_family():
    """#241. The three states with an empty ``status`` used to fall through
    ``family_of_status("")`` to ``cannot`` and ship ``data-family="cannot"`` to
    the panel -- a verdict-family label for a replay that never happened. The
    mark is unaffected either way (the page keys it on ``state``); the CSS hook
    is what must not carry a verdict. And a state where ``explain`` DID run
    keeps its family exactly as before."""
    for state in (EVIDENCE_NO_RECEIPT, EVIDENCE_NO_LEDGER, EVIDENCE_NO_EXPORT):
        evidence = Evidence(state=state, headline="h", message="m")
        assert evidence.family == "", state
        assert evidence.as_dict()["family"] == "", state

    explained = Evidence(state=EVIDENCE_EXPLAINED, headline="EXPLAINED",
                         message="m", status="explained")
    assert explained.family == FAMILY_ANSWERED
    assert explained.as_dict()["family"] == FAMILY_ANSWERED


def test_the_status_is_carried_verbatim_and_never_translated(tmp_path):
    """Two outcomes that a tick-and-cross would have collapsed into one."""
    assistant = _keyed(tmp_path)
    turn = assistant.ask(PHI_PROMPT)
    export, document = _export_from_receipt(assistant, tmp_path)

    wrong_text = assistant.verify(turn, "an entirely different prompt",
                                  export=str(export))
    assert wrong_text.status == "hash_mismatch"
    assert wrong_text.family == FAMILY_DISAGREED

    document["logs"][0]["event_id"] = "not-the-row-you-asked-for"
    export.write_text(json.dumps(document), encoding="utf-8")
    absent = assistant.verify(turn, PHI_PROMPT, export=str(export))
    assert absent.status == "row_not_found"
    # ⚠ A MISSING ROW IS NOT A FAILED CHECK. Same panel, different family, and
    # the two must never wear the same mark.
    assert absent.family == FAMILY_CANNOT
    assert absent.family != wrong_text.family


def test_ruleset_verified_stays_three_state_through_the_payload(tmp_path):
    """⚠ ``None`` IS NOT ``False``, all the way to the JSON.

    True — the digest ran and agreed. False — it ran and DISAGREED. None — it did
    not run. Collapsing the last two tells a reader their ruleset registry may
    have been tampered with when in fact `explain` answered before it got there.
    """
    assistant = _keyed(tmp_path)
    turn = assistant.ask(PHI_PROMPT)
    export, document = _export_from_receipt(assistant, tmp_path)

    agreed = assistant.verify(turn, PHI_PROMPT, export=str(export))
    assert agreed.ruleset_verified is True
    assert agreed.as_dict()["ruleset_verified"] is True

    # A row naming a version but recording no digest: the check cannot run.
    document["logs"][0]["event_metadata"].pop("ruleset_hash")
    export.write_text(json.dumps(document), encoding="utf-8")
    unchecked = assistant.verify(turn, PHI_PROMPT, export=str(export))
    assert unchecked.ruleset_verified is None, "None collapsed into False"
    assert unchecked.as_dict()["ruleset_verified"] is None
    assert json.loads(json.dumps(unchecked.as_dict()))["ruleset_verified"] is None

    # A digest that disagrees: the check ran and refused.
    document["logs"][0]["event_metadata"]["ruleset_hash"] = "0" * 64
    export.write_text(json.dumps(document), encoding="utf-8")
    disagreed = assistant.verify(turn, PHI_PROMPT, export=str(export))
    assert disagreed.status == "ruleset_mismatch"
    assert disagreed.ruleset_verified is False


def test_every_state_is_one_of_the_named_four(tmp_path):
    """No surface has to handle a state this module can produce and has not
    named — the renderers switch on these."""
    assistant = _keyed(tmp_path)
    turn = assistant.ask(PHI_PROMPT)
    export, _ = _export_from_receipt(assistant, tmp_path)
    for evidence in (assistant.verify(turn, PHI_PROMPT),
                     assistant.verify(turn, PHI_PROMPT, export=str(export)),
                     Assistant(get_sector("legal")).verify(
                         Assistant(get_sector("legal")).ask("hello"), "hello")):
        assert evidence.state in EVIDENCE_STATES


# ══ the spans ═══════════════════════════════════════════════════════════════
def test_no_matched_span_reaches_the_serialised_payload(tmp_path):
    """⚠ A SPAN IS THE USER'S OWN TEXT, AND THE SDK'S RULE IS STDOUT ONLY.

    `ExplainResult.as_dict` omits it by default for exactly this reason. Checked
    against the PROMPT rather than against the word "text": the failure this
    prevents is a payload containing the customer's content, whatever key it
    arrived under.
    """
    assistant = _keyed(tmp_path)
    turn = assistant.ask(PHI_PROMPT)
    export, _ = _export_from_receipt(assistant, tmp_path)
    evidence = assistant.verify(turn, PHI_PROMPT, export=str(export))
    assert evidence.match_count >= 1, "nothing matched, so this proves nothing"

    serialised = json.dumps(evidence.as_dict())
    # every run of 8+ characters from the prompt, the same corpus shape the SDK's
    # own content-blindness guard uses
    for start in range(0, len(PHI_PROMPT) - 8):
        fragment = PHI_PROMPT[start:start + 8]
        if not fragment.strip():
            continue
        assert fragment not in serialised, fragment
    assert "matches" not in evidence.as_dict()


def test_the_engine_still_hands_the_spans_to_a_stdout_renderer(tmp_path):
    """The other half: they are OMITTED from the payload, not discarded.

    Without this, `as_dict` dropping them would look identical to `explain`
    never having returned any — and the CLI, which is allowed to print them,
    would silently have nothing to print.
    """
    assistant = _keyed(tmp_path)
    turn = assistant.ask(PHI_PROMPT)
    export, _ = _export_from_receipt(assistant, tmp_path)
    evidence = assistant.verify(turn, PHI_PROMPT, export=str(export))
    assert evidence.matches
    assert len(evidence.matches) == evidence.match_count
    assert any(m.text for m in evidence.matches)


# ══ the wiring the surfaces depend on ═══════════════════════════════════════
def test_the_foxy_key_is_a_different_key_from_the_provider_key(tmp_path):
    """Conflating them would send a provider key to Foxy, or the reverse."""
    assistant = Assistant("healthcare", api_key="provider-key-only")
    assert assistant._client.cfg.api_key == "", (
        "the PROVIDER key reached the Foxy client")
    assert assistant.ask("hello").submitted is False

    keyed = _keyed(tmp_path)
    assert keyed._client.cfg.api_key == "test-key-not-a-real-one"


def test_a_stray_foxy_api_key_still_cannot_enable_a_default_assistant(monkeypatch):
    """T4 added a way to pass the key; it did not add a way to inherit one.

    `FoxyConfig.resolve` falls back to `$FOXY_API_KEY`, and the keyless default
    is what keeps an offline probe run from depending on whose laptop it is.
    """
    monkeypatch.setenv("FOXY_API_KEY", "placeholder-not-a-real-key")
    assert Assistant(get_sector("legal"))._client.cfg.enabled is False


def test_every_message_survives_a_cp1252_console(tmp_path):
    """⚠ THE SDK ALREADY PAID FOR THIS ONE. `foxy explain` died with
    UnicodeEncodeError on a Windows console, which is the tool failing to say
    anything at all — and these messages are printed by the same kind of REPL.

    Every state, driven, and every message encoded the way a cp1252 terminal
    would encode it.
    """
    assistant = _keyed(tmp_path)
    turn = assistant.ask(PHI_PROMPT)
    export, _ = _export_from_receipt(assistant, tmp_path)
    produced = [
        assistant.verify(turn, PHI_PROMPT),
        assistant.verify(turn, PHI_PROMPT, export=str(export)),
        assistant.verify(type(turn)(**{**turn.__dict__, "event_id": ""}),
                         PHI_PROMPT),
        Assistant(get_sector("legal")).verify(
            Assistant(get_sector("legal")).ask("hello"), "hello"),
    ]
    assert len(produced) == len(EVIDENCE_STATES)
    for evidence in produced:
        for text in (evidence.headline, evidence.message):
            text.encode("cp1252")   # raises UnicodeEncodeError on a bad char


# ══ T4d · the gate's three honesty findings ═════════════════════════════════
def test_no_state_claims_a_row_exists(tmp_path):
    """🔴 "Row {id} exists." IS NOT KNOWN, AND `Turn.submitted` SAYS SO.

    `submitted` is `cfg.enabled` plus a successful SPOOL ENQUEUE. Its own
    docstring records why the SDK refused to call the field `delivered`: with a
    revoked key every POST 401s and retries while the event waits in the spool.
    The headline said SHIPPED and the message opened "Row {0} exists." -- the
    refused claim, re-made one layer up, four hundred lines from the warning
    against it.

    ⚠ ASSERTED ACROSS EVERY STATE, not only the one that carried it. The claim
    is a wording habit, and a guard on a single message would let it back in
    through the next one written.
    """
    assistant = _keyed(tmp_path)
    turn = assistant.ask(PHI_PROMPT)
    export, _ = _export_from_receipt(assistant, tmp_path)
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")

    produced = [
        assistant.verify(turn, PHI_PROMPT),
        assistant.verify(turn, PHI_PROMPT, export=str(broken)),
        assistant.verify(type(turn)(**{**turn.__dict__, "event_id": ""}),
                         PHI_PROMPT),
        Assistant(get_sector("legal")).verify(
            Assistant(get_sector("legal")).ask("hello"), "hello"),
    ]
    for evidence in produced:
        blob = (evidence.headline + " " + evidence.message).lower()
        assert "row {0} exists".format(evidence.event_id).lower() not in blob
        assert " exists" not in blob, (
            "a state claims something exists that only the export can "
            "establish: {0!r}".format(evidence.headline))
        assert "shipped -" not in blob, (
            "SHIPPED overstates a spool enqueue: {0!r}".format(evidence.headline))


def test_the_enqueued_state_says_what_is_known_and_what_settles_it(tmp_path):
    """The replacement has to carry three things or it is only quieter, not
    truer: what actually happened, why that is not delivery, and what would
    answer the question."""
    assistant = _keyed(tmp_path)
    turn = assistant.ask(PHI_PROMPT)
    evidence = assistant.verify(turn, PHI_PROMPT)

    assert evidence.state == EVIDENCE_NO_EXPORT
    assert "enqueued" in evidence.message.lower()
    # why an enqueue is not a delivery
    assert "spool" in evidence.message.lower()
    # what settles it, named
    assert "/v1/logs/export?format=json" in evidence.message
    # and the honest outcome if the row is absent, so the reader is not
    # surprised by it later
    assert "row_not_found" in evidence.message


def test_hash_mismatch_and_ruleset_mismatch_can_never_become_the_same_reading(
        tmp_path):
    """🟡 THE GATE ASKED WHETHER `ruleset_mismatch` BELONGS IN DISAGREED. It
    stays -- see the reasoning written into `EXPLAIN_FAMILIES` -- and this is
    what that decision owes in return.

    They share a mark, so what must never converge is the DATA. `hash_mismatch`
    says the row is intact and this is not its prompt; `ruleset_mismatch` says
    the prompt and row belong together and the RULES cannot be trusted. Opposite
    news, and the SDK separates them with two fields that this pins:
    `commitment_verified` and the three-state `ruleset_verified`.
    """
    assistant = _keyed(tmp_path)
    turn = assistant.ask(PHI_PROMPT)
    export, document = _export_from_receipt(assistant, tmp_path)

    wrong_prompt = assistant.verify(turn, "an entirely different prompt",
                                    export=str(export))
    assert wrong_prompt.status == "hash_mismatch"

    document["logs"][0]["event_metadata"]["ruleset_hash"] = "0" * 64
    export.write_text(json.dumps(document), encoding="utf-8")
    altered = assistant.verify(turn, PHI_PROMPT, export=str(export))
    assert altered.status == "ruleset_mismatch"

    # the commitment: one failed it, the other passed it
    assert wrong_prompt.commitment_verified is False
    assert altered.commitment_verified is True
    # the digest: one never ran, the other ran and disagreed. None is not False.
    assert wrong_prompt.ruleset_verified is None
    assert altered.ruleset_verified is False
    # and the two payloads differ in more than the status word
    assert wrong_prompt.as_dict() != altered.as_dict()
    for field in ("commitment_verified", "ruleset_verified"):
        assert wrong_prompt.as_dict()[field] != altered.as_dict()[field]
