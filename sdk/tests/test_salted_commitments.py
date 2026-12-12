"""H2 — the per-event salt, on top of the HMAC (never instead of it).

The load-bearing test in this file is the FIRST one. Every commitment ever
written was computed unsalted; if `salt=None` moves by one byte, every existing
row stops matching its own sidecar and the product's known-content proof breaks
retroactively for every customer at once.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import pathlib
import re
import subprocess
import sys

import pytest

from foxy_audit import hashing, sidecar
from foxy_audit.client import FoxyClient


# ── the regression that cannot be allowed to move ────────────────────────────

# Pinned by hand, not by calling the code under test: a vector computed from the
# implementation would move WITH the implementation and prove nothing.
PINNED_KEY = "customer-secret"
PINNED_VALUE = "patient prompt"
PINNED_UNSALTED = hmac.new(
    PINNED_KEY.encode("utf-8"),
    json.dumps(PINNED_VALUE, ensure_ascii=True, sort_keys=True,
               separators=(",", ":"), default=str).encode("utf-8"),
    hashlib.sha256,
).hexdigest()


def test_no_salt_reproduces_todays_digest_byte_for_byte():
    assert hashing.commitment_hex(PINNED_VALUE, PINNED_KEY) == PINNED_UNSALTED
    assert hashing.commitment_hex(PINNED_VALUE, PINNED_KEY, None) == PINNED_UNSALTED
    # The same vector frozen as a literal, so a change to the canonicalization
    # recomputed ABOVE cannot quietly move the expectation along with it.
    assert PINNED_UNSALTED == (
        "a05ed61c721ad645f5b1b1a60e9fca7e4a7f222eeeb3694eeed7a8a03260b441")


def test_a_salt_changes_the_digest_and_two_salts_disagree():
    a = hashing.commitment_hex(PINNED_VALUE, PINNED_KEY, "aa" * 16)
    b = hashing.commitment_hex(PINNED_VALUE, PINNED_KEY, "bb" * 16)
    assert a != b
    assert a != PINNED_UNSALTED and b != PINNED_UNSALTED
    assert len(a) == 64


def test_the_salt_is_mixed_canonically_not_concatenated():
    """SHA-256(value + salt) is what the brief asked for and what we refused:
    naive concatenation is length-extension vulnerable. Prove the digest is the
    HMAC of a canonical JSON envelope, and NOT of any concatenation."""
    salt = "ab" * 16
    canonical_value = json.dumps(PINNED_VALUE, ensure_ascii=True, sort_keys=True,
                                 separators=(",", ":"), default=str)
    expected = hmac.new(
        PINNED_KEY.encode("utf-8"),
        json.dumps({"s": salt, "v": canonical_value}, ensure_ascii=True,
                   sort_keys=True, separators=(",", ":")).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    assert hashing.commitment_hex(PINNED_VALUE, PINNED_KEY, salt) == expected

    for concat in (PINNED_VALUE + salt, salt + PINNED_VALUE,
                   canonical_value + salt, salt + canonical_value):
        assert hashing.commitment_hex(PINNED_VALUE, PINNED_KEY, salt) != hashlib.sha256(
            concat.encode("utf-8")).hexdigest()


def test_salting_cannot_be_forged_by_moving_the_value_into_the_envelope():
    """The envelope must not be confusable with a plain value: committing the
    literal dict {"s": …, "v": …} unsalted must not equal a salted commitment of
    something else. Canonicalizing the value FIRST (into a JSON string) is what
    keeps the two apart."""
    salt = "cd" * 16
    forged = {"s": salt, "v": PINNED_VALUE}
    assert hashing.commitment_hex(forged, PINNED_KEY) != hashing.commitment_hex(
        PINNED_VALUE, PINNED_KEY, salt)


# ── generation ───────────────────────────────────────────────────────────────

def test_salts_come_from_the_csprng_and_are_128_bit_hex():
    salts = {sidecar.new_salt() for _ in range(200)}
    assert len(salts) == 200                       # no collisions at 128 bits
    assert all(re.fullmatch(r"[0-9a-f]{32}", s) for s in salts)


def test_new_salt_reads_the_os_csprng(monkeypatch):
    """`random` is seeded and reconstructible from its own output, and uuid4 leaks
    version/variant bits. A security primitive reads `secrets`, so prove the salt
    comes from there and asks for a full 16 bytes."""
    calls = []
    monkeypatch.setattr(sidecar.secrets, "token_hex",
                        lambda n: calls.append(n) or ("11" * n))
    assert sidecar.new_salt() == "11" * 16
    assert calls == [16]


# ── the sidecar ──────────────────────────────────────────────────────────────

def test_record_salt_appends_one_jsonl_line_per_event(tmp_path):
    path = tmp_path / "salts.jsonl"
    first = sidecar.record_salt(str(path), "evt-1")
    second = sidecar.record_salt(str(path), "evt-2")
    lines = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()]
    assert lines == [{"event_id": "evt-1", "salt": first},
                     {"event_id": "evt-2", "salt": second}]
    assert first != second


def test_an_unwritable_sidecar_degrades_to_unsalted_rather_than_unprovable(tmp_path):
    """A salt that exists nowhere makes the commitment permanently unprovable.
    Falling back to yesterday's guarantee is strictly better."""
    unwritable = tmp_path / "no-such-dir" / "salts.jsonl"
    assert sidecar.record_salt(str(unwritable), "evt-1") is None


# ── iris-b12 · the key file's treatment ─────────────────────────────────────

@pytest.fixture
def _fresh_salt_state(monkeypatch):
    monkeypatch.setattr(sidecar, "_salt_ready", set())
    monkeypatch.setattr(sidecar, "_salt_warned", set())


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file mode")
def test_a_new_sidecar_is_owner_only_on_posix(tmp_path, _fresh_salt_state):
    path = tmp_path / "salts.jsonl"
    assert sidecar.record_salt(str(path), "evt-1")
    assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows DACL")
def test_a_new_sidecar_is_owner_only_on_windows(tmp_path, _fresh_salt_state):
    path = tmp_path / "salts.jsonl"
    assert sidecar.record_salt(str(path), "evt-1")
    out = subprocess.run(["icacls", str(path)], capture_output=True, text=True, check=True).stdout
    aces = [line.strip().lower() for line in out.splitlines()[:-1] if line.strip()]
    aces[0] = aces[0][len(str(path)):].strip()
    me = subprocess.run(["whoami"], capture_output=True, text=True, check=True).stdout.strip().lower()
    assert aces == [f"{me}:(f)"], out


def test_a_new_sidecar_is_owner_only_before_it_has_its_name(tmp_path, monkeypatch, _fresh_salt_state):
    """The owner-only rule is applied to a temporary file while the sidecar's name does not exist yet."""
    path = tmp_path / "salts.jsonl"
    seen, real = [], sidecar._owner_only
    monkeypatch.setattr(sidecar, "_owner_only",
                        lambda p, made_here: (seen.append((pathlib.Path(p).name, made_here, path.exists())),
                                              real(p, made_here)))
    assert sidecar.record_salt(str(path), "evt-1")
    assert [(name.startswith(".salts.jsonl.") and name.endswith(".tmp"), made, exists)
            for name, made, exists in seen] == [(True, True, False)], seen
    assert sorted(p.name for p in tmp_path.iterdir()) == ["salts.jsonl", "salts.jsonl.lock"], "a temp file stayed"


def test_a_found_sidecar_is_brought_to_owner_only_and_not_claimed(tmp_path, monkeypatch, _fresh_salt_state):
    """A sidecar that is already there (written by an older SDK, restored from a copy) is closed to its owner by
    the spool's rules, and never entered as a file this process made."""
    path = tmp_path / "salts.jsonl"
    path.write_text('{"event_id": "old", "salt": "' + "a" * 32 + '"}\n', encoding="utf-8")
    calls, real = [], sidecar._owner_only
    monkeypatch.setattr(sidecar, "_owner_only", lambda p, made_here: (calls.append((p, made_here)),
                                                                      real(p, made_here)))
    assert sidecar.record_salt(str(path), "evt-1")
    assert calls == [(str(path), False)], calls


def test_another_process_making_the_sidecar_first_keeps_its_salts(tmp_path, monkeypatch, _fresh_salt_state):
    """The race, made certain: another process makes the sidecar, with a salt in it, between this one's look and
    its link. The link refuses to replace it; this process's salt is appended after the other's."""
    path = tmp_path / "salts.jsonl"
    theirs = '{"event_id": "theirs", "salt": "' + "b" * 32 + '"}\n'
    real = sidecar._owner_only

    def other_process_first(p, made_here):
        real(p, made_here)
        if made_here:
            path.write_text(theirs, encoding="utf-8")

    monkeypatch.setattr(sidecar, "_owner_only", other_process_first)
    mine = sidecar.record_salt(str(path), "mine")
    assert mine and path.read_text(encoding="utf-8").startswith(theirs)
    assert sidecar.read_salt(str(path), "theirs") == "b" * 32 and sidecar.read_salt(str(path), "mine") == mine


def test_a_damaged_sidecar_is_appended_to_never_rewritten(tmp_path, _fresh_salt_state):
    path = tmp_path / "salts.jsonl"
    damaged = "not json at all\n{half a line"
    path.write_text(damaged, encoding="utf-8")
    salt = sidecar.record_salt(str(path), "evt-1")
    assert salt and path.read_text(encoding="utf-8").startswith(damaged)


def test_a_sidecar_that_cannot_be_kept_is_said_once(tmp_path, caplog, _fresh_salt_state):
    unwritable = tmp_path / "no-such-dir" / "salts.jsonl"
    with caplog.at_level(logging.DEBUG, logger="foxy_audit"):
        assert sidecar.record_salt(str(unwritable), "evt-1") is None
        assert sidecar.record_salt(str(unwritable), "evt-2") is None
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1 and str(unwritable) in warnings[0].getMessage(), caplog.text
    assert not (tmp_path / "no-such-dir").exists(), "the sidecar's folder was made"


# ── the client wiring ────────────────────────────────────────────────────────

def _capture(monkeypatch):
    seen = {}

    def fake_submit(cfg, payload, wait=False):
        seen.update(payload)
        return {"ok": True}

    monkeypatch.setattr("foxy_audit.client.dispatch.submit", fake_submit)
    monkeypatch.setattr("foxy_audit.client.dispatch.resume", lambda cfg: None)
    monkeypatch.setattr("foxy_audit.client.org_policy.register", lambda cfg: None)
    return seen


def _client(**kw):
    return FoxyClient(api_key="k-test", client_id="c-1", desktop_ping=False,
                      commitment_key="customer-secret", **kw)


def test_without_a_sidecar_path_nothing_changes(monkeypatch):
    seen = _capture(monkeypatch)
    foxy = _client()

    @foxy.audit("chat")
    def run(prompt):
        return "the answer"

    run("hello")
    assert seen["commitment_alg"] == "hmac-sha256"
    assert seen["prompt_hash"] == hashing.commitment_hex("hello", "customer-secret")


def test_with_a_sidecar_path_the_event_is_salted_and_declares_it(monkeypatch, tmp_path):
    seen = _capture(monkeypatch)
    path = tmp_path / "salts.jsonl"
    foxy = _client(salt_sidecar_path=str(path))

    @foxy.audit("chat")
    def run(prompt):
        return "the answer"

    run("hello")
    assert seen["commitment_alg"] == "hmac-sha256-salted"

    recorded = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()]
    assert len(recorded) == 1
    # The salt was recorded against THIS event, and the shipped hash is the one
    # that salt produces — the round trip a customer's verification depends on.
    assert recorded[0]["event_id"] == seen["event_id"]
    salt = recorded[0]["salt"]
    assert seen["prompt_hash"] == hashing.commitment_hex("hello", "customer-secret", salt)
    assert seen["response_hash"] == hashing.commitment_hex("the answer", "customer-secret", salt)
    assert seen["prompt_hash"] != hashing.commitment_hex("hello", "customer-secret")


def test_every_event_gets_its_own_salt(monkeypatch, tmp_path):
    seen = _capture(monkeypatch)
    path = tmp_path / "salts.jsonl"
    foxy = _client(salt_sidecar_path=str(path))

    @foxy.audit("chat")
    def run(prompt):
        return "same response"

    run("same prompt")
    first_hash = seen["prompt_hash"]
    run("same prompt")
    second_hash = seen["prompt_hash"]

    recorded = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()]
    assert len({r["salt"] for r in recorded}) == 2
    # Identical text, different commitments: the point of a per-event salt.
    assert first_hash != second_hash


def test_the_salt_never_appears_on_the_wire(monkeypatch, tmp_path):
    seen = _capture(monkeypatch)
    path = tmp_path / "salts.jsonl"
    foxy = _client(salt_sidecar_path=str(path))

    @foxy.audit("chat")
    def run(prompt):
        return "the answer"

    run("hello")
    salt = json.loads(path.read_text(encoding="utf-8").splitlines()[0])["salt"]
    assert salt not in json.dumps(seen)
    assert not any("salt" in k for k in seen)


def test_a_broken_sidecar_still_ships_the_event_unsalted(monkeypatch, tmp_path):
    seen = _capture(monkeypatch)
    foxy = _client(salt_sidecar_path=str(tmp_path / "no-such-dir" / "salts.jsonl"))

    @foxy.audit("chat")
    def run(prompt):
        return "the answer"

    assert run("hello") == "the answer"
    assert seen["commitment_alg"] == "hmac-sha256"
    assert seen["prompt_hash"] == hashing.commitment_hex("hello", "customer-secret")


def test_no_key_means_no_salt_even_with_a_sidecar(monkeypatch, tmp_path):
    """The salt rides on the HMAC. Without a key there is no HMAC to salt, and
    `sha256-legacy` must keep its exact historical meaning — so nothing is
    written to the sidecar either."""
    _capture(monkeypatch)
    path = tmp_path / "salts.jsonl"
    monkeypatch.setenv("FOXY_COMMITMENT_KEY", "")
    foxy = FoxyClient(api_key="", client_id="c-1", desktop_ping=False,
                      commitment_key="", salt_sidecar_path=str(path))
    foxy.log_interaction("hello", "the answer", "chat")
    assert not path.exists()


@pytest.mark.parametrize("alg", ["hmac-sha256", "sha256-legacy", "hmac-sha256-salted"])
def test_commitment_alg_stays_within_the_backend_pattern(alg):
    """schemas.py pins `^[a-z0-9-]{1,32}$`; a longer or odd name would be
    rejected at ingest and the events would never land."""
    assert re.fullmatch(r"^[a-z0-9-]{1,32}$", alg)


# ── #61 · two processes, one sidecar ──────────────────────────────────────────

_HOLDER = """
import sys, time
sys.path.insert(0, sys.argv[1])
from foxy_audit import sidecar
with sidecar._exclusive(sys.argv[2]):
    print("HELD", flush=True)
    time.sleep(float(sys.argv[3]))
"""

_APPENDER = """
import sys
sys.path.insert(0, sys.argv[1])
from foxy_audit import sidecar
for i in range(int(sys.argv[4])):
    assert sidecar.record_salt(sys.argv[2], sys.argv[3] + "-" + str(i))
"""


def test_record_salt_waits_for_another_process_holding_the_sidecar(tmp_path):
    """#61 · the append took no lock, so two processes sharing one sidecar path
    (a web app and a worker in the same container, both decorated) were
    untested. `_exclusive` is an advisory lock on the open file — flock on
    POSIX, msvcrt.locking on Windows — and this proves it is TAKEN: a child
    holds it for a while, and the parent's record_salt cannot return until the
    child lets go. Without the lock the parent returns at once, which is how
    this test is falsified."""
    import subprocess
    import sys
    import time
    from pathlib import Path

    from foxy_audit import sidecar

    src = str(Path(sidecar.__file__).resolve().parents[1])
    path = str(tmp_path / "salts.jsonl")
    hold = 1.5
    child = subprocess.Popen([sys.executable, "-c", _HOLDER, src, path, str(hold)],
                             stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "HELD", "the child never took the lock"
        started = time.monotonic()
        salt = sidecar.record_salt(path, "parent")
        waited = time.monotonic() - started
    finally:
        child.wait(timeout=30)
    assert salt, "record_salt gave up instead of waiting"
    assert waited >= hold * 0.5, f"record_salt did not wait for the holder ({waited:.2f}s)"
    assert sidecar.read_salt(path, "parent") == salt


def test_a_reader_in_another_process_is_never_blocked_by_the_lock(tmp_path):
    """#61 review · the first cut locked the sidecar's own first byte, and
    msvcrt.locking is MANDATORY on Windows: a concurrent read_salt in another
    process got PermissionError -> None -> salt_unavailable while the salt was
    in the file (reproduced at 01882cc: read_salt -> False under a holder).
    The lock now lives on `<path>.lock`, which readers never open."""
    import subprocess
    import sys
    from pathlib import Path

    from foxy_audit import sidecar

    src = str(Path(sidecar.__file__).resolve().parents[1])
    path = str(tmp_path / "salts.jsonl")
    salt = sidecar.record_salt(path, "before")
    assert salt, "nothing was recorded, so a None == None comparison below would prove nothing"
    child = subprocess.Popen([sys.executable, "-c", _HOLDER, src, path, "1.0"],
                             stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "HELD"
        assert sidecar.read_salt(path, "before") == salt, \
            "a reader collided with the appender's lock"
    finally:
        child.wait(timeout=30)


def test_the_wait_is_bounded_by_the_real_hold_not_a_one_second_retry(tmp_path):
    """#61 review · LK_LOCK retried at fixed 1 s intervals, so a 50 ms hold
    cost record_salt a full second inside the decorated call (reproduced at
    01882cc: waited 1.01 s). Non-blocking polling bounds it to the hold."""
    import subprocess
    import sys
    import time
    from pathlib import Path

    from foxy_audit import sidecar

    src = str(Path(sidecar.__file__).resolve().parents[1])
    path = str(tmp_path / "salts.jsonl")
    child = subprocess.Popen([sys.executable, "-c", _HOLDER, src, path, "0.05"],
                             stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "HELD"
        started = time.monotonic()
        assert sidecar.record_salt(path, "quick")
        waited = time.monotonic() - started
    finally:
        child.wait(timeout=30)
    assert waited < 0.5, f"a 50 ms hold cost {waited:.2f}s — the fixed retry is back"


def test_two_processes_appending_at_once_leave_every_line_readable(tmp_path):
    """The property the lock exists for, measured end to end: N appends from
    each of two processes, no lost or interleaved line, every salt readable."""
    import json
    import subprocess
    import sys
    from pathlib import Path

    from foxy_audit import sidecar

    src = str(Path(sidecar.__file__).resolve().parents[1])
    path = str(tmp_path / "salts.jsonl")
    n = 200
    children = [subprocess.Popen([sys.executable, "-c", _APPENDER, src, path, tag, str(n)])
                for tag in ("a", "b")]
    assert [c.wait(timeout=120) for c in children] == [0, 0]

    lines = Path(path).read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2 * n
    ids = {json.loads(line)["event_id"] for line in lines}      # every line parses
    assert ids == {f"{tag}-{i}" for tag in ("a", "b") for i in range(n)}
    assert sidecar.read_salt(path, "a-0") and sidecar.read_salt(path, "b-199")

