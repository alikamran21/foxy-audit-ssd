"""#417 (IR-12) · API_KEY_PEPPER becomes rotatable.

Every `api_keys.key_hash` is HMAC-SHA-256(API_KEY_PEPPER, key). Until this batch
the pepper had exactly one value, so the cut-over's "rotate every secret"
(`foxy-extras/plans/cutover-checklist.md` action 1) was an outage for every customer
key. Now there is one PREVIOUS pepper:

  * a presented key matches by its CANDIDATE hashes — the current pepper's, then
    the previous one's — and on a match the row is re-hashed under the current
    pepper and stamped with its `pepper_id`, riding the `last_used_at` write;
  * nothing else changes while no previous pepper is set: every value written
    is byte-identical to the base's (the vectors below were computed at
    `419962e` with `API_KEY_PEPPER=testpepper`);
  * the evaluation-offer hashes match by candidates too, and are never re-hashed;
  * startup refuses a previous pepper equal to the current one, and a previous
    pepper beside a blank current one.

⚠ `get_settings()` is `lru_cache`d. The `peppers` fixture clears it on the way
in AND on the way out, so no later test runs under a pepper it did not ask for.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import uuid

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select, text

from app.config import Settings, get_settings
from app.db import SessionLocal, engine
from app.main import app
from app.models import ApiKey, EvaluationCampaign, Organization

A = "testpepper"                      # the suite's pepper (conftest): "the old one"
B = "rotated-test-pepper"             # obviously fake
_LABEL = b"foxy-audit api-key pepper id v1"

_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731


def _hmac(pepper: str, value: str) -> str:
    return hmac.new(pepper.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()


def _pid(pepper: str) -> str:
    return hmac.new(pepper.encode("utf-8"), _LABEL, hashlib.sha256).hexdigest()[:16]


@pytest.fixture
def peppers(monkeypatch):
    """Set API_KEY_PEPPER (and PREVIOUS_API_KEY_PEPPER) for this test only."""
    def _set(current: str, previous: str = "") -> None:
        monkeypatch.setenv("API_KEY_PEPPER", current)
        if previous:
            monkeypatch.setenv("PREVIOUS_API_KEY_PEPPER", previous)
        else:
            monkeypatch.delenv("PREVIOUS_API_KEY_PEPPER", raising=False)
        get_settings.cache_clear()

    yield _set
    monkeypatch.undo()
    get_settings.cache_clear()


def _issue_key(login, org, name: str = "rotation-test") -> tuple[str, str]:
    """A key issued the way a customer issues one — `POST /v1/keys`. It is only
    ever PEPPERED (never the org's legacy plain-SHA-256 hash), so nothing but the
    peppered path can authenticate it."""
    admin = login(org["admin_email"], org["admin_password"])
    r = admin.post("/v1/keys", json={"name": name})
    assert r.status_code == 200, r.text
    return r.json()["api_key"], r.json()["id"]


def _ingest(key: str) -> int:
    rows = [{"prompt_hash": _h(f"p-{uuid.uuid4()}"), "response_hash": _h("r"),
             "token_count": 10, "policy_tag": "chat"}]
    with TestClient(app) as c:
        return c.post("/v1/logs/batch", json=rows,
                      headers={"Authorization": f"Bearer {key}"}).status_code


def _key_row(key_id: str) -> ApiKey:
    db = SessionLocal()
    try:
        return db.get(ApiKey, uuid.UUID(key_id))
    finally:
        db.close()


# ══ 1–3 · keys issued under the old pepper ════════════════════════════════════

def test_a_key_issued_under_the_old_pepper_authenticates_and_is_rehashed(make_org, login, peppers):
    """The replay. At the base the same ingest got 401: the pepper had one value."""
    org = make_org(access="pro")
    key, key_id = _issue_key(login, org)
    assert _key_row(key_id).key_hash == _hmac(A, key)

    peppers(B, previous=A)
    assert _ingest(key) == 202
    row = _key_row(key_id)
    assert row.key_hash == _hmac(B, key), "the key was not re-hashed under the current pepper"
    assert row.pepper_id == _pid(B)


def test_retiring_the_previous_pepper_ends_only_the_keys_not_used_since(make_org, login, peppers):
    """The runbook's claim, tested: a key used during the rotation window was
    re-hashed and survives the retirement; a key nobody used does not."""
    org = make_org(access="pro")
    used, _ = _issue_key(login, org, "used")
    unused, unused_id = _issue_key(login, org, "unused")

    peppers(B, previous=A)
    assert _ingest(used) == 202

    peppers(B)                                   # PREVIOUS_API_KEY_PEPPER retired
    assert _ingest(used) == 202
    assert _ingest(unused) == 401
    assert _key_row(unused_id).key_hash == _hmac(A, unused), "an unused key was touched"


def _read(key: str) -> int:
    """A GET with the key: the request commits nothing (`get_db` only closes)."""
    with TestClient(app) as c:
        return c.get("/v1/verify", headers={"Authorization": f"Bearer {key}"}).status_code


def test_a_key_used_only_for_reads_is_rehashed_and_survives_the_retirement(make_org, login, peppers):
    """#605 · the re-hash rode the request's own uncommitted write, so a key that only READS (an export, a verify,
    the desktop's pages) never moved off the previous pepper, and retiring it ended the key. It now commits in its
    own short transaction."""
    org = make_org(access="pro")
    key, key_id = _issue_key(login, org, "reader")

    peppers(B, previous=A)
    assert _read(key) == 200
    row = _key_row(key_id)
    assert row.key_hash == _hmac(B, key), "a read did not move the key onto the current pepper"
    assert row.pepper_id == _pid(B)

    peppers(B)                                   # PREVIOUS_API_KEY_PEPPER retired
    assert _read(key) == 200


def test_the_rehash_takes_no_connection_from_the_request_pool(make_org, login, peppers):
    """Code review of L22: the re-hash opened a second session from the app's pool while the request held its own,
    so every key-authenticated request needed two pooled connections while a rotation was open, and 15 at once
    (the pool's 5 + 10) could wait out the 30 s pool timeout together. It takes a connection of its own."""
    from sqlalchemy import event

    org = make_org(access="pro")
    key, key_id = _issue_key(login, org, "pool")
    peppers(B, previous=A)
    checkouts = []
    listener = lambda *a: checkouts.append(1)  # noqa: E731
    event.listen(engine, "checkout", listener)
    try:
        assert _read(key) == 200
    finally:
        event.remove(engine, "checkout", listener)
    assert _key_row(key_id).key_hash == _hmac(B, key), "the read did not move the key"
    assert len(checkouts) == 1, f"the request took {len(checkouts)} connections from the app's pool"


def test_a_rehash_held_up_by_another_requests_lock_never_stalls_authentication(make_org, login, peppers):
    """MAIN's gate of L22: the re-hash's UPDATE waited behind another request's uncommitted `last_used_at` stamp on
    the same row, for that request's whole transaction. It sets a short `lock_timeout`, gives up, and the key moves
    on a later use: authentication is answered either way. The lock is held here from another connection.

    L28 · #613 · bounded by the timeout it claims: `REHASH_LOCK_TIMEOUT` (1 s) and 3 s for the request and the
    laptop's coarse clock. It allowed 8 s, so a re-hash that waited out several timeouts passed."""
    import threading
    import time

    from app import auth
    bound = float(auth.REHASH_LOCK_TIMEOUT.rstrip("s")) + 3

    org = make_org(access="pro")
    key, key_id = _issue_key(login, org, "held")
    peppers(B, previous=A)
    answer = {}

    def read():
        t0 = time.monotonic()
        answer["status"] = _read(key)
        answer["seconds"] = time.monotonic() - t0
    holder = engine.connect()
    trans = holder.begin()
    try:
        holder.execute(text("SELECT 1 FROM api_keys WHERE id = :i FOR UPDATE"), {"i": key_id})
        worker = threading.Thread(target=read, daemon=True)
        worker.start()
        worker.join(timeout=bound)
        assert not worker.is_alive(), "authentication waited on another transaction's row lock"
    finally:
        trans.rollback()
        holder.close()
    worker.join(timeout=30)
    assert answer.get("status") == 200, answer
    assert answer["seconds"] < bound, answer


def test_the_rehash_engine_checks_a_connection_before_using_it(monkeypatch):
    """MAIN's gate of L22: `db.py`'s engine pings a pooled connection before handing it out; the re-hash's engine did
    not, so a connection the server had closed failed the re-hash (logged, skipped) until the pool recycled it.
    L28 · #613 · asserted on the call that builds it, not on SQLAlchemy's private `pool._pre_ping`."""
    from app import auth
    from app.config import get_settings
    made = {}
    monkeypatch.setattr(auth, "create_engine", lambda url, **kw: made.update(url=url, **kw) or object())
    auth._rehash_engine.__wrapped__(get_settings().database_url)
    assert made["pool_pre_ping"] is True and made["url"] == get_settings().database_url, made


def test_a_read_with_a_current_key_writes_nothing(make_org, login, peppers):
    """The re-hash runs only when the hash differs: a key already current is left exactly as it was."""
    org = make_org(access="pro")
    key, key_id = _issue_key(login, org, "current")
    before = _key_row(key_id)
    assert _read(key) == 200
    after = _key_row(key_id)
    assert (after.key_hash, after.pepper_id, after.last_used_at) == \
        (before.key_hash, before.pepper_id, before.last_used_at)


def test_a_key_still_under_the_old_pepper_can_rotate(make_org, login, peppers):
    org = make_org(access="pro")
    key, key_id = _issue_key(login, org)
    peppers(B, previous=A)
    with TestClient(app) as c:
        r = c.post("/v1/keys/rotate", headers={"Authorization": f"Bearer {key}"})
    assert r.status_code == 200, r.text
    fresh = r.json()["api_key"]
    assert _key_row(key_id).status == "revoked"
    assert _ingest(fresh) == 202
    db = SessionLocal()
    try:
        row = db.execute(select(ApiKey).where(ApiKey.key_hash == _hmac(B, fresh))).scalar_one()
        assert row.pepper_id == _pid(B)
    finally:
        db.close()


def test_the_rotation_itself_finds_a_key_by_its_old_pepper(make_org, login, peppers):
    """`require_org` re-hashes the presented key before the rotate route's body
    runs, so through the route alone nobody can tell whether
    `_rotate_presented_key` matches by candidates. Called directly — as the route
    calls it — on a row still under the old pepper."""
    from app.routers.keys import _rotate_presented_key

    org = make_org(access="pro")
    key, key_id = _issue_key(login, org)
    peppers(B, previous=A)
    db = SessionLocal()
    try:
        org_row = db.get(Organization, uuid.UUID(org["org_id"]))
        _fresh, _when, name = _rotate_presented_key(db, org_row, key)
        db.commit()
    finally:
        db.close()
    assert name == "rotation-test"
    assert _key_row(key_id).status == "revoked"


# ══ 4 · the evaluation-offer hashes ═══════════════════════════════════════════

CODE = "ROTATION-CAMPAIGN-CODE-01"


def _campaign(code: str, offer_id: str = "rotation-offer", max_redemptions: int = 5) -> None:
    from app.routers.billing import _offer_code_hash

    db = SessionLocal()
    try:
        db.add(EvaluationCampaign(
            offer_id=offer_id, label="Rotation", code_hash=_offer_code_hash(code),
            credits=250, duration_days=31, max_redemptions=max_redemptions,
            status="active"))
        db.commit()
    finally:
        db.close()


@pytest.fixture
def quiet_signup(monkeypatch):
    from app.routers import billing
    monkeypatch.setattr(billing.password_reset, "issue_reset", lambda *a, **k: None)


def _signup(email: str, code: str) -> int:
    with TestClient(app) as c:
        return c.post("/v1/signup", json={"email": email, "offer_code": code}).status_code


def test_an_evaluation_code_made_under_the_old_pepper_redeems_once_per_email(quiet_signup, peppers):
    """B5 · a campaign's code is stored only as its hash; a redemption stores the
    email's. Both were made under the old pepper here."""
    _campaign(CODE)
    assert _signup("before@test.dev", CODE) == 200

    peppers(B, previous=A)
    assert _signup("after@test.dev", CODE) == 200, "the code made under the old pepper was not found"
    assert _signup("before@test.dev", CODE) == 422, "the same email redeemed twice across a rotation"


JUDGE_CODE = "ROTATION-JUDGE-PRIVATE"


def _enable_judge_offer(monkeypatch) -> None:
    """The deployment-configured offer, on the CURRENT Settings instance — call it
    again after `peppers(...)`, which clears the cache and so builds a new one."""
    s = get_settings()
    monkeypatch.setattr(s, "judge_offer_code", JUDGE_CODE)
    monkeypatch.setattr(s, "judge_offer_id", "rotation-judge")
    monkeypatch.setattr(s, "judge_offer_credits", 2)
    monkeypatch.setattr(s, "judge_offer_days", 30)
    monkeypatch.setattr(s, "judge_offer_max_redemptions", 5)


def test_the_configured_offer_still_refuses_the_same_email_across_a_rotation(quiet_signup, peppers,
                                                                            monkeypatch):
    """B5 · the deployment-configured offer dedupes on the stored email hash too
    (`uq_evaluation_offer_email` is on the stored value, so checking only the
    current hash let the same email redeem twice)."""
    _enable_judge_offer(monkeypatch)
    assert _signup("judge@test.dev", JUDGE_CODE) == 200
    peppers(B, previous=A)
    _enable_judge_offer(monkeypatch)
    assert _signup("judge@test.dev", JUDGE_CODE) == 422


def test_a_campaign_code_made_under_the_old_pepper_is_still_a_duplicate(make_staff, staff_login,
                                                                       peppers):
    """B5 · the staff console refuses a second campaign with an existing code —
    that check must see a code stored under the old pepper."""
    boss = make_staff(role="superadmin")
    c = staff_login(boss["email"], boss["password"])
    body = {"offer_id": "first-offer", "label": "First", "code": "ROTATION-DUPLICATE-CODE-0001",
            "credits": 100, "duration_days": 30, "max_redemptions": 5}
    assert c.post("/admin/v1/evaluation-campaigns", json=body).status_code == 200
    peppers(B, previous=A)
    again = dict(body, offer_id="second-offer", label="Second")
    assert c.post("/admin/v1/evaluation-campaigns", json=again).status_code == 409


# ══ 5 · startup ═══════════════════════════════════════════════════════════════

@pytest.mark.parametrize("foxy_env", ["dev", "prod"])
@pytest.mark.parametrize("current, previous", [
    ("rotated-test-pepper", "rotated-test-pepper"),
    ("", "testpepper"),
], ids=["previous-equals-current", "previous-without-a-current"])
def test_startup_refuses_a_previous_pepper_that_cannot_be_right(current, previous, foxy_env,
                                                               monkeypatch):
    """In EVERY environment — a dev box mid-rotation is the same mistake."""
    monkeypatch.setenv("FOXY_ENV", foxy_env)
    monkeypatch.setenv("API_KEY_PEPPER", current)
    monkeypatch.setenv("PREVIOUS_API_KEY_PEPPER", previous)
    with pytest.raises(ValidationError) as caught:
        Settings()
    message = str(caught.value)
    assert "PREVIOUS_API_KEY_PEPPER" in message and "API_KEY_PEPPER" in message, message
    assert "rotation" in message, "the refusal does not say what a rotation does"
    # pydantic prints the tail of the settings it was given beside a refusal
    # unless told not to — here, the tail of a pepper.
    for pepper in (current, previous):
        if pepper:
            assert pepper[-8:] not in message, f"the refusal echoes a pepper: {message}"


def test_a_refusal_never_prints_the_pepper_it_was_given(monkeypatch):
    """pydantic prints the head and the TAIL of the settings input beside a
    refusal unless `hide_input_in_errors` says not to. Through the environment
    the tail is whatever field was read last — rarely a pepper — so this puts
    the previous pepper last on purpose: passed by name, it lands at the end of
    the input, which is where it sits the day an operator's variable is last."""
    monkeypatch.delenv("PREVIOUS_API_KEY_PEPPER", raising=False)
    with pytest.raises(ValidationError) as caught:
        Settings(_env_file=None, api_key_pepper="",
                 previous_api_key_pepper="a-previous-pepper-nobody-may-print")
    assert "PREVIOUS_API_KEY_PEPPER" in str(caught.value)
    assert "nobody-may-print" not in str(caught.value), str(caught.value)


# ══ 6 · byte-identity while no previous pepper is set ═════════════════════════

def test_every_value_written_is_the_base_s_when_no_previous_pepper_is_set():
    """Pinned at 419962e with API_KEY_PEPPER=testpepper, before any change."""
    from app.auth import hash_key
    from app.routers.billing import _offer_code_hash, _offer_email_hash

    assert get_settings().api_key_pepper == A
    assert hash_key("foxy_sk_" + "0123456789abcdef" * 3) == \
        "f1ac449cf806f566e13f866b7e13cf8c40fadc907523ae534c8aae0aa951befd"
    assert _offer_code_hash("ROTATION-VECTOR-CODE-0001") == \
        "6cb825e3e77f319d51ba0d6b9eed3c2a827e037d41cb4cff3cb3d5a41c2a52e1"
    assert _offer_email_hash("vector@test.dev") == \
        "046963dc26bd81ae9c0e0d56494460b7565e975143d3c78fe4e8e771a043ee69"


def test_a_pepper_id_is_derived_and_is_neither_the_pepper_nor_its_hash():
    from app.auth import pepper_id

    assert pepper_id(A) == "41428da1bf53af85"
    assert pepper_id(B) == "b1a55192a03a1162"
    assert pepper_id(A) not in (A, _h(A), _h(A)[:16])


def test_a_new_key_records_the_current_pepper(make_org, login):
    org = make_org(access="pro")
    _key, key_id = _issue_key(login, org)
    assert _key_row(key_id).pepper_id == _pid(A)


# ══ 7 · pepper_id never leaves the server ═════════════════════════════════════

def test_pepper_id_is_declared_withheld_wherever_key_hash_is():
    from app.routers.account import EXPORT_WITHHELD_FIELDS
    from app.routers.admin_data import _NEVER_EXPOSE

    assert "pepper_id" in EXPORT_WITHHELD_FIELDS["api_keys"][0]
    assert "pepper_id" in _NEVER_EXPOSE


def test_pepper_id_never_reaches_the_export_or_the_data_browser(make_org, login, make_staff,
                                                               staff_login):
    org = make_org(access="pro")
    key, key_id = _issue_key(login, org)
    assert _ingest(key) == 202
    stamped = _key_row(key_id).pepper_id
    assert stamped == _pid(A)

    admin = login(org["admin_email"], org["admin_password"])
    bundle = admin.get("/v1/account/export")
    assert bundle.status_code == 200, bundle.text
    assert "pepper_id" not in bundle.text and stamped not in bundle.text

    staff = staff_login(make_staff(role="operator")["email"], "staffpass123")
    listing = staff.get("/admin/v1/data/api_keys")
    assert listing.status_code == 200, listing.text
    assert listing.json()["rows"], "the browser listed no key to check"
    for row in listing.json()["rows"]:
        assert "pepper_id" not in row
    assert stamped not in listing.text
    baseline = listing.json()["total"]
    filtered = staff.get(f"/admin/v1/data/api_keys?col_pepper_id={stamped}").json()
    assert filtered["total"] == baseline, "pepper_id worked as a filter"


# ══ B6 · the status command ═══════════════════════════════════════════════════

def test_the_status_command_says_which_pepper_each_active_key_is_under(make_org, login, peppers,
                                                                      capsys):
    from app import pepper_status

    a, b = make_org(access="pro"), make_org(access="pro")
    rehashed, _ = _issue_key(login, a, "rehashed")
    left_behind, _ = _issue_key(login, b, "left-behind")
    db = SessionLocal()
    try:
        db.add(ApiKey(org_id=uuid.UUID(b["org_id"]), name="before-0082", key_prefix="x",
                      key_hash=_hmac(A, "an-unstamped-key"), status="active", pepper_id=None))
        db.add(ApiKey(org_id=uuid.UUID(b["org_id"]), name="unknown", key_prefix="x",
                      key_hash=_hmac(A, "a-key-under-a-lost-pepper"), status="active",
                      pepper_id="ffffffffffffffff"))
        # Neither of these can authenticate, so neither is anybody's to lose.
        db.add(ApiKey(org_id=uuid.UUID(b["org_id"]), name="expired", key_prefix="x",
                      key_hash=_hmac(A, "an-expired-key"), status="active",
                      pepper_id=_pid(A),
                      expires_at=dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)))
        db.add(ApiKey(org_id=uuid.UUID(b["org_id"]), name="revoked", key_prefix="x",
                      key_hash=_hmac(A, "a-revoked-key"), status="revoked",
                      pepper_id=_pid(A)))
        db.commit()
    finally:
        db.close()

    peppers(B, previous=A)
    assert _ingest(rehashed) == 202

    assert pepper_status.main() == 0
    out = capsys.readouterr().out
    report = pepper_status.summarize()
    # a: its primary (under A) and the re-hashed key (under B). b: its primary,
    # left-behind (both A), one never stamped, one under a pepper that is gone —
    # and an expired and a revoked key under A, which count nowhere.
    assert report["current"] == 1
    assert report["previous"] == 3
    assert report["unstamped"] == 1
    assert report["unknown"] == 1
    assert set(report["orgs_not_on_current"]) == {a["org_id"], b["org_id"]}
    for org_id in (a["org_id"], b["org_id"]):
        assert org_id in out
    for secret in (rehashed, left_behind, _hmac(B, rehashed), _hmac(A, left_behind), A, B):
        assert secret not in out, "the status command printed key or pepper material"


# ══ B7 · the runbook's other claims, each one tested ══════════════════════════
# deploy/SECRET_ROTATION_RUNBOOK.md states only what a test here proves. The
# unused keys a retirement ends are test 2; the rest are below.

def test_retiring_the_previous_pepper_ends_the_codes_and_redemptions_made_before_it(
        quiet_signup, peppers, monkeypatch, make_staff, staff_login):
    """Offers are never re-hashed, so once PREVIOUS_API_KEY_PEPPER is blank a code
    created before the rotation no longer redeems, and a redemption made before
    it no longer counts against the same address. The remedy the runbook gives —
    re-create the live code in the staff console — works."""
    from app.routers.billing import _claim_judge_offer

    _campaign(CODE)
    _enable_judge_offer(monkeypatch)
    assert _signup("judge@test.dev", JUDGE_CODE) == 200

    peppers(B)                                   # rotated, and the previous retired
    _enable_judge_offer(monkeypatch)
    assert _signup("later@test.dev", CODE) == 422, "a code made before the rotation still redeems"
    db = SessionLocal()
    try:
        claim = _claim_judge_offer(db, "judge@test.dev", JUDGE_CODE)
    finally:
        db.rollback()
        db.close()
    assert claim is not None and claim["offer_id"] == "rotation-judge", (
        "a redemption made before the rotation still counts after the retirement")

    boss = make_staff(role="superadmin")
    console = staff_login(boss["email"], boss["password"])
    again = console.post("/admin/v1/evaluation-campaigns", json={
        "offer_id": "rotation-offer-again", "label": "Re-created", "code": CODE,
        "credits": 250, "duration_days": 31, "max_redemptions": 5})
    assert again.status_code == 200, again.text
    assert _signup("later@test.dev", CODE) == 200, "the re-created code does not redeem"


_BROWSER = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")


def _sign_in(org) -> None:
    r = TestClient(app).post(
        "/v1/auth/login", json={"email": org["admin_email"], "password": org["admin_password"]},
        headers={"user-agent": _BROWSER})
    assert r.status_code == 200, r.text


def _new_device_alerts() -> int:
    """The "New sign-in" alerts sign-ins have staged (#398's pending markers)."""
    with engine.begin() as conn:
        return conn.execute(text(
            "SELECT count(*) FROM notifications WHERE kind = 'new_device'")).scalar_one()


@pytest.mark.parametrize("device_pepper, alerts", [("", 1), ("device-test-pepper", 0)],
                         ids=["device-pepper-blank", "device-pepper-set"])
def test_a_rotation_re_keys_known_devices_only_while_device_pepper_is_blank(
        device_pepper, alerts, make_org, peppers, monkeypatch):
    """Blank, the new-device fingerprint is keyed with API_KEY_PEPPER, so a
    rotation changes every fingerprint: a browser the user has signed in from
    before reads as NEW once — one "New sign-in" alert, not silence — and is
    known again after. Given its own value first, the rotation leaves it alone."""
    if device_pepper:
        monkeypatch.setenv("DEVICE_PEPPER", device_pepper)
    else:
        monkeypatch.delenv("DEVICE_PEPPER", raising=False)
    peppers(A)                                   # the suite's pepper; re-reads DEVICE_PEPPER
    org = make_org()
    _sign_in(org)                                # first-ever: never an alert
    _sign_in(org)
    assert _new_device_alerts() == 0

    peppers(B, previous=A)
    _sign_in(org)
    assert _new_device_alerts() == alerts
    _sign_in(org)
    assert _new_device_alerts() == alerts, "the browser is not known again after one sign-in"


def test_setting_device_pepper_for_the_first_time_costs_the_same_one_alert(make_org, peppers,
                                                                         monkeypatch):
    """The other half of the runbook's DEVICE_PEPPER line: the first value moves
    the fingerprint off API_KEY_PEPPER, which is the same change a rotation
    makes — one alert per browser, once. So it is its own step, taken first."""
    monkeypatch.delenv("DEVICE_PEPPER", raising=False)
    peppers(A)
    org = make_org()
    _sign_in(org)
    _sign_in(org)
    assert _new_device_alerts() == 0

    monkeypatch.setenv("DEVICE_PEPPER", "device-test-pepper")
    peppers(A)                                   # clears the cache, so it is re-read
    _sign_in(org)
    assert _new_device_alerts() == 1
    _sign_in(org)
    assert _new_device_alerts() == 1


def test_a_rotation_starts_new_pseudonyms(peppers):
    """Traffic, consent and leads pseudonyms are `hash_key` under the CURRENT
    pepper and nothing looks one up again, so a rotation starts new ones. Shown
    on consent, which stores one per request (the same browser, both sides)."""
    ua = f"rotation-probe/{uuid.uuid4()}"

    def _consent() -> None:
        with TestClient(app) as c:
            r = c.post("/v1/consent", json={"analytics": True}, headers={"user-agent": ua})
            assert r.status_code == 200, r.text

    _consent()
    peppers(B, previous=A)
    _consent()
    with engine.begin() as conn:
        stored = set(conn.execute(text(
            "SELECT ua_hash FROM consent_events WHERE ua_hash IN (:a, :b)"),
            {"a": _hmac(A, ua), "b": _hmac(B, ua)}).scalars())
    assert stored == {_hmac(A, ua), _hmac(B, ua)}


def test_a_rotation_refuses_every_emailed_code_in_flight(make_org, login, peppers, monkeypatch):
    """#589 · every emailed code is kept as HMAC-SHA-256 under API_KEY_PEPPER (`mfa.hash_code`), and only the current
    pepper is asked: a code sent before the rotation reads as a wrong code after it, and a new code works. The cost
    the owner accepted (L11 rework 1), and the runbook says so."""
    from app import mfa
    monkeypatch.setattr(mfa.email, "send_email", lambda **kw: True)
    monkeypatch.setattr(mfa, "new_otp", lambda: "424242")
    org = make_org(access="demo")
    admin = login(org["admin_email"], org["admin_password"], with_step_up=False)
    assert admin.post("/v1/auth/step-up/request").status_code == 200
    peppers(B, previous=A)
    refused = admin.post("/v1/auth/step-up/confirm", json={"code": "424242"})
    assert refused.status_code == 400, ("a code sent under the old pepper still confirmed", refused.text)
    assert admin.post("/v1/auth/step-up/request").status_code == 200
    assert admin.post("/v1/auth/step-up/confirm", json={"code": "424242"}).status_code == 200
