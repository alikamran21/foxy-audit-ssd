"""Admin support inbox — list / read / claim-lock / reply(email) over marketing_leads messages."""
from __future__ import annotations

from app.db import SessionLocal
from app.models import MarketingLead


def _msg_lead(client, email, message="Please help me set up the SDK."):
    client.post("/v1/leads", json={"email": email, "source": "support",
                                   "subject": "support request", "message": message})
    db = SessionLocal()
    lead_id = str(db.query(MarketingLead).filter(MarketingLead.email == email).one().id)
    db.close()
    return lead_id


def test_requires_staff_session(client):
    assert client.get("/admin/v1/inbox").status_code == 401
    assert client.get("/admin/v1/inbox/unread-count").status_code == 401


def test_list_shows_only_messages(client, make_staff, staff_login):
    lid = _msg_lead(client, "inbox-a@corp.com")
    client.post("/v1/leads", json={"email": "signup-only@corp.com"})   # no message -> excluded
    s = make_staff(role="operator")
    cs = staff_login(s["email"], s["password"])
    data = cs.get("/admin/v1/inbox").json()
    emails = [i["email"] for i in data["items"]]
    assert "inbox-a@corp.com" in emails
    assert "signup-only@corp.com" not in emails
    item = next(i for i in data["items"] if i["id"] == lid)
    assert item["read"] is False and item["message"]


def test_read_marks_read_and_drops_unread(client, make_staff, staff_login):
    lid = _msg_lead(client, "inbox-read@corp.com")
    s = make_staff(role="operator")
    cs = staff_login(s["email"], s["password"])
    before = cs.get("/admin/v1/inbox/unread-count").json()["unread"]
    assert cs.post(f"/admin/v1/inbox/{lid}/read").status_code == 200
    assert cs.get("/admin/v1/inbox/unread-count").json()["unread"] == before - 1


def test_claim_locks_to_one_staff(client, make_staff, staff_login):
    lid = _msg_lead(client, "inbox-claim@corp.com")
    a = make_staff(role="operator")
    ca = staff_login(a["email"], a["password"])
    b = make_staff(role="operator")
    cb = staff_login(b["email"], b["password"])
    assert ca.post(f"/admin/v1/inbox/{lid}/claim").status_code == 200
    assert cb.post(f"/admin/v1/inbox/{lid}/claim").status_code == 409          # locked to A
    assert cb.post(f"/admin/v1/inbox/{lid}/reply", json={"message": "hi"}).status_code == 403
    item = next(i for i in cb.get("/admin/v1/inbox").json()["items"] if i["id"] == lid)
    assert item["claimed_by"] == a["email"]                                    # B can still read it


def test_reply_records_and_emails(client, make_staff, staff_login, monkeypatch):
    import app.routers.admin_inbox as inbox
    sent = {}
    monkeypatch.setattr(inbox.email_mod, "send_email", lambda **kw: sent.update(kw) or True)
    lid = _msg_lead(client, "inbox-reply@corp.com")
    s = make_staff(role="operator")
    cs = staff_login(s["email"], s["password"])
    r = cs.post(f"/admin/v1/inbox/{lid}/reply", json={"message": "Here are the setup steps."})
    assert r.status_code == 200 and r.json()["emailed"] is True
    assert sent["to"] == "inbox-reply@corp.com" and "setup steps" in sent["text"]
    db = SessionLocal()
    lead = db.query(MarketingLead).filter(MarketingLead.email == "inbox-reply@corp.com").one()
    assert lead.reply and lead.replied_at is not None and lead.claimed_by is not None
    db.close()


def test_release_frees_the_lock(client, make_staff, staff_login):
    lid = _msg_lead(client, "inbox-release@corp.com")
    a = make_staff(role="operator")
    ca = staff_login(a["email"], a["password"])
    ca.post(f"/admin/v1/inbox/{lid}/claim")
    assert ca.post(f"/admin/v1/inbox/{lid}/release").status_code == 200
    b = make_staff(role="operator")
    cb = staff_login(b["email"], b["password"])
    assert cb.post(f"/admin/v1/inbox/{lid}/claim").status_code == 200          # free again


def test_enterprise_lead_is_priority_and_sorts_first(client, make_staff, staff_login):
    _msg_lead(client, "normal@corp.com")                                       # ordinary support note
    client.post("/v1/leads", json={"email": "biz@corp.com", "name": "Big Co",
                                   "source": "enterprise", "subject": "custom",
                                   "message": "We need SSO + on-prem."})       # priority
    s = make_staff(role="operator")
    cs = staff_login(s["email"], s["password"])
    items = cs.get("/admin/v1/inbox").json()["items"]
    assert items[0]["email"] == "biz@corp.com" and items[0]["priority"] is True  # sorts to the top
    assert any(i["email"] == "normal@corp.com" and i["priority"] is False for i in items)


def test_enterprise_contact_notifies_superadmins(client, make_staff, monkeypatch):
    import app.routers.leads as leads
    sent = []
    monkeypatch.setattr(leads.email_mod, "send_email", lambda **kw: sent.append(kw) or True)
    boss = make_staff(role="superadmin")
    client.post("/v1/leads", json={"email": "founder-lead@corp.com", "name": "Ada",
                                   "source": "enterprise", "message": "Need a custom SLA."})
    tos = [k["to"] for k in sent]
    assert boss["email"] in tos                                                # superadmin paged
    assert "founder-lead@corp.com" in tos                                      # sender confirmation
    assert any("custom SLA" in (k.get("text") or "") for k in sent)


def test_a_support_note_notifies_too_but_not_as_priority(client, make_staff, monkeypatch):
    """W4 (owner: "Contact Us doesn't work"). A support note from contact.html
    used to return 200, show the sender a green "Got it", land in the admin
    inbox — and email NOBODY in either direction, because only
    PRIORITY_SOURCES notified. Every message-bearing lead notifies now; the
    subject line stays honest (no "Priority" on an ordinary note), and the
    inbox's priority sorting is untouched (the test above still passes)."""
    import app.routers.leads as leads
    sent = []
    monkeypatch.setattr(leads.email_mod, "send_email", lambda **kw: sent.append(kw) or True)
    boss = make_staff(role="superadmin")
    client.post("/v1/leads", json={"email": "asker@corp.com",
                                   "source": "support", "subject": "Support note",
                                   "message": "How do I rotate a key?"})
    tos = [k["to"] for k in sent]
    assert boss["email"] in tos, "a support note no longer notifies staff"
    assert "asker@corp.com" in tos, "the sender no longer gets a confirmation"
    staff_subjects = [k["subject"] for k in sent if k["to"] == boss["email"]]
    assert staff_subjects and all("Priority" not in sub for sub in staff_subjects), (
        f"an ordinary support note is titled as Priority: {staff_subjects}")
    # and a bare signup (no message) still notifies nobody
    sent.clear()
    client.post("/v1/leads", json={"email": "quiet-signup@corp.com", "source": "landing"})
    assert not sent, "a message-less signup lead started paging staff"



# ── #15 · a security report is a priority item, not a sales lead ────────────
def test_a_security_report_is_priority_and_pages_the_founders(client, make_staff, staff_login, monkeypatch):
    """#15, owner decision (c) 2026-09-21. report-abuse.html's form posts to
    /v1/leads with source "security" BESIDE the security@ mailbox (the RFC 9116
    route stays primary). Before this, PRIORITY_SOURCES was enterprise / demo /
    partnership, so a vulnerability report through the form would have sat in
    the inbox at sales cadence, titled like a support note. Now: it sorts to the
    top, is flagged priority, every superadmin is paged with "Priority Security"
    in the subject, and the reporter gets the confirmation. The body is the
    reporter's own words and nothing else is asked for."""
    import app.routers.leads as leads
    assert leads.PRIORITY_SOURCES >= {"enterprise", "demo", "partnership", "security"}, (
        "the priority set lost a member; #15 adds security, it does not replace")
    sent = []
    monkeypatch.setattr(leads.email_mod, "send_email", lambda **kw: sent.append(kw) or True)
    boss = make_staff(role="superadmin")
    _msg_lead(client, "earlier-support@corp.com")                              # an ordinary note first
    r = client.post("/v1/leads", json={"email": "researcher@example.org",
                                       "source": "security", "subject": "Security report",
                                       "message": "IDOR on /v1/export lets org A read org B."})
    assert r.status_code == 200 and r.json()["status"] == "created"
    tos = [k["to"] for k in sent]
    assert boss["email"] in tos, "a security report paged no superadmin"
    assert "researcher@example.org" in tos, "the reporter got no confirmation"
    security_alerts = [k for k in sent if k["to"] == boss["email"] and "IDOR on /v1/export" in (k.get("text") or "")]
    assert security_alerts, "the report body did not reach staff"
    assert all("Priority Security" in k["subject"] for k in security_alerts), [k["subject"] for k in security_alerts]
    s = make_staff(role="operator")
    cs = staff_login(s["email"], s["password"])
    items = cs.get("/admin/v1/inbox").json()["items"]
    assert items[0]["email"] == "researcher@example.org" and items[0]["priority"] is True, (
        "the security report does not sort to the top of the inbox as priority")
    assert items[0]["source"] == "security"


# ── #89 · the list's own version rides beside the count ─────────────────────
def test_changed_at_moves_on_claim_release_and_reply_while_unread_does_not(client, make_staff, staff_login, monkeypatch):
    """The poller could only see the unread COUNT, and a claim moves no count -
    so another operator taking a message stayed invisible until a reload.
    `changed_at` is max(updated_at) over the message rows; every one of the
    three writes touches its row, so each one moves it with `unread` held.
    Content-blind: the body carries a timestamp and a number, nothing else."""
    import app.routers.admin_inbox as inbox
    monkeypatch.setattr(inbox.email_mod, "send_email", lambda **kw: True)
    lid = _msg_lead(client, "inbox-version@corp.com", message="SECRET-BODY-MARKER please help")
    a = make_staff(role="operator")
    ca = staff_login(a["email"], a["password"])
    ca.post(f"/admin/v1/inbox/{lid}/read")            # unread settles first

    def reading():
        body = ca.get("/admin/v1/inbox/unread-count").json()
        assert set(body) == {"unread", "changed_at"}, body
        assert "SECRET-BODY-MARKER" not in str(body)
        return body["unread"], body["changed_at"]

    n0, t0 = reading()
    assert t0 is not None
    assert ca.post(f"/admin/v1/inbox/{lid}/claim").status_code == 200
    n1, t1 = reading()
    assert (n1, t1 != t0) == (n0, True), "a claim did not move changed_at, or moved unread"
    assert ca.post(f"/admin/v1/inbox/{lid}/release").status_code == 200
    n2, t2 = reading()
    assert (n2, t2 != t1) == (n0, True), "a release did not move changed_at, or moved unread"
    assert ca.post(f"/admin/v1/inbox/{lid}/reply", json={"message": "on it"}).status_code == 200
    n3, t3 = reading()
    assert (n3, t3 != t2) == (n0, True), "a reply did not move changed_at, or moved unread"
    # a read that changes nothing (already read) leaves the version alone
    ca.post(f"/admin/v1/inbox/{lid}/read")
    assert reading() == (n3, t3)
    assert t3 > t2 > t1 > t0, "changed_at is not monotonic across the three writes"


def test_changed_at_is_null_on_an_inbox_with_no_messages(client, make_staff, staff_login):
    from app.db import SessionLocal
    db = SessionLocal()
    db.query(MarketingLead).delete()
    db.commit()
    db.close()
    s = make_staff(role="operator")
    cs = staff_login(s["email"], s["password"])
    assert cs.get("/admin/v1/inbox/unread-count").json() == {"unread": 0, "changed_at": None}
