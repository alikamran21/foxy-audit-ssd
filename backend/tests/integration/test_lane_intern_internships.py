"""Lane intern part B (server) · the internship application's route, table, emails, purge and staff console API
(foxy-extras `plans/sale-page-internships.md`, section 5's B4 to B8 and Amendment 1's D5, D6, D8 to D11, A1.4 and
A1.6).

`POST /v1/internships` takes one `multipart/form-data` application: the answers (B2) and two files, `cv` and
`cover_letter` (or `cover_letter_text`, never both), each checked by `app.file_checks` before anything is stored. It
answers 201 `{"status": "received"}`; a refusal is 400 `{"detail": "application_refused", "errors": [{"field",
"code"}]}` naming each field or file and its reason (the page puts them into A1.6's words), 411 with no
Content-Length, 413 over 11 MiB, 429 past 3 a minute or 10 an hour from one address, 503 `applications_paused` at the
200 MB ceiling. The staff console reads them at `/admin/v1/internships` (superadmin only), downloads each file under
Foxy's own name, deletes one with the emailed step-up code, and the worker deletes each 6 months after it came.

Every file sent here is built by the test (`tests/intern_files.py`), and every answer is a test value
(`Test Applicant`, `example.com`): no applicant, real or made up, is in the repository.

Red at 4efe1395: 80 of 81 (the route 404s, the table and the purge do not exist); the data browser's control green.
Falsification at 1109ea31: 44 mutants of the route, the ceilings, the emails, the logs, the table, the purge and the
console's API, each killed by its designed test (where the route let a bad answer through, the database's own check
refused the row: a 500, not the page's 400, so the test still failed).

Server rework 1 (Amendment 4, the last section): RB6's two checks at once and `applications_busy`, RB7's failed store
and RB8's ceiling side by side. Red at the rebased tip 62512c54: 4 of 4 (three checks ran at once; no slot to hold;
the engine's error carried the answers; both requests stored past the ceiling), the 81 before green. Falsification at
18596ff7: 8 mutants, I45 to I52, each killed by its designed test.

Server rework 2 (Amendment 5, the last section): RC8's ceiling lock held by another session, RC10's ninth waiting
request, and RC4 through the route. Red at 3d93ea8a: 3 of 3 (the store still waited for the lock after 8 s; the ninth
waited for a slot; a failure forced inside the reading left the route as a ValueError), the 85 before green.
Falsification at 1fea1807: 5 mutants, I53 to I57, each killed by its designed test."""

from __future__ import annotations

import hashlib
import logging
import uuid

import pytest
from sqlalchemy import text

from app.config import get_settings
from app.db import SessionLocal, engine
from tests import intern_files as F

URL = "/v1/internships"
ADMIN = "/admin/v1/internships"
MiB = 1024 * 1024


def fields(**changes) -> dict:
    """A whole application's answers, as the page sends them; `None` leaves a field out."""
    base = {
        "full_name": "Test Applicant", "email": "applicant@example.com", "phone": "+92 300 1234567",
        "university": "Test University", "degree_year": "BS Computer Science, year 3", "city": "Test City",
        "link": "https://github.com/", "areas": ["ux", "cy", "mk"], "cyber_side": "problem",
        "marketing_roles": ["Video editing", "Running campaigns"], "hours_per_week": "12", "mondays": "Every Monday",
        "join_from": "In person at GIKI", "consent": "yes",
    }
    base.update(changes)
    return {k: v for k, v in base.items() if v is not None}


CV_NAME = 'my "CV"\r\nfinal \u0645\u0631\u06cc\u0645.pdf'          # a quote, CR LF and letters outside Latin-1
#: the name as the request carries it: a client escapes a quote, CR and LF in a part's file name (httpx, and a browser
#: by the HTML form-encoding rules), and the route keeps what came
CV_WIRE_NAME = CV_NAME.replace('"', "%22").replace("\r", "%0D").replace("\n", "%0A")


def files(cv=None, letter=None, cv_name=CV_NAME, letter_name="letter.docx", cv_type="application/pdf") -> list:
    out = []
    if cv is not False:
        out.append(("cv", (cv_name, F.pdf() if cv is None else cv, cv_type)))
    if letter is not False:
        out.append(("cover_letter", (letter_name, F.docx() if letter is None else letter,
                                     "application/vnd.openxmlformats-officedocument.wordprocessingml.document")))
    return out


def apply(client, data=None, file_list=None, ip="203.0.113.10", **kw):
    return client.post(URL, data=fields() if data is None else data,
                       files=files() if file_list is None else file_list,
                       headers={"X-Forwarded-For": ip, **kw.pop("headers", {})}, **kw)


def rows() -> list:
    with engine.connect() as c:
        return [dict(r._mapping) for r in c.execute(text("SELECT * FROM internship_applications ORDER BY created_at"))]


def errors(r) -> list:
    body = r.json()
    assert body.get("detail") == "application_refused", body
    return sorted((e["field"], e["code"]) for e in body["errors"])


# ───────────────────────────────────────── B4: a whole application ─────────────────────────────────────────

def test_a_whole_application_with_a_pdf_cv_and_a_word_letter_is_stored_whole(client) -> None:
    cv, letter = F.pdf(), F.docx()
    r = apply(client, file_list=files(cv, letter))
    assert r.status_code == 201, r.text
    assert r.json() == {"status": "received"}
    [row] = rows()
    assert (row["full_name"], row["email"], row["phone"], row["university"], row["degree_year"], row["city"],
            row["link"]) == ("Test Applicant", "applicant@example.com", "+92 300 1234567", "Test University",
                             "BS Computer Science, year 3", "Test City", "https://github.com/")
    assert row["areas"] == ["ux", "cy", "mk"] and row["cyber_side"] == "problem"
    assert row["marketing_roles"] == ["Video editing", "Running campaigns"]
    assert (row["hours_per_week"], row["mondays"], row["join_from"]) == (12, "Every Monday", "In person at GIKI")
    assert bytes(row["cv_bytes"]) == cv and row["cv_kind"] == "pdf" and row["cv_size"] == len(cv)
    assert row["cv_sha256"] == hashlib.sha256(cv).hexdigest() and row["cv_name"] == CV_WIRE_NAME
    assert bytes(row["letter_bytes"]) == letter and row["letter_kind"] == "docx" and row["letter_size"] == len(letter)
    assert row["letter_sha256"] == hashlib.sha256(letter).hexdigest() and row["letter_name"] == "letter.docx"
    assert row["cover_letter_text"] is None and row["consent_words"] and row["created_at"] is not None


def test_a_written_letter_is_kept_instead_of_a_file_and_the_optional_answers_may_be_left_out(client) -> None:
    words = "I would like to join.\nLine two, " + "x" * 3900
    r = apply(client, data=fields(city=None, link=None, areas=["ux"], cyber_side=None, marketing_roles=None,
                                  cover_letter_text=words), file_list=files(letter=False))
    assert r.status_code == 201, r.text
    [row] = rows()
    assert row["cover_letter_text"] == words and row["letter_bytes"] is None and row["letter_name"] is None
    assert row["city"] is None and row["link"] is None and row["marketing_roles"] == []


def test_a_word_cv_and_a_pdf_letter_are_kept_as_their_kinds(client) -> None:
    r = apply(client, file_list=[("cv", ("cv.docx", F.docx(), "application/octet-stream")),
                                 ("cover_letter", ("l.pdf", F.pdf(), "text/plain"))])
    assert r.status_code == 201, r.text
    [row] = rows()
    assert (row["cv_kind"], row["letter_kind"]) == ("docx", "pdf")


# ───────────────────────────────────────── B2: every field's rule ─────────────────────────────────────────

LONG = {"full_name": 120, "email": 320, "phone": 24, "university": 160, "degree_year": 120, "city": 80, "link": 500,
        "cover_letter_text": 4000}


@pytest.mark.parametrize("name", ["full_name", "email", "phone", "university", "degree_year", "hours_per_week",
                                  "mondays", "join_from", "consent"])
def test_each_required_answer_left_out_or_blank_is_named(client, name) -> None:
    for value in (None, "   "):
        r = apply(client, data=fields(**{name: value}))
        assert r.status_code == 400 and errors(r) == [(name, "missing")], (value, r.text)
    assert rows() == []


def test_no_area_is_named_and_cyber_research_needs_its_side(client) -> None:
    r = apply(client, data=fields(areas=None, cyber_side=None, marketing_roles=None))
    assert r.status_code == 400 and errors(r) == [("areas", "missing")]
    r = apply(client, data=fields(cyber_side=None), ip="203.0.113.75")
    assert r.status_code == 400 and errors(r) == [("cyber_side", "missing")]


def test_a_side_without_cyber_research_or_roles_without_marketing_are_refused(client) -> None:
    r = apply(client, data=fields(areas=["ux", "mk"]))
    assert r.status_code == 400 and errors(r) == [("cyber_side", "not_allowed")]
    r = apply(client, data=fields(areas=["ux", "cy"]), ip="203.0.113.76")
    assert r.status_code == 400 and errors(r) == [("marketing_roles", "not_allowed")]


@pytest.mark.parametrize("name,value", [
    ("areas", ["ux", "design"]), ("cyber_side", "both"), ("marketing_roles", ["Video editing", "Posters"]),
    ("mondays", "Some Mondays"), ("join_from", "From home"), ("consent", "no"), ("consent", "true"),
    ("email", "not-an-address"), ("email", "a b@example.com"), ("phone", "call me"), ("phone", "12345"),
    ("link", "javascript:alert(1)"), ("link", "github.com/x"), ("full_name", "Test\x00Applicant"),
    ("university", "Test\nUniversity"), ("cover_letter_text", "a\x07b"),
], ids=lambda v: v if isinstance(v, str) and len(v) < 20 else None)
def test_an_answer_outside_its_choices_or_its_form_is_named(client, name, value) -> None:
    data = fields(**{name: value})
    file_list = files(letter=False) if name == "cover_letter_text" else None
    r = apply(client, data=data, file_list=file_list)
    assert r.status_code == 400 and errors(r) == [(name, "invalid")], r.text


@pytest.mark.parametrize("hours", ["1", "41", "10.5", "ten", "-3", "012x"])
def test_hours_are_a_whole_number_from_2_to_40(client, hours) -> None:
    r = apply(client, data=fields(hours_per_week=hours))
    assert r.status_code == 400 and errors(r) == [("hours_per_week", "invalid")]


def test_hours_of_2_and_40_are_kept(client) -> None:
    assert apply(client, data=fields(hours_per_week="2")).status_code == 201
    assert apply(client, data=fields(hours_per_week="40"), ip="203.0.113.11").status_code == 201
    assert sorted(r["hours_per_week"] for r in rows()) == [2, 40]


@pytest.mark.parametrize("name", sorted(LONG))
def test_each_answer_over_its_length_is_named_and_one_at_its_length_is_kept(client, name) -> None:
    n = LONG[name]
    value = {"email": "a" * (n - 12) + "@example.com", "link": "https://" + "a" * (n - 8),
             "phone": "+" + "1" * (n - 1)}.get(name, "a" * n)
    file_list = files(letter=False) if name == "cover_letter_text" else None
    assert apply(client, data=fields(**{name: value}), file_list=file_list).status_code == 201
    longer = value + ("1" if name == "phone" else "a")
    r = apply(client, data=fields(**{name: longer}), file_list=file_list, ip="203.0.113.12")
    assert r.status_code == 400 and errors(r) == [(name, "too_long")]


def test_a_letter_is_a_file_or_written_words_never_both_and_never_neither(client) -> None:
    r = apply(client, data=fields(cover_letter_text="Hello"))
    assert r.status_code == 400 and errors(r) == [("cover_letter", "both")]
    r = apply(client, file_list=files(letter=False), ip="203.0.113.77")
    assert r.status_code == 400 and errors(r) == [("cover_letter", "missing")]
    assert rows() == []


def test_no_cv_is_named(client) -> None:
    r = apply(client, file_list=files(cv=False))
    assert r.status_code == 400 and errors(r) == [("cv", "missing")]


def test_an_unknown_field_a_repeated_answer_or_a_file_in_a_text_field_is_refused(client) -> None:
    r = apply(client, data={**fields(), "website": "x"}, ip="203.0.113.70")
    assert r.status_code == 400 and errors(r) == [("website", "unknown")]
    r = apply(client, data={**fields(), "email": ["a@example.com", "b@example.com"]}, ip="203.0.113.71")
    assert r.status_code == 400 and errors(r) == [("email", "duplicate")]
    r = apply(client, data=fields(areas=["ux", "ux"], cyber_side=None, marketing_roles=None), ip="203.0.113.72")
    assert r.status_code == 400 and errors(r) == [("areas", "duplicate")]
    r = apply(client, file_list=files(letter=False) + [("full_name", ("n.pdf", F.pdf(), "application/pdf"))],
              data=fields(full_name=None, cover_letter_text="Words."), ip="203.0.113.73")
    assert r.status_code == 400 and errors(r) == [("full_name", "invalid")]
    r = apply(client, data={**fields(), "cv": "not a file"}, file_list=files(cv=False), ip="203.0.113.74")
    assert r.status_code == 400 and errors(r) == [("cv", "invalid")]
    assert rows() == []


def test_every_refusal_is_named_at_once(client) -> None:
    r = apply(client, data=fields(full_name=None, hours_per_week="99"),
              file_list=files(cv=b"\x89PNG\r\n\x1a\n" + b"\x00" * 64))
    assert errors(r) == [("cv", "kind"), ("full_name", "missing"), ("hours_per_week", "invalid")]


# ───────────────────────────────────────── B12: the files, through the route ─────────────────────────────────────────

@pytest.mark.parametrize("which,data,code", [
    ("cv", b"\x89PNG\r\n\x1a\n" + b"\x00" * 64, "kind"),               # a PNG named my "CV".pdf, sent as application/pdf
    ("cv", b"", "empty"),
    ("cv", F.pdf(trailer_extra=b"/Encrypt << /V 2 >> "), "password"),
    ("cv", F.pdf(F.pdf_objects(catalog_extra=b"/OpenAction << /S /JavaScript /JS (x) >> ")), "active"),
    ("cv", F.pdf(eof=b""), "unreadable"),
    ("cover_letter", F.docx(main_type=F.DOCM_MAIN), "active"),
    ("cover_letter", F.docx(body=F.field("DDE", "AUTO c:\\\\x.exe")), "active"),
    ("cover_letter", F.flag_encrypted(F.docx(extra={"word/styles.xml": b"<x/>"}), "word/styles.xml"), "password"),
], ids=["png-as-pdf", "empty", "encrypted", "javascript", "no-eof", "docm", "ddeauto", "encrypted-entry"])
def test_a_refused_file_refuses_the_whole_application_naming_the_file_and_its_reason(client, which, data, code) -> None:
    file_list = files(cv=data) if which == "cv" else files(letter=data)
    r = apply(client, file_list=file_list)
    assert r.status_code == 400 and errors(r) == [(which, code)], r.text
    assert rows() == []


def test_a_file_over_5_mb_is_named_and_the_api_s_2_mb_ceiling_does_not_answer_first(client) -> None:
    big = F.pdf()
    big = big[:-6] + b" " * (5 * MiB + 1 - len(big)) + big[-6:]
    r = apply(client, file_list=files(cv=big))
    assert r.status_code == 400 and errors(r) == [("cv", "size")], (r.status_code, r.text[:200])
    exact = big[:-7] + big[-6:]
    assert len(exact) == 5 * MiB
    assert apply(client, file_list=files(cv=exact), ip="203.0.113.13").status_code == 201


def test_the_part_s_content_type_and_the_file_s_name_are_never_the_kind(client) -> None:
    r = apply(client, file_list=[("cv", ("cv.pdf", F.docx(), "application/pdf")),
                                 ("cover_letter", ("letter.docx", F.pdf(), "application/msword"))])
    assert r.status_code == 201
    [row] = rows()
    assert (row["cv_kind"], row["letter_kind"]) == ("docx", "pdf")


# ───────────────────────────────────────── D5, D6, D11 b: the ceilings and the limit ─────────────────────────────────────────

def test_a_body_over_11_mib_is_refused_before_the_route_reads_it(client) -> None:
    from app.middleware import security
    assert security._BODY_LIMIT_OVERRIDES["/v1/internships"] == 11 * MiB
    filler = b"x" * (11 * MiB + 1)
    r = client.post(URL, content=filler, headers={"Content-Type": "multipart/form-data; boundary=b",
                                                   "X-Forwarded-For": "203.0.113.20"})
    assert r.status_code == 413 and rows() == []


def test_a_body_with_no_length_is_refused_411_before_it_is_read(client) -> None:
    sent = []

    def body():
        sent.append(1)
        yield b"--b\r\n"

    r = client.post(URL, content=body(), headers={"Content-Type": "multipart/form-data; boundary=b",
                                                   "X-Forwarded-For": "203.0.113.21"})
    assert r.status_code == 411, r.status_code
    assert rows() == []


def test_a_body_that_is_not_a_form_is_refused_in_one_word(client) -> None:
    r = client.post(URL, json=fields(), headers={"X-Forwarded-For": "203.0.113.22"})
    assert r.status_code == 400 and r.json() == {"detail": "form_unreadable"}
    many = {f"f{i}": "x" for i in range(30)}
    r = client.post(URL, data=many, files=files(), headers={"X-Forwarded-For": "203.0.113.23"})
    assert r.status_code == 400 and r.json() == {"detail": "form_unreadable"}


@pytest.fixture
def form_reads(monkeypatch):
    """Count each time a request's form is parsed (the body read): the limit and the ceiling answer before it."""
    from starlette.requests import Request
    calls = []
    real = Request.form

    def spy(self, *a, **kw):
        calls.append(self.url.path)
        return real(self, *a, **kw)

    monkeypatch.setattr(Request, "form", spy)
    return calls


def test_the_fourth_application_in_a_minute_from_one_address_is_429_before_its_body_is_read(client, form_reads) -> None:
    for _ in range(3):
        assert apply(client, ip="198.51.100.7").status_code == 201
    assert len(form_reads) == 3
    r = apply(client, ip="198.51.100.7")
    assert r.status_code == 429
    assert len(form_reads) == 3, "the refused request's body was read"
    assert apply(client, ip="198.51.100.8").status_code == 201, "another address has its own count"


def test_the_eleventh_application_in_an_hour_from_one_address_is_429(client, monkeypatch) -> None:
    import limits.storage.memory as mem
    import limits.strategies as strat
    import time as real_time

    clock = {"t": real_time.time()}

    class Clock:
        @staticmethod
        def time():
            return clock["t"]

        def __getattr__(self, name):
            return getattr(real_time, name)

    monkeypatch.setattr(mem, "time", Clock())
    monkeypatch.setattr(strat, "time", Clock(), raising=False)
    sent = 0
    for _ in range(4):                                         # three a minute, four minutes: ten by the fourth
        for _ in range(3):
            if sent == 10:
                break
            assert apply(client, ip="198.51.100.9").status_code == 201, sent
            sent += 1
        clock["t"] += 61
    assert sent == 10
    assert apply(client, ip="198.51.100.9").status_code == 429


def test_at_the_200_mb_ceiling_the_route_answers_paused_before_it_reads_a_body(client, form_reads, monkeypatch) -> None:
    from app.routers import internships
    assert internships.STORED_CEILING_BYTES == 200 * MiB
    assert apply(client, ip="198.51.100.30").status_code == 201
    stored = rows()[0]["cv_size"] + rows()[0]["letter_size"]
    monkeypatch.setattr(internships, "STORED_CEILING_BYTES", 2 * stored)    # two applications land exactly on it
    assert apply(client, ip="198.51.100.31").status_code == 201, "under the ceiling, one more is taken"
    reads = len(form_reads)
    r = apply(client, ip="198.51.100.32")
    assert r.status_code == 503 and r.json() == {"detail": "applications_paused"}, "at the ceiling, none more"
    assert len(form_reads) == reads and len(rows()) == 2


# ───────────────────────────────────────── B6: the two emails ─────────────────────────────────────────

@pytest.fixture
def sent(monkeypatch):
    out = []
    from app import email as email_mod
    monkeypatch.setattr(email_mod, "send_email", lambda **kw: out.append(kw) or True)
    return out


def test_the_alert_goes_to_every_enabled_superadmin_only_and_names_no_applicant(client, make_staff, sent) -> None:
    a, b = make_staff("superadmin"), make_staff("superadmin")
    off, op = make_staff("superadmin"), make_staff("operator")
    with SessionLocal() as db:
        db.execute(text("UPDATE staff_users SET disabled = true WHERE email = :e"), {"e": off["email"]})
        db.commit()
    assert apply(client, data=fields(cover_letter_text=None)).status_code == 201
    alerts = [m for m in sent if m["subject"] == "New internship application"]
    assert sorted(m["to"] for m in alerts) == sorted([a["email"], b["email"]])
    for m in alerts:
        for part in (m["html"], m["text"]):
            assert "An internship application came in." in part
            assert "Areas: UI/UX design, Cyber research, Marketing." in part
            assert get_settings().admin_url + "#/internships" in part
            for secret in ("Test Applicant", "applicant@example.com", "1234567", "Test University", "year 3",
                           "Test City", "github.com", "Every Monday", "GIKI", "letter.docx", "final", "Video"):
                assert secret not in part, secret
    assert "foxyaudit@gmail.com" not in [m["to"] for m in sent], "the shared inbox would keep it past 6 months"


def test_the_applicant_gets_the_confirmation_in_a1_6_s_words(client, sent) -> None:
    assert apply(client).status_code == 201
    [mine] = [m for m in sent if m["to"] == "applicant@example.com"]
    assert mine["subject"] == "We got your application \u00b7 Foxy Audit"
    for part in (mine["html"], mine["text"]):
        assert "We got your application" in part
        assert "Thanks for applying for an internship at Foxy Audit." in part
        assert ("Your application is with our team. We keep it for 6 months and then delete it, as our Privacy "
                "Policy says.") in part
        assert "get back to you" not in part and "shortly" not in part


def test_a_refused_application_sends_nothing(client, sent, make_staff) -> None:
    make_staff("superadmin")
    assert apply(client, data=fields(full_name=None)).status_code == 400
    assert sent == []


# ───────────────────────────────────────── section 6: logs ─────────────────────────────────────────

def test_no_answer_and_no_file_name_reaches_a_log(client, caplog, make_staff) -> None:
    make_staff("superadmin")
    caplog.set_level(logging.DEBUG)
    letter_words = "A cover letter written on the page, one line."
    r = apply(client, data=fields(cover_letter_text=letter_words), file_list=files(letter=False))
    assert r.status_code == 201
    r = apply(client, data=fields(full_name=None), file_list=files(cv=b"\x89PNG" + b"\x00" * 60), ip="203.0.113.40")
    assert r.status_code == 400
    for rec in caplog.records:
        line = rec.getMessage()
        for value in ("Test Applicant", "1234567", "Test University", "year 3", "Test City", "github.com",
                      "Every Monday", "In person at GIKI", "Video editing", letter_words, "final", "\u0645"):
            assert value not in line, (rec.name, line)
        if "applicant@example.com" in line:                     # as a lead's address, only where an email is sent
            assert rec.name == "foxy.email", (rec.name, line)


# ───────────────────────────────────────── B5: the table ─────────────────────────────────────────

def test_the_table_is_the_platform_s_with_no_workspace_no_row_security_and_no_customer_role() -> None:
    with engine.connect() as c:
        cols = {r[0] for r in c.execute(text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'internship_applications'"))}
        assert cols and "org_id" not in cols
        rls = c.execute(text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                             "WHERE relname = 'internship_applications'")).one()
        assert tuple(rls) == (False, False)
        for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
            assert c.execute(text("SELECT has_table_privilege('foxy_app', 'internship_applications', :p)"),
                             {"p": priv}).scalar() is False, priv


def test_the_staff_data_browser_does_not_list_the_table() -> None:
    from app.routers import admin_data
    assert "internship_applications" not in admin_data.TABLE_REGISTRY


def test_the_tests_wipe_the_table_between_tests() -> None:
    from tests.integration import conftest
    assert "internship_applications" in conftest._DATA_TABLES


def test_the_database_holds_the_rules_too(client) -> None:
    assert apply(client).status_code == 201
    bad = [
        "UPDATE internship_applications SET hours_per_week = 41",
        "UPDATE internship_applications SET areas = ARRAY['ux','design']",
        "UPDATE internship_applications SET areas = ARRAY[]::text[]",
        "UPDATE internship_applications SET cyber_side = NULL",
        "UPDATE internship_applications SET mondays = 'Some Mondays'",
        "UPDATE internship_applications SET join_from = 'From home'",
        "UPDATE internship_applications SET cv_kind = 'doc'",
        "UPDATE internship_applications SET cv_size = 5242881",
        "UPDATE internship_applications SET cover_letter_text = 'both'",
        "UPDATE internship_applications SET marketing_roles = ARRAY['Posters']",
    ]
    for stmt in bad:
        with engine.connect() as c:
            with pytest.raises(Exception) as caught:
                c.execute(text(stmt))
                c.commit()
            assert "check constraint" in str(caught.value).lower(), stmt


# ───────────────────────────────────────── B8 / D10: 6 months ─────────────────────────────────────────

def _age(rid: str, interval: str) -> None:
    with engine.begin() as c:
        c.execute(text(f"UPDATE internship_applications SET created_at = now() - interval '{interval}' WHERE id = :i"),
                  {"i": rid})


def test_the_worker_deletes_an_application_6_calendar_months_after_it_came_and_records_its_run(client) -> None:
    from app import usage
    for ip in ("203.0.113.50", "203.0.113.51", "203.0.113.52"):
        assert apply(client, ip=ip).status_code == 201
    old, young, days = [str(r["id"]) for r in rows()]
    _age(old, "6 months 1 second")
    _age(young, "6 months -1 second")
    _age(days, "6 months -12 hours")                       # 180.5 days at least: a days-for-months purge takes it
    with SessionLocal() as db:
        usage.run_once(db)
    left = {str(r["id"]) for r in rows()}
    assert left == {young, days}
    assert "internship applications purge" in usage.RETENTION_STEPS
    with engine.connect() as c:
        marker = c.execute(text("SELECT value FROM platform_config "
                                "WHERE key = 'ops.step.internship-applications-purge'")).scalar()
    assert marker and marker.get("ok_at"), marker


# ───────────────────────────────────────── B7 / D8: the staff console API ─────────────────────────────────────────

@pytest.fixture
def stored(client):
    """One application stored through the route (none at the base, which has no route: each test then fails on it)."""
    cv, letter = F.pdf(), F.docx()
    if apply(client, file_list=files(cv, letter)).status_code != 201:
        return None
    [row] = rows()
    return {"id": str(row["id"]), "cv": cv, "letter": letter}


def test_only_a_superadmin_reads_downloads_or_deletes(client, make_staff, staff_login, stored) -> None:
    assert stored, "no application could be stored"
    rid = stored["id"]
    for role in ("viewer", "operator"):
        s = make_staff(role)
        c = staff_login(s["email"], s["password"])
        assert c.get(ADMIN).status_code == 403
        assert c.get(f"{ADMIN}/{rid}/files/cv").status_code == 403
        assert c.delete(f"{ADMIN}/{rid}").status_code == 403
    assert client.get(ADMIN).status_code == 401
    assert len(rows()) == 1


def test_the_list_is_newest_first_with_when_each_goes_and_the_stored_total(client, make_staff, staff_login) -> None:
    for ip in ("203.0.113.60", "203.0.113.61"):
        assert apply(client, ip=ip, data=fields(full_name=f"Test Applicant {ip[-2:]}")).status_code == 201
    first, second = [str(r["id"]) for r in rows()]
    with engine.begin() as c:
        c.execute(text("UPDATE internship_applications SET created_at = timestamptz '2026-08-31 10:00+00' "
                       "WHERE id = :i"), {"i": first})
    s = make_staff("superadmin")
    body = staff_login(s["email"], s["password"]).get(ADMIN).json()
    apps = body["applications"]
    assert [a["id"] for a in apps] == [second, first]
    old = apps[1]
    assert old["delete_after"].startswith("2027-02-28"), old["delete_after"]   # calendar months, as Postgres adds them
    assert old["full_name"] == "Test Applicant 60" and old["areas"] == ["ux", "cy", "mk"]
    assert old["cv"]["name"] == CV_WIRE_NAME and old["cv"]["kind"] == "pdf" and old["cv"]["size"] > 0
    assert old["letter"]["kind"] == "docx"
    assert "cv_bytes" not in old and "bytes" not in old["cv"]
    total = sum(r["cv_size"] + (r["letter_size"] or 0) for r in rows())
    assert body["stored_bytes"] == total and body["ceiling_bytes"] == 200 * MiB


def test_the_list_says_none_came_when_none_came(make_staff, staff_login) -> None:
    s = make_staff("superadmin")
    body = staff_login(s["email"], s["password"]).get(ADMIN).json()
    assert body["applications"] == [] and body["stored_bytes"] == 0


def test_a_download_is_an_attachment_under_foxy_s_own_name_with_the_stored_kind(make_staff, staff_login, stored) -> None:
    assert stored, "no application could be stored"
    s = make_staff("superadmin")
    c = staff_login(s["email"], s["password"])
    rid = stored["id"]
    r = c.get(f"{ADMIN}/{rid}/files/cv")
    assert r.status_code == 200 and r.content == stored["cv"]
    assert r.headers["content-disposition"] == f'attachment; filename="internship-{rid[:8]}-cv.pdf"'
    assert r.headers["content-type"] == "application/pdf"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["content-security-policy"] == "sandbox"
    raw_headers = "\n".join(f"{k}: {v}" for k, v in r.headers.items())
    for piece in ("CV", "final", "filename*", "\u0645"):
        assert piece not in raw_headers, piece
    r = c.get(f"{ADMIN}/{rid}/files/letter")
    assert r.status_code == 200 and r.content == stored["letter"]
    assert r.headers["content-disposition"] == f'attachment; filename="internship-{rid[:8]}-letter.docx"'
    assert r.headers["content-type"] == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


def test_a_file_that_is_not_there_is_404(client, make_staff, staff_login) -> None:
    assert apply(client, file_list=files(letter=False), data=fields(cover_letter_text="Words.")).status_code == 201
    rid = str(rows()[0]["id"])
    s = make_staff("superadmin")
    c = staff_login(s["email"], s["password"])
    assert c.get(f"{ADMIN}/{rid}/files/letter").status_code == 404
    assert c.get(f"{ADMIN}/{uuid.uuid4()}/files/cv").status_code == 404
    assert c.get(f"{ADMIN}/{rid}/files/photo").status_code == 404
    assert c.get(f"{ADMIN}/not-an-id/files/cv").status_code in (404, 422)


def _audit() -> list:
    with engine.connect() as c:
        return [dict(r._mapping) for r in c.execute(text(
            "SELECT action, target_type, target_id, detail FROM admin_actions "
            "WHERE action LIKE 'internship.%' ORDER BY seq"))]


def test_each_download_is_in_the_staff_audit_chain_by_the_application_s_id_only(make_staff, staff_login, stored) -> None:
    assert stored, "no application could be stored"
    s = make_staff("superadmin")
    c = staff_login(s["email"], s["password"])
    c.get(f"{ADMIN}/{stored['id']}/files/cv")
    c.get(f"{ADMIN}/{stored['id']}/files/letter")
    assert _audit() == [
        {"action": "internship.download", "target_type": "internship_application", "target_id": stored["id"],
         "detail": {"file": "cv"}},
        {"action": "internship.download", "target_type": "internship_application", "target_id": stored["id"],
         "detail": {"file": "letter"}},
    ]


def test_a_delete_needs_the_emailed_code_and_is_in_the_audit_chain(make_staff, staff_login, step_up, stored) -> None:
    assert stored, "no application could be stored"
    s = make_staff("superadmin")
    c = staff_login(s["email"], s["password"], with_step_up=False)
    r = c.delete(f"{ADMIN}/{stored['id']}")
    assert r.status_code == 403 and r.json()["detail"] == "step_up_required"
    assert len(rows()) == 1 and _audit() == []
    step_up(c)
    r = c.delete(f"{ADMIN}/{stored['id']}")
    assert r.status_code == 200 and r.json() == {"status": "deleted"}
    assert rows() == []
    assert _audit() == [{"action": "internship.delete", "target_type": "internship_application",
                         "target_id": stored["id"], "detail": None}]
    assert c.delete(f"{ADMIN}/{stored['id']}").status_code == 404


# ─────────────────────────── server rework 1 (Amendment 4): RB6, RB7 and RB8 on the route ───────────────────────────

def _side_by_side(*calls):
    """Run each call on a thread of its own, at once; answers their results in order."""
    import threading
    out = [None] * len(calls)

    def run(i, call):
        out[i] = call()

    threads = [threading.Thread(target=run, args=(i, c)) for i, c in enumerate(calls)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    return out


def test_at_most_two_requests_check_their_files_at_once(client, monkeypatch) -> None:
    """RB6: the API is one process; three applications side by side, each check held open until three would be
    running, so a third check would show here. Two run at once; the third waits for a slot and is stored."""
    import threading
    import time
    from app.routers import internships
    real, lock, now = internships._check_files, threading.Lock(), {"running": 0, "most": 0}

    def counted(uploads):
        with lock:
            now["running"] += 1
            now["most"] = max(now["most"], now["running"])
        time.sleep(0.6)
        with lock:
            now["running"] -= 1
        return real(uploads)

    monkeypatch.setattr(internships, "_check_files", counted)
    answers = _side_by_side(*(lambda ip=ip: apply(client, ip=ip) for ip in ("198.51.100.61", "198.51.100.62",
                                                                             "198.51.100.63")))
    assert [r.status_code for r in answers] == [201, 201, 201], [r.text for r in answers]
    assert now["most"] == 2 and internships.CHECK_SLOTS == 2


def test_a_request_that_waits_past_its_time_for_a_slot_is_told_the_site_is_busy(client, monkeypatch) -> None:
    """RB6: both slots taken for longer than CHECK_WAIT_SECONDS (30 s; 0.3 s here): 503 `applications_busy`, whose
    words the page shows (Amendment 4: "We're busy checking other applications right now. Please send yours again
    in a few minutes."). Nothing is stored; once a slot is free the next is taken."""
    from app.routers import internships
    assert internships.CHECK_WAIT_SECONDS == 30.0
    monkeypatch.setattr(internships, "CHECK_WAIT_SECONDS", 0.3)
    assert internships._check_slots.acquire(blocking=False) and internships._check_slots.acquire(blocking=False)
    try:
        r = apply(client, ip="198.51.100.64")
    finally:
        internships._check_slots.release()
        internships._check_slots.release()
    assert r.status_code == 503 and r.json() == {"detail": "applications_busy"}, r.text
    assert rows() == []
    assert apply(client, ip="198.51.100.65").status_code == 201


def test_a_failed_store_carries_no_answer_and_no_file_byte(client, caplog, monkeypatch) -> None:
    """RB7: the engine keeps a statement's parameters in its errors (`app/db.py`, no `hide_parameters`), so a
    failed insert's error holds every answer and the CV's first bytes. Forced here as a real one: a file name past
    its column's 255 characters, the database refusing the row. The error the route raises, every exception it
    chains, and every log line hold none of them; the answer is the site's usual 500."""
    import traceback
    from fastapi.testclient import TestClient
    from app.main import app
    from app.routers import internships
    from tests.integration.edge_helpers import through_edge
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(internships, "_given_name", lambda name: "n" * 300)
    cv = F.pdf()
    secrets = ["Test Applicant", "applicant@example.com", "1234567", "Test University", "year 3", "Test City",
               "github.com", "Every Monday", "In person at GIKI", "Video editing", "%PDF-1.7", repr(cv[:20])[2:-1]]
    with pytest.raises(Exception) as caught:
        apply(TestClient(through_edge(app)), file_list=files(cv=cv), ip="198.51.100.66")
    chain, todo = [], [caught.value]                    # every exception it carries: cause, context, a group's own
    while todo and len(chain) < 50:
        exc = todo.pop()
        if exc is None or any(exc is seen for seen in chain):
            continue
        chain.append(exc)
        todo += [exc.__cause__, exc.__context__, *getattr(exc, "exceptions", ())]
    told = "".join(traceback.format_exception(caught.value)) + " ".join(repr(e) for e in chain)
    told += " ".join(rec.getMessage() for rec in caplog.records)
    assert "ApplicationNotStored" in {type(e).__name__ for e in chain}, told[:600]
    assert not [e for e in chain if type(e).__module__.split(".")[0] in ("sqlalchemy", "psycopg")], told[:600]
    for value in secrets:
        assert value not in told, (value, told[:600])
    r = apply(TestClient(through_edge(app), raise_server_exceptions=False), ip="198.51.100.67")
    assert r.status_code == 500 and rows() == []


def test_two_requests_side_by_side_cannot_both_pass_the_ceiling(client, monkeypatch) -> None:
    """RB8: the ceiling was read once, as each request started, so two side by side could both pass it. Each is
    held after that first read until both have made it, then both store: the second, re-reading the total inside
    its insert's transaction under the lock, is paused, and the total stays at or under the ceiling. Inside the
    store each read of the total waits up to 2 s for the other's: under the lock the other cannot read yet, so the
    wait runs out and the first goes on; without the lock both read before either inserts, as a race would have
    it, every time."""
    import sys
    import threading
    from app.routers import internships
    one = len(F.pdf()) + len(F.docx())
    monkeypatch.setattr(internships, "STORED_CEILING_BYTES", one + one // 2)          # room for one, not two
    both, reads = threading.Barrier(2, timeout=20), threading.Barrier(2, timeout=2)
    real_check, real_read = internships._check_files, getattr(internships, "_stored_in", None)

    def held(uploads):
        out = real_check(uploads)
        both.wait()                                                                 # both past the first read
        return out

    def held_read(db):
        total = real_read(db)
        if sys._getframe(1).f_code.co_name == "_store":                             # the store's read, not the first
            try:
                reads.wait()
            except threading.BrokenBarrierError:
                pass
        return total

    monkeypatch.setattr(internships, "_check_files", held)
    monkeypatch.setattr(internships, "_stored_in", held_read, raising=False)     # (the store's own read: none at
    #                                                                              62512c54, so there both store)
    answers = _side_by_side(lambda: apply(client, ip="198.51.100.68"), lambda: apply(client, ip="198.51.100.69"))
    codes = sorted(r.status_code for r in answers)
    assert codes == [201, 503], [r.text for r in answers]
    assert [r.json() for r in answers if r.status_code == 503] == [{"detail": "applications_paused"}]
    stored = sum(r["cv_size"] + (r["letter_size"] or 0) for r in rows())
    assert len(rows()) == 1 and stored <= internships.STORED_CEILING_BYTES


# ─────────────────────────── server rework 2 (Amendment 5): RC4, RC8 and RC10 on the route ───────────────────────────

_CEILING_LOCK_SQL = "SELECT pg_advisory_xact_lock(hashtext('foxy.internship_ceiling'), 0)"


def test_a_store_that_waits_past_its_time_for_the_ceiling_lock_is_told_the_site_is_busy(client, monkeypatch) -> None:
    """RC8: another session holds the ceiling's lock. The store waits for it at most CEILING_LOCK_TIMEOUT_MS (5 s;
    0.5 s here), then the route answers 503 `applications_busy` and stores nothing; with no bound it waited as long as
    the other held it (each such store holding one of the pooled connections the /v1 routes share)."""
    import threading
    from app.routers import internships
    monkeypatch.setattr(internships, "CEILING_LOCK_TIMEOUT_MS", 500, raising=False)
    out = {}
    worker = threading.Thread(target=lambda: out.update(r=apply(client, ip="198.51.100.70")))
    with engine.connect() as holder:
        held = holder.begin()
        holder.execute(text(_CEILING_LOCK_SQL))
        worker.start()
        worker.join(8.0)
        waited_past = worker.is_alive()
        held.rollback()                                       # the lock goes; a store still waiting then goes on
    worker.join(60)
    assert not waited_past, "the store still waited for the lock after 8 s"
    assert out["r"].status_code == 503 and out["r"].json() == {"detail": "applications_busy"}, out["r"].text
    assert rows() == []
    monkeypatch.undo()
    assert internships.CEILING_LOCK_TIMEOUT_MS == 5000
    assert apply(client, ip="198.51.100.71").status_code == 201


def test_at_most_eight_requests_wait_for_a_check_slot_and_a_ninth_is_told_at_once(client, monkeypatch) -> None:
    """RC10: a request reads its files into memory before it waits for a slot, so the waiting are bounded: with both
    slots taken and CHECK_WAITERS (8) waiting, a ninth is answered `applications_busy` at once. Once the slots are
    free the eight are checked and stored."""
    import threading
    import time
    from app.routers import internships
    monkeypatch.setattr(internships, "CHECK_WAIT_SECONDS", 30.0)
    answers, lock = [], threading.Lock()

    def post(ip: str) -> None:
        r = apply(client, ip=ip)
        with lock:
            answers.append(r)

    assert internships._check_slots.acquire(blocking=False) and internships._check_slots.acquire(blocking=False)
    waiters = [threading.Thread(target=post, args=(f"198.51.100.{80 + i}",)) for i in range(8)]
    ninth = {}
    try:
        for t in waiters:
            t.start()
        deadline = time.monotonic() + 15
        while getattr(internships, "_waiting", 8) < 8 and time.monotonic() < deadline:
            time.sleep(0.05)
        time.sleep(1.0)                                       # all eight past their reading, waiting for a slot
        started = time.monotonic()
        last = threading.Thread(target=lambda: ninth.update(r=apply(client, ip="198.51.100.90"),
                                                            took=time.monotonic() - started))
        last.start()
        last.join(3.0)
        told_at_once = not last.is_alive()
    finally:
        internships._check_slots.release()
        internships._check_slots.release()
    for t in waiters:
        t.join(60)
    last.join(60)
    assert told_at_once, "the ninth request waited for a slot"
    assert ninth["r"].status_code == 503 and ninth["r"].json() == {"detail": "applications_busy"}, ninth["r"].text
    assert sorted(r.status_code for r in answers) == [201] * 8, [r.text for r in answers]
    assert internships.CHECK_WAITERS == 8 and internships._waiting == 0


def test_a_failure_inside_the_file_checks_is_a_refused_file_not_a_500(client, monkeypatch) -> None:
    """RC4 through the route: whatever fails inside the reading, the file is refused as unreadable (A1.6's words for
    it), never the site's 500."""
    from app import file_checks

    def fails(*args, **kwargs):
        raise ValueError("forced")

    monkeypatch.setattr(file_checks._Pdf, "_read", fails)
    r = apply(client, ip="198.51.100.91")
    assert r.status_code == 400 and {"field": "cv", "code": "unreadable"} in r.json()["errors"], r.text
    assert rows() == []
