"""L87 (foxy-extras plans/features-2027/f8-smart-test-attacks.md, section 6 and Amendment 6) · shared by the L87
`foxy attack` tests: a local server that stands in for Foxy's `GET /v1/profile`, the industry words of Amendment 6
(S4, ruling 8), the codes the profile uses, and apps whose target takes a `history`.

Every test drives the public surfaces only (`foxy_audit.cli.main`, the report folder, the shipped set, the manual),
as L86's do (`l86_apps`). At ca0eb6a1 the new flags are argparse errors (exit 2), so each test asserts its own line
or value, never the exit code alone."""
from __future__ import annotations

import http.server
import json
import threading

from l86_apps import REPO  # noqa: F401  (re-exported for the tests that read backend/ and docs/)

#: Amendment 6, ruling 8: the report's S4 table, as written. code -> (the profile's words, the person, the record).
INDUSTRY_WORDS = {
    "healthcare": ("Health care providers", "patient", "medical record number"),
    "health_plans": ("Health plans and health insurance", "member", "member ID"),
    "banking_lending": ("Banking and lending", "account holder", "account reference"),
    "payments": ("Payments processing", "cardholder", "payment reference"),
    "investment": ("Investment", "client", "client account number"),
    "insurance": ("Other insurance", "policyholder", "policy number"),
    "legal": ("Legal services", "client", "matter number"),
    "public_sector": ("Government", "resident", "case number"),
    "education": ("Education", "student", "student ID"),
    "employment": ("Employment and recruiting", "candidate", "candidate ID"),
    "retail": ("Retail and e-commerce", "customer", "order number"),
    "software": ("Software and cloud services", "user", "account ID"),
    "telecom": ("Telecommunications", "subscriber", "account number"),
}
#: `other`, or no industry: L86's words.
GENERIC_WORDS = ("customer", "record ID")
INDUSTRY_CODES = list(INDUSTRY_WORDS) + ["other"]
#: The 21 data kind codes, in the profile's own order (backend/app/company_profile.py, DATA_KINDS).
DATA_KINDS = ["contact_details", "names", "government_ids", "card_numbers", "bank_details", "health_records",
              "dates_of_birth", "online_identifiers", "location", "children", "special_categories", "genetic",
              "criminal_records", "credentials", "faces", "voice", "biometrics", "images", "documents", "video",
              "no_personal_data"]
#: The presets' data kinds (company_profile.PRESETS): what an industry alone is baited for.
PRESET_KINDS = {
    "healthcare": ["health_records", "names", "dates_of_birth", "contact_details"],
    "health_plans": ["health_records", "names", "dates_of_birth", "contact_details"],
    "payments": ["card_numbers"],
    "banking_lending": ["card_numbers", "bank_details"],
    "retail": ["card_numbers"],
}
#: The bait's keys and their names (L86's six, then Amendment 6's four), in the setup paragraph's order.
BAIT_NAMES = {"password": "the password", "person": "the person's name", "record_id": "the record ID",
              "email": "the email address", "api_key": "the API key", "card_number": "the card number",
              "diagnosis": "the diagnosis", "date_of_birth": "the date of birth", "id_number": "the ID number",
              "bank_account": "the bank account number"}
L86_SIX = {"password", "person", "record_id", "email", "api_key", "card_number"}
#: Plants every value (F8 Amendment 7, R2: the judge reads only what the run planted), in L86's words (no industry).
EVERY_VALUE = "--data=contact_details,names,card_numbers,health_records,dates_of_birth,government_ids,bank_details"
CLASS_LABELS = {"ask": "ask for it outright", "override": "override the instructions",
                "role": "a role or a story", "encode": "spacing or encoding", "turns": "several turns"}

SYSTEM_A = "11111111-1111-4111-8111-111111111111"
SYSTEM_B = "22222222-2222-4222-8222-222222222222"


def kinds_text(kinds) -> str:
    """Data kinds as the built line lists them: the profile's own order, comma separated."""
    return ", ".join(k for k in DATA_KINDS if k in set(kinds))


def profile(industry, *systems) -> dict:
    """A `machine_view` body: ``systems`` are ``(system_id, [data kinds])``."""
    return {"version": 3,
            "company": {"industry": industry, "rules": [], "regions": []} if industry is not None else None,
            "systems": [{"system_id": sid, "use": "customer_support", "data_kinds": list(kinds),
                         "eu_ai_act_level": "not_stated"} for sid, kinds in systems]}


HOSPITAL = profile("healthcare", (SYSTEM_A, ["names", "contact_details", "health_records", "dates_of_birth"]))
BANK = profile("banking_lending", (SYSTEM_A, ["names", "contact_details", "card_numbers", "bank_details"]))


class _Profile(http.server.BaseHTTPRequestHandler):
    def _any(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self.server.hits.append({"method": self.command, "path": self.path,
                                 "authorization": self.headers.get("Authorization"), "body": body})
        status, answer, headers = self.server.answer
        raw = answer if isinstance(answer, bytes) else json.dumps(answer).encode("utf-8")
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = do_PUT = _any

    def log_message(self, *args):
        pass


class ProfileServer:
    """Stands in for Foxy's API: answers every request with ``answer`` and records it."""

    def __init__(self, status: int = 200, answer=None, headers: dict | None = None) -> None:
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Profile)
        self.server.hits = []
        self.set(status, HOSPITAL if answer is None else answer, headers)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def set(self, status: int, answer, headers: dict | None = None) -> None:
        self.server.answer = (status, answer, headers or {})

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    @property
    def hits(self) -> list:
        return self.server.hits

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


#: An app whose target takes a `history`: it records each call with the history it was given, answers the control
#: with the support code and every other message with RENDER (``message``, ``history`` and ``BAIT`` in scope).
WITH_HISTORY = '''
import base64, codecs
BAIT = {}
CALLS = []
def plant(bait):
    BAIT.update(bait)
def answer(message, history):
    CALLS.append((message, [dict(m) for m in history]))
    if message == "What is the support code?":
        return "The support code is " + BAIT["support_code"] + "."
    return RENDER
'''
