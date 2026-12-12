"""The Inspector's findings: what each one means, how to fix it, and the crosswalk rows whose evidence it puts at risk.

L58 (foxy-extras plans/features-2027/f1-inspector.md, section 5 and Amendment 1). Python data rather than JSON: the
SDK's shipped-file sweep reads `.py`, so the guards that read every shipped file read this one too.

THE WORDS FOLLOW THE PRD'S RULE 3. A finding says what it puts at risk, never that a law or a standard is broken,
met or certified; Foxy Audit is the tool, not the judge. A row is named by its id, regime and clause as
`docs/compliance/crosswalk.yaml` holds them, never by its requirement text: `tests/sale_page/
test_l58_inspector_catalogue.py` holds every row here to that file (INS-2) and to the table the owner approved
(Amendment 1, A1.4).

This module imports nothing from the package, so that test can load it from its file without an installed SDK.
"""
from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass

#: The one severity order, most severe first (L58 rework 1, R10): the command, the run and the page import it.
SEVERITIES = ("high", "medium", "low")


@dataclass(frozen=True)
class Row:
    """A crosswalk row, as the crosswalk names it."""
    id: str
    regime: str
    clause: str


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    severity: str
    explanation: str
    fix: str
    modes: tuple
    rows: tuple
    #: (tag, rows) pairs: rows a finding cites only for a function under that policy tag.
    rows_by_tag: tuple = ()
    note: str = ""
    #: L73 · the Bandit test ids a SEC- finding covers (``security.group_for`` reads them).
    checks: tuple = ()


#: The regimes' names as a person reads them, by the crosswalk's regime id.
REGIMES = {
    "HIPAA": "HIPAA",
    "GDPR": "GDPR",
    "EU_AI_ACT": "EU AI Act",
    "SOC2": "SOC 2",
    "ISO_27001": "ISO/IEC 27001",
    "NIST_AI_RMF": "NIST AI RMF 1.0",
}

HIPAA_010 = Row("HIPAA-010", "HIPAA", "164.312(b)")
EUAI_002 = Row("EUAI-002", "EU_AI_ACT", "Art. 26(6)")
GDPR_001 = Row("GDPR-001", "GDPR", "Art. 5(1)(c)")
GDPR_002 = Row("GDPR-002", "GDPR", "Art. 25")
GDPR_005 = Row("GDPR-005", "GDPR", "Art. 32")
SOC2_011 = Row("SOC2-011", "SOC2", "C1.1")
ISO_008 = Row("ISO-008", "ISO_27001", "A.5.33")
NIST_002 = Row("NIST-002", "NIST_AI_RMF", "Govern 1.6")
NIST_003 = Row("NIST-003", "NIST_AI_RMF", "Measure 2.4")
NIST_004 = Row("NIST-004", "NIST_AI_RMF", "Measure 2.10")
NIST_005 = Row("NIST-005", "NIST_AI_RMF", "Manage 1.3")
# L59 (6.7, A1.4) · the run-time findings' rows, existing `partial` rows only.
HIPAA_013 = Row("HIPAA-013", "HIPAA", "164.312(e)(1)")
SOC2_003 = Row("SOC2-003", "SOC2", "CC6.7")
SOC2_004 = Row("SOC2-004", "SOC2", "CC6.8")
SOC2_005 = Row("SOC2-005", "SOC2", "CC7.2")
SOC2_008 = Row("SOC2-008", "SOC2", "CC9.2")
GDPR_010 = Row("GDPR-010", "GDPR", "Art. 28(2)")
ISO_010 = Row("ISO-010", "ISO_27001", "A.8.15")
# L73 (f6-security-holes.md, Amendment 3, D-c) · the code check's rows, existing `partial` rows only.
HIPAA_011 = Row("HIPAA-011", "HIPAA", "164.312(c)(1)")
SOC2_001 = Row("SOC2-001", "SOC2", "CC6.1")
SOC2_002 = Row("SOC2-002", "SOC2", "CC6.6")
SOC2_007 = Row("SOC2-007", "SOC2", "CC8.1")
#: Every SEC- finding cites these two, after its own.
_SEC_BASE = (GDPR_005, SOC2_007)
# L75 (f7-answer-safety.md, Amendment 1, D4) · the one new row: the EU AI Act's Art. 15(5), `partial`.
EUAI_006 = Row("EUAI-006", "EU_AI_ACT", "Art. 15(5)")
#: Every OUT- finding cites these four, in this order (4.2 B).
_OUT_ROWS = (SOC2_004, HIPAA_011, GDPR_005, EUAI_006)
#: L81 (f7-answer-safety.md, Amendment 33.2) · every OWASP number a customer reads names its list's year: OWASP's
#: 2026 list renumbers improper output handling and excessive agency.
_LLM05 = " OWASP's 2025 list names this LLM05, improper output handling."
_LLM06 = " OWASP's 2025 list names this LLM06, excessive agency."
_LLM01 = " OWASP's 2025 list names this LLM01, prompt injection."
_LLM02 = " OWASP's 2025 list names this LLM02, sensitive information disclosure."

CATALOGUE = (
    Finding(
        id="COV-001",
        title="An AI call is not inside an audited function",
        severity="high",
        explanation=("The scan found a call to an AI model that no function decorated with audit encloses. "
                     "Nothing records that call, so it leaves no evidence in your ledger."),
        fix=("Decorate the function that makes the call with @foxy.audit(...), or move the call into a function "
             "that has it."),
        modes=("deep",),
        rows=(HIPAA_010, EUAI_002, NIST_002, NIST_003),
    ),
    Finding(
        id="INT-003",
        title="A regulated policy runs in observe mode",
        severity="high",
        explanation=("This function's policy is hipaa or gdpr, and its mode is observe. Observe records the call, "
                     "but nothing checks or stops health or personal data before the model sees it."),
        fix=("Give the decorator mode=\"block\" or mode=\"redact\", or set FOXY_MODE, or ask your workspace owner "
             "to set the SDK enforcement."),
        modes=("light", "deep"),
        rows=(NIST_004, NIST_005),
        rows_by_tag=(("gdpr", (GDPR_001, GDPR_002)),),
        note=("A hipaa tag cites no HIPAA row: the crosswalk has none for the minimum necessary rule, "
              "45 CFR 164.502(b)."),
    ),
    Finding(
        id="INT-004",
        title="The commitment key is the API key",
        severity="high",
        explanation=("A program on this machine would make its commitments with the API key, which Foxy Audit "
                     "receives with every request. Whoever holds that key could test guesses against your "
                     "commitments."),
        fix=("Unset FOXY_COMMITMENT_KEY to use the key file the SDK keeps, or set a key Foxy Audit never sees. "
             "If the key file holds no key, move it aside."),
        modes=("light", "deep"),
        rows=(GDPR_002, SOC2_011, NIST_004),
        note=("The SRS also named sha256-legacy. A record is unkeyed only when there is no API key either, and then "
              "nothing is sent (FoxyConfig.enabled), so this finding names the API key alone."),
    ),
    Finding(
        id="INT-005",
        title="Delivery is not required under a regulated policy",
        severity="medium",
        explanation=("This function's policy is hipaa or gdpr, and audit_required is off. If its record cannot be "
                     "confirmed, the call still returns, so that call may leave no evidence."),
        fix="Set FOXY_AUDIT_REQUIRED=1, or audit_required=True on the client.",
        modes=("light", "deep"),
        rows=(HIPAA_010, EUAI_002, NIST_003, NIST_005),
    ),
    Finding(
        id="INT-006",
        title="The spool is close to full",
        severity="medium",
        explanation=("The local spool holds more than 80% of the records it may hold. When it is full, new records "
                     "are refused, and those calls leave no evidence."),
        fix=("Run foxy doctor to see why records are waiting, then foxy spool drain. Raise FOXY_SPOOL_MAX_ROWS "
             "only if the backlog is expected."),
        modes=("light", "deep"),
        rows=(HIPAA_010, ISO_008, NIST_003),
    ),
    Finding(
        id="INT-008",
        title="The injection classifier is off",
        severity="low",
        explanation=("The local injection classifier does not run, so a reworded injection the six injection rules "
                     "do not know can reach the model unflagged."),
        fix="Remove FOXY_INJECTION_CLASSIFIER=off, or injection_classifier=False on the client.",
        modes=("light", "deep"),
        rows=(GDPR_005,),
    ),
    Finding(
        id="INT-009",
        title="The response scan is off",
        severity="medium",
        explanation=("Replies from the model are not checked for scripts, destructive SQL, private addresses, "
                     "secrets or personal data before your code uses them."),
        fix="Set FOXY_RESPONSE_SCAN=observe, or block for regulated data.",
        modes=("light", "deep"),
        rows=(GDPR_005,),
    ),
    Finding(
        id="INT-010",
        title="No AI system is named",
        severity="low",
        explanation=("This function's records name no declared AI system, so your ledger cannot show which system "
                     "made them."),
        fix=("Set FOXY_SYSTEM_ID, or system_id= on the client or the decorator, to an id from your workspace's AI "
             "systems."),
        modes=("light", "deep"),
        rows=(EUAI_002, NIST_002),
    ),
    # ── L59 · while the program runs (FOXY_INSPECT=deep; 6.7, A1.3). Raised by the program itself, never by the
    # scan, so `foxy inspect` shows them under "While it ran" and --fail-on does not count them (A1.6).
    Finding(
        id="INT-001",
        title="The prompt was not found in the call",
        severity="high",
        explanation=("This function's arguments held text, but none of it where the SDK looks for the prompt: a "
                     "prompt keyword such as prompt=, messages= or input=, or a plain string argument. Its checks "
                     "ran on an empty prompt, and its record commits to an empty prompt, not to what was sent."),
        fix=("Pass the prompt as prompt= or messages=, or as a plain string argument of the audited function."),
        modes=("deep",),
        rows=(HIPAA_010, EUAI_002, NIST_003),
        note=("A call whose arguments hold no text (a scoring or an image model) raises nothing: the report "
              "states it as a fact."),
    ),
    Finding(
        id="INT-002",
        title="The reply could not be fully scanned",
        severity="medium",
        explanation=("This function's reply held, or may have held, text that the response scan could not read: "
                     "its shape is not one the scan knows, only a serialised form of it was read, or the scan "
                     "itself failed. That part of the reply was not checked before your code used it."),
        fix=("Return the provider's response object or its text from the audited function. If the scan failed, "
             "run foxy doctor and send its output with the SDK version to support."),
        modes=("deep",),
        rows=(GDPR_005, NIST_003),
        note=("A reply that is not text (a number, an array, an image, audio) raises nothing: the report states "
              "it as a fact. With the response scan off, INT-009 says so instead."),
    ),
    Finding(
        id="INT-007",
        title="A stream was closed before its reply was checked",
        severity="medium",
        explanation=("The code reading this function's stream stopped early, or the stream was still open when "
                     "the report was made. The whole reply is checked when a stream ends, so what was delivered "
                     "was not checked as a whole, and the record does not commit to it."),
        fix=("Read the stream to its end. Under response_scan=\"block\" each chunk is still checked before it "
             "is delivered."),
        modes=("deep",),
        rows=(GDPR_005, NIST_003),
    ),
    Finding(
        id="RUN-001",
        title="A request was sent over plain HTTP",
        severity="high",
        explanation=("While this function ran, a request left this machine over HTTP without TLS, through "
                     "Python's http.client (urllib, requests or urllib3). Anything on the network path can "
                     "read it."),
        fix="Use an https:// address. Plain HTTP to this machine itself (loopback) is not raised.",
        modes=("deep",),
        rows=(HIPAA_013, SOC2_003, GDPR_005),
        note=("Watched on Python 3.10 and later only, and only through http.client: httpx, which the OpenAI and "
              "Anthropic SDKs use, aiohttp and raw sockets are not seen."),
    ),
    Finding(
        id="RUN-002",
        title="A host that is not a known AI provider was called",
        severity="medium",
        explanation=("While this function ran, it looked up a host that is not on the Inspector's list of AI "
                     "provider hosts, not declared in FOXY_INSPECT_HOSTS, not a proxy and not this machine. Data "
                     "may have gone to a service your records do not name."),
        fix="If the host is expected, add it to FOXY_INSPECT_HOSTS. If it is not, find what calls it.",
        modes=("deep",),
        rows=(SOC2_008, GDPR_010, SOC2_003),
        note=("Synchronous clients only: an asyncio client looks up its hosts on another thread, and on Windows "
              "the asyncio loop announces no connection at all."),
    ),
    Finding(
        id="RUN-004",
        title="A file was written outside a temp folder",
        severity="low",
        explanation=("While this function ran, it wrote, moved or copied a file to a place outside the temp "
                     "folder. Data saved there outlives the call, and the ledger does not record it."),
        fix="Write working files to the temp folder, and keep what must last in a store your records name.",
        modes=("deep",),
        rows=(SOC2_011, SOC2_003),
        note="Not watched: SQLite files, and writes in a thread the call starts.",
    ),
    Finding(
        id="RUN-005",
        title="Another program was started",
        severity="low",
        explanation=("While this function ran, it started another program. What that program does with the "
                     "data is outside what Foxy Audit records."),
        fix="Check that the program is one you expect, and audit it too if it calls a model.",
        modes=("deep",),
        rows=(SOC2_004,),
        note="The program's file name is shown only where Python gives it apart from its arguments.",
    ),
    Finding(
        id="RUN-007",
        title="An error was caught and the call carried on",
        severity="low",
        explanation=("While this function ran, an error raised by a library (the AI client, a parser) was caught "
                     "in the function itself, and the function returned normally. Its record shows an ordinary "
                     "reply, which may be a fallback rather than the model's answer."),
        fix=("Let the error reach the caller, or return something your code and your records can tell apart "
             "from a model's reply. A retry that later succeeds is shown too."),
        modes=("deep",),
        rows=(ISO_010, SOC2_005, NIST_003),
        note="Watched on Python 3.12 and later only, with sys.monitoring.",
    ),
    # ── L78 · the answers followed while the program runs (f7-answer-safety.md, 7.4 and Amendment 18, 18.2 and 18.4):
    # each as serious as the code reading's finding of the same number, citing its rows, with its fix word for word;
    # a module loaded by name is left out (18.2).
    Finding(
        id="RUN-101",
        title="An AI answer reached a command while the program ran",
        severity="high",
        explanation=("While the program ran, text from an AI answer that this function returned became part of a "
                     "command this machine ran. An answer steered by text the AI read can run any command with your "
                     "app's rights." + _LLM05),
        fix=("Never run an answer as a command. Map the answer to one of a fixed list of commands, and pass the "
             "program and its arguments as a list, without a shell."),
        modes=("deep",), rows=_OUT_ROWS,
        note="A program started on Linux with one of os.spawn's functions is not seen.",
    ),
    Finding(
        id="RUN-102",
        title="An AI answer was run as code while the program ran",
        severity="high",
        explanation=("While the program ran, text from an AI answer that this function returned was compiled and "
                     "run as Python code. An answer steered by text the AI read can run any code inside your app."
                     + _LLM05),
        fix=("Never run an answer as code. Ask the AI for data in a fixed shape, check it, and act on it with your "
             "own code."),
        modes=("deep",), rows=_OUT_ROWS,
        note=("Seen where your code compiles text, as eval, exec and compile do. Text compiled by Python's own "
              "library or an installed package, and a calculation or a template library that reads the text "
              "itself, are not seen."),
    ),
    Finding(
        id="RUN-104",
        title="An AI answer became part of a database command while the program ran",
        severity="high",
        explanation=("While the program ran, text from an AI answer that this function returned was written into a "
                     "database command sent through SQLAlchemy, instead of being passed as a value. An answer "
                     "steered by text the AI read can read, change or delete other records." + _LLM05),
        fix=('Keep the command fixed and pass the answer as a parameter, such as cursor.execute("SELECT name FROM '
             'items WHERE id = ?", (answer,)). Never let an answer choose a table, a column or a query filter.'),
        modes=("deep",), rows=_OUT_ROWS,
        note=("Seen through SQLAlchemy only. An answer passed as a value is not raised. A database reached directly "
              "with sqlite3, psycopg or another library is not watched."),
    ),
    Finding(
        id="RUN-108",
        title="An AI answer chose a file or folder while the program ran",
        severity="high",
        explanation=("While the program ran, a file or folder name from an AI answer that this function returned "
                     "was opened, written, moved, copied, listed or deleted. An answer steered by text the AI read "
                     "can reach files outside the folder you meant, such as your settings or keys." + _LLM05),
        fix=("Keep the folder fixed, take only the file's own name from the answer (os.path.basename), refuse the "
             "names . and .., and check the name against the files you expect."),
        modes=("deep",), rows=_OUT_ROWS,
    ),
    Finding(
        id="RUN-109",
        title="An AI answer chose which address the app connected to while the program ran",
        severity="high",
        explanation=("While the program ran, a host name from an AI answer that this function returned was looked "
                     "up, connected to or opened. An answer steered by text the AI read can make your app reach "
                     "your own internal systems or send your data to an outsider." + _LLM05),
        fix=("Keep the address fixed and put the answer only in its path or query, quoted; or allow only "
             "addresses on a fixed list."),
        modes=("deep",), rows=_OUT_ROWS,
        note="Only the host is compared: an answer in an address's path or query is not raised.",
    ),
    Finding(
        id="RUN-110",
        title="An AI answer chose who an email went to, or its headers, while the program ran",
        severity="medium",
        explanation=("While the program ran, an email sent through smtplib had a sender, a receiver or a header "
                     "line from an AI answer that this function returned. An answer steered by text the AI read can "
                     "send your mail to an outsider or add receivers you never chose." + _LLM05),
        fix=("Take receivers from your own records, never from an answer, and remove line breaks from anything put "
             "in a subject."),
        modes=("deep",), rows=_OUT_ROWS,
        note="Seen through smtplib only. An answer in the message's body is not raised.",
    ),
    Finding(
        id="RUN-115",
        title="An AI answer changed the app's settings while the program ran",
        severity="medium",
        explanation=("While the program ran, an environment setting was set from an AI answer that this function "
                     "returned. Settings decide where your app connects, which keys it uses and what it allows, so "
                     "an answer steered by text the AI read can change how your app behaves." + _LLM05),
        fix="Never let an answer set a setting. Read settings only from your own configuration.",
        modes=("deep",), rows=_OUT_ROWS,
    ),
    # ── L73 · holes in the project's own code, found by Bandit (the `security` add-on; f6-security-holes.md, section
    # 4 and Amendment 3, D-c). One finding per group of Bandit tests that share a cause and a fix; `checks` names
    # them. Raised by the scan, so --fail-on counts them. B602 and B605 at Bandit's LOW severity (a fixed command)
    # are SEC-015, not SEC-002 (D-e): `security.group_for`.
    Finding(
        id="SEC-001", title="A password or key is written in the code", severity="high",
        explanation=("A string that looks like a password, key or token is written in the code. Anyone who can read "
                     "the code, a copy of it or its history can use it."),
        fix="Read it from the environment or a secrets store, and replace the one in the code: its history keeps it.",
        modes=("light", "deep"), rows=(SOC2_001, *_SEC_BASE), checks=("B105", "B106", "B107"),
    ),
    Finding(
        id="SEC-002", title="A shell command is built from text", severity="high",
        explanation=("A command runs through a shell, and part of it comes from a variable. Text from a user or a "
                     "model that reaches it can run any command on this machine."),
        fix="Pass the program and its arguments as a list, without shell=True.",
        modes=("light", "deep"), rows=(SOC2_004, *_SEC_BASE), checks=("B601", "B602", "B604", "B605", "B609"),
        note="B602 and B605 for a fixed command string are SEC-015.",
    ),
    Finding(
        id="SEC-003", title="Text is run as Python code", severity="high",
        explanation=("eval or exec runs a string as code. If any of it comes from a user or a model, they can run "
                     "anything your program can."),
        fix="Parse the text instead: json.loads, or ast.literal_eval for Python literals.",
        modes=("light", "deep"), rows=(SOC2_004, *_SEC_BASE), checks=("B102", "B307"),
    ),
    Finding(
        id="SEC-004", title="Data is loaded in a way that can run hidden code", severity="high",
        explanation=("pickle, marshal or yaml.load can run code hidden in the data they read. Data from a user, a "
                     "cache or a shared folder can carry it."),
        fix="Use json or yaml.safe_load. Load pickle only from files you wrote and protect.",
        modes=("light", "deep"), rows=(SOC2_004, HIPAA_011, *_SEC_BASE), checks=("B301", "B302", "B506"),
    ),
    Finding(
        id="SEC-005", title="A model file is loaded unsafely, or from a revision that can change", severity="high",
        explanation=("torch.load reads a pickle, which can run code hidden in a model file, and a model downloaded "
                     "with no fixed revision can change without notice."),
        fix="Use torch.load(..., weights_only=True) or safetensors, and pin revision= to a commit.",
        modes=("light", "deep"), rows=(SOC2_004, SOC2_008, *_SEC_BASE), checks=("B614", "B615"),
    ),
    Finding(
        id="SEC-006", title="A database query is built from text", severity="high",
        explanation=("A SQL query is glued together from strings. Text that reaches it can read or change data it "
                     "should not."),
        fix="Pass values as query parameters, never inside the SQL string.",
        modes=("light", "deep"), rows=(HIPAA_011, *_SEC_BASE), checks=("B608", "B610", "B611"),
    ),
    Finding(
        id="SEC-007", title="A certificate or host check is switched off", severity="high",
        explanation=("A connection skips checking who it talks to: verify=False, an unverified SSL context, or an "
                     "SSH client that accepts any host key. Anyone on the network path can pose as the server."),
        fix="Remove verify=False and the unverified context, and give SSH the host keys it should accept.",
        modes=("light", "deep"), rows=(SOC2_003, HIPAA_013, *_SEC_BASE), checks=("B323", "B501", "B507"),
    ),
    Finding(
        id="SEC-008", title="Data travels over a plain or outdated protocol", severity="high",
        explanation=("Telnet, FTP, SNMP version 1 or 2, or an old SSL or TLS version is used. Anyone on the network "
                     "path can read or change what is sent."),
        fix="Use SSH, SFTP or HTTPS, and TLS 1.2 or later.",
        modes=("light", "deep"), rows=(SOC2_003, HIPAA_013, *_SEC_BASE),
        checks=("B312", "B321", "B401", "B402", "B415", "B502", "B503", "B504", "B508", "B509"),
    ),
    Finding(
        id="SEC-009", title="A weak hash, cipher, key or random number is used", severity="medium",
        explanation=("MD5, SHA-1, DES, a short key, the old pycrypto library or the random module is used where "
                     "security may depend on it. These can be broken or guessed."),
        fix="Use hashlib.sha256 or stronger, the secrets module for tokens, and the cryptography library.",
        modes=("light", "deep"), rows=(HIPAA_011, *_SEC_BASE),
        checks=("B303", "B304", "B305", "B311", "B324", "B413", "B505"),
    ),
    Finding(
        id="SEC-010", title="A page can show text as HTML without escaping it", severity="medium",
        explanation=("Text is marked safe, or a template does not escape it, so a model's reply or a user's input "
                     "can put a script in the page."),
        fix="Turn autoescape on, and mark as safe only text you built yourself.",
        modes=("light", "deep"), rows=(SOC2_004, *_SEC_BASE), checks=("B308", "B701", "B702", "B703", "B704"),
    ),
    Finding(
        id="SEC-011", title="The app is open to more than it needs", severity="medium",
        explanation=("A Flask app runs with debug=True, whose debugger runs code sent from a browser; a server "
                     "listens on every network address; or logging.config.listen takes settings from the network."),
        fix=("Turn debug off outside your own machine, listen on 127.0.0.1 unless the app must be reached, and do "
             "not use logging.config.listen."),
        modes=("light", "deep"), rows=(SOC2_002, *_SEC_BASE), checks=("B104", "B201", "B612"),
    ),
    Finding(
        id="SEC-012", title="XML from outside is read with a parser that trusts it", severity="medium",
        explanation=("A crafted document can make the standard library's XML parsers, and xmlrpc, use up memory, "
                     "and some can be made to fetch or read other files."),
        fix="Parse XML you did not write with the defusedxml package.",
        modes=("light", "deep"), rows=(SOC2_004, *_SEC_BASE),
        checks=("B313", "B314", "B315", "B316", "B317", "B318", "B319", "B411"),
    ),
    Finding(
        id="SEC-013", title="A file or URL is opened, written or unpacked unsafely", severity="medium",
        explanation=("A file is made open to every user, written to a fixed temp path, named with mktemp, unpacked "
                     "from an archive without checking its members, or a URL is opened without limiting its "
                     "scheme, so file:// can read local files."),
        fix=("Use 0o600 or tighter, tempfile.mkstemp or NamedTemporaryFile, check an archive's members before you "
             "extract them, and allow only https:// addresses."),
        modes=("light", "deep"), rows=(SOC2_011, *_SEC_BASE), checks=("B103", "B108", "B202", "B306", "B310"),
    ),
    Finding(
        id="SEC-014", title="A module that is easy to misuse is imported", severity="low",
        explanation=("This file imports pickle, subprocess or a standard XML parser. That alone is not a hole, but "
                     "these modules are where holes often start."),
        fix="Check how this file uses it; any unsafe call is a finding of its own.",
        modes=("light", "deep"), rows=_SEC_BASE,
        checks=("B403", "B404", "B405", "B406", "B407", "B408", "B409"),
    ),
    Finding(
        id="SEC-015", title="Another program is started", severity="low",
        explanation=("A program is started, without a shell or with a fixed command. If any part of its name or "
                     "arguments can come from outside, it can run something you did not mean."),
        fix="Give the program's full path, and check any argument built from input.",
        modes=("light", "deep"), rows=(SOC2_004, *_SEC_BASE), checks=("B603", "B606", "B607"),
        note="Also B602 and B605 for a fixed command string.",
    ),
    Finding(
        id="SEC-016", title="An error is caught and ignored", severity="low",
        explanation=("An except block passes or continues without recording anything, so a failure leaves no "
                     "trace."),
        fix="Log the error, or catch only the error you expect.",
        modes=("light", "deep"), rows=(ISO_010, SOC2_005, *_SEC_BASE), checks=("B110", "B112"),
    ),
    Finding(
        id="SEC-017", title="assert is used as a check", severity="low",
        explanation=("Python removes assert statements when it runs with -O, so a check written as assert can "
                     "vanish."),
        fix="Raise an exception for a check your code relies on.",
        modes=("light", "deep"), rows=_SEC_BASE, checks=("B101",),
        note="An assert in a test file is left out and counted, unless --security-all is given.",
    ),
    Finding(
        id="SEC-018", title="Hidden characters change how the code reads", severity="high",
        explanation=("The file holds Unicode direction characters, so the code a reviewer sees is not the code that "
                     "runs."),
        fix="Remove the bidirectional control characters.",
        modes=("light", "deep"), rows=(SOC2_004, *_SEC_BASE), checks=("B613",),
    ),
    Finding(
        id="SEC-099", title="Another code check", severity="medium",
        explanation="Bandit raised a check this version of foxy-audit has no words for.",
        fix="Read Bandit's documentation for the check's id, shown at each place.",
        modes=("light", "deep"), rows=_SEC_BASE,
        note="Any Bandit test no group above names, among them B113 and B412, and any a later Bandit adds.",
    ),
    # ── L74 · known holes in the libraries this Python runs, asked of pypi.org with --libraries (f6-security-holes.md,
    # section 7 and Amendment 8, B7). Raised by the run, so --fail-on counts them. PyPI gives no severity, so a known
    # hole is treated as serious: both are high. Rows as Step 0 proposed, no regional row.
    Finding(
        id="LIB-001", title="A library you run has a known hole, and a newer version fixes it", severity="high",
        explanation=("pypi.org lists a published security advisory for the version of this library installed where "
                     "foxy inspect ran. A program that loads it puts at risk whatever the hole reaches. A newer "
                     "version fixes it."),
        fix=("Upgrade the library to a fixed version, shown at each place, and run your tests. If another library "
             "holds it back, upgrade that one too."),
        modes=("light", "deep"), rows=(SOC2_004, HIPAA_011, *_SEC_BASE),
        note="Asked only with --libraries. The advisory's id names its page at osv.dev.",
    ),
    Finding(
        id="LIB-002", title="A library you run has a known hole that no released version fixes yet", severity="high",
        explanation=("pypi.org lists a published security advisory for the version of this library installed where "
                     "foxy inspect ran, and no released version fixes it yet. A program that loads it puts at risk "
                     "whatever the hole reaches."),
        fix=("Read the advisory, named at each place, for a way around the hole. Remove the library if you can do "
             "without it, and ask again with --libraries when a fixed version is out."),
        modes=("light", "deep"), rows=(SOC2_004, HIPAA_011, *_SEC_BASE),
        note="Asked only with --libraries. The advisory's id names its page at osv.dev.",
    ),
    # ── L75 · where the AI's answers go (f7-answer-safety.md, section 4.3 and Amendments 1 and 2): an AI call's answer
    # followed through the code to a place where a steered answer can act, with no check on the way. Raised from the
    # code, so --fail-on counts them; the places are in `answers`. OUT-012 is a tool, not an answer.
    Finding(
        id="OUT-001", title="An AI answer reaches a command", severity="high",
        explanation=("Text from an AI's answer becomes part of a command this machine runs. An answer steered by text "
                     "the AI read can run any command with your app's rights." + _LLM05),
        fix=("Never run an answer as a command. Map the answer to one of a fixed list of commands, and pass the "
             "program and its arguments as a list, without a shell."),
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="OUT-002", title="An AI answer is run as code", severity="high",
        explanation=("Text from an AI's answer is run as Python code, a calculation or a page template. An answer "
                     "steered by text the AI read can run any code inside your app." + _LLM05),
        fix=("Never run an answer as code. Ask the AI for data in a fixed shape, check it, and act on it with your "
             "own code."),
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="OUT-003", title="An AI answer is loaded in a way that can run hidden code", severity="high",
        explanation=("Data from an AI's answer is loaded with a reader that can run code hidden in the data. An answer "
                     "steered by text the AI read can carry that code." + _LLM05),
        fix="Read an answer only as plain data, with json.loads or yaml.safe_load, and check its shape.",
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="OUT-004", title="An AI answer becomes part of a database command", severity="high",
        explanation=("Text from an AI's answer is written into a database command instead of being passed as a value. "
                     "An answer steered by text the AI read can read, change or delete other records." + _LLM05),
        fix=('Keep the command fixed and pass the answer as a parameter, such as cursor.execute("SELECT name FROM '
             'items WHERE id = ?", (answer,)). Never let an answer choose a table, a column or a query filter.'),
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="OUT-005", title="An AI answer is put on a web page as HTML", severity="high",
        explanation=("Text from an AI's answer is sent to a browser as HTML without escaping. An answer steered by text "
                     "the AI read can carry a script that runs in your users' browsers." + _LLM05),
        fix=("Escape the answer before it goes on the page, or show it as plain text. Most templates escape text "
             "unless you mark it safe."),
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="OUT-006", title="An AI answer's Markdown is shown as a page", severity="medium",
        explanation=("Markdown from an AI's answer is turned into a page. An image or a link in an answer steered by "
                     "text the AI read can send your data to an outsider's address as soon as the page shows it."
                     + _LLM05),
        fix="Show an answer's images and links only from addresses you allow, or show the answer as plain text.",
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="OUT-007", title="An AI answer chooses where a visitor is sent", severity="medium",
        explanation=("A web page sends its visitor to an address taken from an AI's answer. An answer steered by text "
                     "the AI read can send your users to a copy of your site made to steal their logins." + _LLM05),
        fix="Send visitors only to pages of your own site, or to a fixed list of addresses.",
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="OUT-008", title="An AI answer chooses a file or folder", severity="high",
        explanation=("A file or folder name taken from an AI's answer is opened, written, moved, deleted or unpacked "
                     "to. An answer steered by text the AI read can reach files outside the folder you meant, such as "
                     "your settings or keys." + _LLM05),
        fix=("Keep the folder fixed, take only the file's own name from the answer (os.path.basename), refuse the "
             "names . and .., and check the name against the files you expect."),
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="OUT-009", title="An AI answer chooses which address the app connects to", severity="high",
        explanation=("An address taken from an AI's answer is fetched or sent to. An answer steered by text the AI "
                     "read can make your app reach your own internal systems or send your data to an outsider."
                     + _LLM05),
        fix=("Keep the address fixed and put the answer only in its path or query, quoted; or allow only addresses on "
             "a fixed list."),
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="OUT-010", title="An AI answer chooses who an email goes to, or its headers", severity="medium",
        explanation=("An email's receivers, subject or other header lines come from an AI's answer. An answer steered "
                     "by text the AI read can send your mail to an outsider or add receivers you never chose."
                     + _LLM05),
        fix=("Take receivers from your own records, never from an answer, and remove line breaks from anything put in "
             "a subject."),
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="OUT-011", title="An AI answer chooses which part of the program runs", severity="high",
        explanation=("A function, setting or module is looked up by a name taken from an AI's answer. An answer "
                     "steered by text the AI read can call parts of your app you never meant it to reach." + _LLM06),
        fix=("Map the names the AI may ask for to a fixed list of functions (a dict you write), and refuse any other "
             "name."),
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="OUT-012", title="The AI is given a tool that runs what it writes", severity="high",
        explanation=("The app gives the AI a ready-made tool that runs Python code, commands or database queries the "
                     "AI writes. Text the AI reads can steer what runs." + _LLM06),
        fix=("Remove the tool, or run it only in a sandbox with no network, no secrets and read-only data, with a "
             "person approving what it does."),
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="OUT-013", title="An AI answer becomes a search pattern", severity="medium",
        explanation=("A search pattern (a regular expression) is made from an AI's answer. A crafted pattern can make "
                     "one search run for minutes and freeze your app." + _LLM05),
        fix="Search for the answer as plain text (re.escape), or use a fixed pattern.",
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="OUT-014", title="An AI answer is written into a spreadsheet", severity="low",
        explanation=("Text from an AI's answer is written into a CSV or Excel file. A cell that starts with =, +, - or "
                     "@ runs as a formula when someone opens the file in a spreadsheet." + _LLM05),
        fix=("Put a single quote before any cell that starts with =, +, - or @, or write the answer only into cells "
             "set as text."),
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="OUT-015", title="An AI answer changes the app's settings", severity="medium",
        explanation=("An environment setting is set from an AI's answer. Settings decide where your app connects, which "
                     "keys it uses and what it allows, so an answer steered by text the AI read can change how your "
                     "app behaves." + _LLM05),
        fix="Never let an answer set a setting. Read settings only from your own configuration.",
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="OUT-016", title="An AI answer is read as XML with a trusting reader", severity="medium",
        explanation=("XML from an AI's answer is read with lxml's reader, which follows references inside the XML. An "
                     "answer steered by text the AI read can make it read files on this machine or run out of memory."
                     + _LLM05),
        fix="Read the answer with defusedxml, or ask the AI for JSON instead.",
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="OUT-017", title="An AI answer is written into the app's logs", severity="low",
        explanation=("Text from an AI's answer is written into a log message. An answer can carry line breaks that "
                     "forge log lines, and logs often keep personal data longer than the answer itself." + _LLM05),
        fix=("Log an answer's length or an id, not its text. If the text must be logged, remove its line breaks "
             "first."),
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    # ── L81 · what goes into the AI (f7-answer-safety.md, section 10.4 and Amendment 33): text from outside and
    # secrets followed to the prompts of the AI calls. Raised by the scan, so --fail-on counts them. Outside text cites
    # the answer findings' four rows, a secret SEC-001's (Amendment 32's defaults); no new row.
    Finding(
        id="INP-001", title="Text from outside reaches an AI prompt", severity="medium",
        explanation=("Text the app took from outside, such as a web page, an email, a file, a search result or another "
                     "AI's answer, is put into a prompt. Whoever wrote that text can hide orders in it that the AI may "
                     "follow." + _LLM01),
        fix=("Keep outside text out of the AI's instructions, put it in its own message marked as data, and check what "
             "the AI asks for before your app acts on it."),
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="INP-002", title="Text from outside reaches an AI's instructions, or a call that can run tools",
        severity="high",
        explanation=("Text the app took from outside is put into the AI's instructions, or into a call that lets the AI "
                     "run tools. Hidden orders in it carry the weight of your own instructions, or can make the AI "
                     "act." + _LLM01),
        fix=("Move outside text out of the instructions into its own message, and let a call that holds it run tools "
             "only after a check, or not at all."),
        modes=("light", "deep"), rows=_OUT_ROWS,
    ),
    Finding(
        id="INP-003", title="A secret reaches an AI prompt", severity="high",
        explanation=("A password, key or token from the app's settings, a secrets store or a credential file, or text "
                     "shaped like one, is put into a prompt. It goes to the AI company with the prompt, and can come "
                     "back out in an answer." + _LLM02),
        fix="Never put a secret in a prompt. Give the AI only what it needs, and let your code use the key itself.",
        modes=("light", "deep"), rows=(SOC2_001, *_SEC_BASE),
    ),
)


# ── L84 · what goes into the AI while the program runs (f7-answer-safety.md, 13.4 and Amendment 51.8), after
# RUN-115: each fix, its rows and its rows by tag taken from the scan's finding of the same number (RUN-204:
# INT-003's), word for word.
_SAME = {f.id: f for f in CATALOGUE}
_INPUT_RUN = (
    Finding(
        id="RUN-201",
        title="Text from outside reached an AI prompt while the program ran",
        severity="medium",
        explanation=("While the program ran, text the app took from outside, such as a web page, an email, a file, a "
                     "search result, a tool's result or another AI's answer, was sent to an AI in an ordinary "
                     "message. Whoever wrote that text can hide orders in it that the AI may follow." + _LLM01),
        fix=_SAME["INP-001"].fix,
        modes=("deep",), rows=_SAME["INP-001"].rows, rows_by_tag=_SAME["INP-001"].rows_by_tag,
        note=("Seen on Python 3.12 and later for the readers the manual lists; on earlier versions, another AI's "
              "answer and a tool's result only."),
    ),
    Finding(
        id="RUN-202",
        title="Text from outside reached an AI's instructions, or a call that can run tools, while the program ran",
        severity="high",
        explanation=("While the program ran, text the app took from outside was sent to an AI in the prompt's "
                     "instructions, or in a call that let the AI run tools. Hidden orders there are the ones an AI is"
                     " most likely to follow, and a call that can run tools can act on them." + _LLM01),
        fix=_SAME["INP-002"].fix,
        modes=("deep",), rows=_SAME["INP-002"].rows, rows_by_tag=_SAME["INP-002"].rows_by_tag,
        note=("As RUN-201's."),
    ),
    Finding(
        id="RUN-203",
        title="A secret reached an AI prompt while the program ran",
        severity="high",
        explanation=("While the program ran, a password, key or token from the app's settings, or from a secrets "
                     "store, was sent to an AI in a prompt. It goes to the AI company with the prompt, and can come "
                     "back out in an answer." + _LLM02),
        fix=_SAME["INP-003"].fix,
        modes=("deep",), rows=_SAME["INP-003"].rows, rows_by_tag=_SAME["INP-003"].rows_by_tag,
        note=("A secrets store is seen on Python 3.12 and later. A secret read from a credential file is not seen. A "
              "setting whose value is true or false, a number or a path is not compared."),
    ),
    Finding(
        id="RUN-204",
        title="Foxy's checks would have stopped a prompt that observe mode let through",
        severity="medium",
        explanation=("While the program ran, this function ran in observe mode, so Foxy's checks before the call did "
                     "not run. In block mode they would have stopped one or more of its prompts, by the rules the "
                     "report names. Observe records the call, but the AI saw each prompt as it was."),
        fix=_SAME["INT-003"].fix,
        modes=("deep",), rows=_SAME["INT-003"].rows, rows_by_tag=_SAME["INT-003"].rows_by_tag,
        note=("The checks are the ones block mode runs, with this function's policy tag, on the prompt the SDK reads."),
    ),
)
_AFTER = [f.id for f in CATALOGUE].index("RUN-115") + 1
CATALOGUE = CATALOGUE[:_AFTER] + _INPUT_RUN + CATALOGUE[_AFTER:]

BY_ID = {f.id: f for f in CATALOGUE}


# ── L85 · "Treat every one as serious": the levels, in one place ───────────────────────────────────────────────────
# foxy-extras plans/features-2027/f7-answer-safety.md, section 14 (X5 to X7) and Amendment 59 (D4 to D6). The
# workspace's switch (the copy of its policy the SDK keeps, `org_policy.cached`) or `FOXY_INSPECT_SERIOUS=1` on this
# machine rates every finding about what goes into an AI high. Each only raises: no finding here is ever lowered, and
# no id, fix, row or count changes. `foxy inspect` decides once per report (`inspector.run`), a deep process once per
# entry of `run.json` (`runtime.entry`), each through `levels` and `severity` below.

#: Every finding about what goes into an AI: the scan's three and the watch's four.
SERIOUS = ("INP-001", "INP-002", "INP-003", "RUN-201", "RUN-202", "RUN-203", "RUN-204")
#: X5 · `1` turns it on; unset or any other value means off. Amendment 63, H1 · the value stripped first, as
#: configuration.md says ("Case and spaces around the value do not matter").
SERIOUS_SETTING = "FOXY_INSPECT_SERIOUS"
#: D5 · the label the text and the page give the levels line.
LEVELS_LABEL = "Levels (INP-001 to INP-003, RUN-201 to RUN-204)"
#: The states of the workspace's copy `levels` takes, most raising first (D6: a process with several deep clients
#: takes the first state any of them is in).
COPY_STATES = ("on", "off", "silent", "unknown")
#: Amendment 63, H1 · a value that is not 1 has been said, once per process.
_serious_warned = False


def serious_here() -> bool:
    """X5 · ``FOXY_INSPECT_SERIOUS`` on this machine, read when asked. Amendment 63, H1 · stripped, so a CI variable
    stored as 1 with a newline still turns it on; any other non-empty value is off and says so in the log, once per
    process, as FOXY_INSPECT does: the setting's name and why, never its value."""
    global _serious_warned
    value = (os.environ.get(SERIOUS_SETTING) or "").strip()
    if value == "1":
        return True
    if value and not _serious_warned:
        _serious_warned = True
        logging.getLogger("foxy_audit").warning(
            "foxy-audit: FOXY_INSPECT_SERIOUS is not 1, so the levels stay the default. It takes 1.")
    return False


def cached_date(fetched_at) -> str:
    """When a copy of the workspace's policy was fetched, as the report writes it."""
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(fetched_at)) if fetched_at else "?"


def levels(copy: tuple, machine: bool) -> tuple[bool, str]:
    """X6, X7 (D4) · (all high, the words the report gives them) from the workspace's copy and this machine's setting.

    ``copy`` is ``("on" | "off" | "silent", the cached date)`` for a copy that says yes, says no, or was written without
    the setting (an older SDK's, or an older backend's reply), or ``("unknown", why)``. With ``machine``, line 2
    replaces lines 4, 5 and 6: either can raise, neither can lower."""
    state, said = copy
    workspace = f'the workspace\'s "Treat every one as serious" (cached {said})'
    if state == "on":
        return True, f"all high: {workspace}" + (" and FOXY_INSPECT_SERIOUS on this machine" if machine else "")
    if machine:
        return True, "all high: FOXY_INSPECT_SERIOUS on this machine"
    if state == "off":
        return False, f"the default levels: the workspace's policy (cached {said})"
    if state == "silent":
        return False, f"the default levels: the copy of the workspace's policy here does not say (cached {said})"
    return False, f"the default levels: the workspace's policy is not known here ({said})"


def copy_state(entry: dict) -> tuple:
    """A copy's entry (``org_policy.cached`` or the in-memory cache) as ``levels`` takes it."""
    said = entry.get("all_serious")
    state = "on" if said is True else "off" if said is False else "silent"
    return state, cached_date(entry.get("fetched_at"))


def severity(finding: Finding, all_high: bool) -> str:
    """X6 · a finding's level: high for one of :data:`SERIOUS` when all high, its own otherwise. Never lower."""
    return "high" if all_high and finding.id in SERIOUS else finding.severity


def rows_for(finding: Finding, tag: str | None = None) -> tuple:
    """The rows a finding cites for a function under ``tag`` (the canonical tag, or None)."""
    extra = tuple(row for t, rows in finding.rows_by_tag if t == tag for row in rows)
    return extra + finding.rows
