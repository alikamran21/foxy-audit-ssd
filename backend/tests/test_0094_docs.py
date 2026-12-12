"""#423 · #443 · after 0094 no operator or compliance document names a deleted command or a dropped column as present.

0094 dropped `sso_connections.client_secret`, `webhook_subscriptions.secret`, `login_events.ip` and `.user_agent`, and
the two one-shot commands that emptied them (`app.encrypt_stored_secrets`, `app.hash_login_events`). An operator
following `deploy/.env.example` ran a module that no longer exists, and the record of processing told a regulator the
plain columns were still there until a command converted them (MAIN's gate of L22). History may name the commands;
nothing may tell anyone to run them, or say the columns hold anything.

L28 · #613 · the scan read two folders (`deploy/.env.example`, `docs/compliance/`) and matched each sentence exactly,
so `python3 -m app.hash_login_events` in a runbook, or a claim re-wrapped across a line, passed. It reads every text
document under `docs/` and `deploy/` and the two READMEs, matches a command however it is spelled (any Python, any
spacing) and a claim whatever its case and line breaks; the controls show what the old scan let through.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_TEXT = {".md", ".yaml", ".yml", ".txt", ".conf", ".sh", ".example", ".env", ""}
DOCS = sorted(p for folder in ("docs", "deploy") for p in (ROOT / folder).rglob("*")
              if p.is_file() and p.suffix.lower() in _TEXT) + [ROOT / "README.md", ROOT / "backend" / "README.md"]

#: a deleted command as someone would be told to run it: any Python, any spacing, `python -m` or `-m` alone
RUN = re.compile(r"(?:python[\w.]*\s+)?-m\s+app\.(?:encrypt_stored_secrets|hash_login_events)\b", re.I)
#: The present-tense claims about the dropped columns the gate found, each as it read.
STALE = (
    "rows written before 0084 keep them",
    "not yet converted",
    "until then every reader derives",
    "still hold the plain `ip`",
    "stay NULL on every new row",
    "The plain columns are dropped by a later CONTRACT revision",
)


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace")


def _flat(text: str) -> str:
    """Case and line breaks out of the way: a claim re-wrapped or re-cased is the same claim."""
    return re.sub(r"\s+", " ", text).lower()


def _stale(text: str) -> list[str]:
    flat = _flat(text)
    return [s for s in STALE if _flat(s) in flat]


def test_no_document_tells_anyone_to_run_a_deleted_command():
    found = [f"{p.relative_to(ROOT)}: {m.group(0)}" for p in DOCS for m in RUN.finditer(_read(p))]
    assert found == [], found


def test_no_document_says_a_dropped_column_still_holds_anything():
    found = [f"{p.relative_to(ROOT)}: {s!r}" for p in DOCS for s in _stale(_read(p))]
    assert found == [], found


def test_the_scan_reads_the_documents_it_names():
    names = {p.relative_to(ROOT).as_posix() for p in DOCS}
    assert len(DOCS) > 15 and all(p.is_file() for p in DOCS), DOCS
    assert {"deploy/.env.example", "deploy/SECRET_ROTATION_RUNBOOK.md", "docs/SETUP.md", "README.md"} <= names, names


def test_the_controls_catch_what_the_old_scan_let_through():
    """The old scan: the exact strings, in two folders. Each line here passed it."""
    assert RUN.search("Then run:  python3  -m app.hash_login_events --check")
    assert RUN.search("`docker compose exec api python -m   app.encrypt_stored_secrets`")
    assert not RUN.search("0094 dropped the one-off `app.hash_login_events` command")   # history may name it
    assert _stale("Rows written before 0084\n   KEEP THEM until a later revision") == ["rows written before 0084 keep them"]
