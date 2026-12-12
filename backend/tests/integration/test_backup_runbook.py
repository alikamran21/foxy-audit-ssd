"""#291 · the repo says what the platform does with backups, not only what
backup.sh does.

A residency sentence was published from reading `deploy/backup.sh` alone and
was false: the script's dumps stay on the VM in Qatar, but GCP's disk snapshots
of that VM are in the `eu` multi-region, and nothing in `deploy/` said so. The
runbook now does, and it is pinned to the same register entry the privacy page
is pinned to (`docs/compliance/claims.yaml::backup_locations`), so the three
cannot say different things.
"""
from __future__ import annotations

import pathlib
import re

import yaml

_REPO = pathlib.Path(__file__).resolve().parents[3]
_RUNBOOK = _REPO / "deploy" / "BACKUP_RUNBOOK.md"
_SCRIPT = _REPO / "deploy" / "backup.sh"
_CLAIMS = _REPO / "docs" / "compliance" / "claims.yaml"
_EVIDENCE = _REPO / "docs" / "compliance" / "evidence" / "controls"
#: The line a drill log names its dump on: plain before #557, sealed after.
_DUMP_LINE = re.compile(r"^dump: (foxy_\S+\.sql\.gz(?:\.gpg)?),", re.M)


def _runbook() -> str:
    assert _RUNBOOK.is_file(), "deploy/BACKUP_RUNBOOK.md is gone (#291)"
    return _RUNBOOK.read_text(encoding="utf-8")


def test_the_runbook_names_both_copies_where_the_register_puts_them() -> None:
    spec = yaml.safe_load(_CLAIMS.read_text(encoding="utf-8"))["assertions"]["backup_locations"]
    text = _runbook()
    for term in spec["must_mention"]:
        assert term in text, f"the runbook does not mention {term!r}"
    # the facts the register's `detail` carries, by their load-bearing words
    for fact in ("storageLocations", "`eu` multi-region", "crash-consistent",
                 "guestFlush", "KEEP_AUTO_SNAPSHOTS", "deploy/backups/"):
        assert fact in text, f"the runbook lost {fact!r}"


def test_the_script_points_at_the_runbook() -> None:
    """The next person reads backup.sh first, the way MAIN did on 2026-09-01."""
    header = _SCRIPT.read_text(encoding="utf-8").split("set -euo pipefail", 1)[0]
    assert "deploy/BACKUP_RUNBOOK.md" in header
    assert "NOT THE ONLY COPY" in header


def test_the_restore_drill_carries_a_dated_answer_or_an_honest_tbd() -> None:
    """An untested snapshot is a belief. The runbook must say when a restore
    was last performed -- a date, or TBD -- and never a vague 'regularly'."""
    m = re.search(r"\*\*Last performed: (.+?)\*\*", _runbook())
    assert m, "the restore-drill line is gone"
    answer = m.group(1)
    assert answer.startswith("TBD") or re.match(r"\d{4}-\d{2}-\d{2}", answer), answer


def test_the_drill_line_names_the_newest_filed_drill() -> None:
    """#494 · once a drill's log is filed, TBD is no longer an honest answer.
    The line carries the newest log's date, and the runbook names that log and
    the dump it restored, which is "which copy was restored"."""
    logs = sorted(_EVIDENCE.glob("backup-drill-*.log"))
    assert logs, "no backup-drill-<date>.log in docs/compliance/evidence/controls/ (#494)"
    newest = logs[-1]
    text = _runbook()
    m = re.search(r"\*\*Last performed: (.+?)\*\*", text)
    assert m and m.group(1).startswith(newest.stem.removeprefix("backup-drill-")), (
        m and m.group(1), newest.name)
    dump = _DUMP_LINE.search(newest.read_text(encoding="utf-8"))
    assert dump, f"{newest.name} names no dump"
    for name in (newest.name, dump.group(1)):
        assert name in text, f"the runbook does not name {name}"


def test_the_dump_line_reads_a_sealed_dump_name() -> None:
    """#557 · with BACKUP_ENCRYPTION_KEY set the drill opens
    foxy_<stamp>.sql.gz.gpg and prints that name. Every filed log names its dump
    once; a sealed drill's log (2026-10-20 on) is read with its .gpg name, and a
    plain log's dump line, renamed as a sealed drill prints it, still reads. (The
    first version renamed the newest log only, and broke once the newest log was
    itself a sealed drill's: MAIN, 2026-10-21.)"""
    logs = sorted(_EVIDENCE.glob("backup-drill-*.log"))
    assert logs, "no backup-drill-<date>.log in docs/compliance/evidence/controls/ (#494)"
    sealed_seen = False
    for log in logs:
        text = log.read_text(encoding="utf-8")
        found = _DUMP_LINE.search(text)
        assert found, f"{log.name} names no dump"
        name = found.group(1)
        line = f"dump: {name},"
        assert text.count(line) == 1, f"{log.name} names its dump {text.count(line)} times"
        if name.endswith(".gpg"):
            sealed_seen = True
            continue
        renamed = _DUMP_LINE.search(text.replace(line, f"dump: {name}.gpg,"))
        assert renamed and renamed.group(1) == f"{name}.gpg", renamed and renamed.group(1)
    assert sealed_seen, "no filed drill log names a sealed dump (the 2026-10-20 drill was the first)"


def test_the_runbook_says_the_drill_change_in_words_and_cites_no_plan() -> None:
    """#557 (L7 rework 1) · a plan moves to foxy-extras `done/` when its work is finished, and the no-plans guard's
    reference check then fails on a path into `plans/`. The runbook says what the drill does since #557 instead:
    it finds the sealed dump and opens it and the avatar archive through `backup.sh --decrypt`."""
    flat = " ".join(_runbook().split())
    assert "foxy-extras/plans/" not in flat, "the runbook cites a plan, which moves to done/ when it is finished"
    drill = flat[flat.index("**The monthly drill is a hand step.**"):]
    for words in ("`foxy_*.sql.gz.gpg`", "the avatar archive", "`backup.sh --decrypt`"):
        assert words in drill, f"the drill paragraph does not say {words}"
