"""#557 · deploy/backup.sh, driven as cron drives it, against a fake `docker`.

The nightly dumps were plain gzip, written with whatever umask the caller had, on the disk that also holds the
database and `deploy/.env` (the KEK). The owner (2026-10-17): `umask 077` inside the script, and the dumps
encrypted with a symmetric key in `deploy/.env` (`BACKUP_ENCRYPTION_KEY`), with a tool already on the VM. The script
seals both artefacts with gpg (AES-256), reads the key from that one line and hands it to gpg on a file descriptor
(never in argv or the environment), checks each sealed file decrypts to a whole gzip stream before it is renamed into
place, and refuses to write anything when the key is missing. `backup.sh --decrypt <file>` is the restore's and the
drill's way back.

The script runs for real here, in a copy of the repo layout: bash, gpg, gzip and tar from the host (Git's bash on
Windows), `docker` replaced by a script that prints a dump or a tar and logs its argv. Without such a bash the tests
skip and say why; CI's ubuntu runner has all four.
"""
from __future__ import annotations

import gzip
import io
import os
import pathlib
import re
import shutil
import subprocess
import tarfile
import time

import pytest

_REPO = pathlib.Path(__file__).resolve().parents[2]
_SCRIPT = _REPO / "deploy" / "backup.sh"
#: The first byte of an OpenPGP symmetric-key session packet (tag 3): old format 0x8C-0x8E, new format 0xC3.
_SKESK = {0x8C, 0x8D, 0x8E, 0xC3}
_DUMP_MARK = b"-- PostgreSQL database dump"

_FAKE_DOCKER = """#!/usr/bin/env bash
printf 'docker %s\\n' "$*" >> "$FAKE_LOG"
case " $* " in
  *" pg_dump "*)
    [ -z "${FAKE_PGDUMP_FAIL:-}" ] || exit 1
    printf -- '-- PostgreSQL database dump\\n'
    head -c 6000 /dev/urandom | od -An -tx1
    ;;
  *" tar czf - "*)
    tar czf - -C "$FAKE_AVATARS" .
    ;;
esac
"""
#: Logs gpg's argv, then runs the real one: the key must never be in an argv.
_GPG_SPY = """#!/usr/bin/env bash
printf 'gpg %s\\n' "$*" >> "$FAKE_LOG"
exec "$REAL_GPG" "$@"
"""


def _bash() -> str | None:
    candidates = []
    if os.name == "nt":
        candidates.append(os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Git", "bin", "bash.exe"))
    candidates += [shutil.which("bash"), "/bin/bash"]
    for bash in filter(None, candidates):
        if not os.path.isfile(bash):
            continue
        try:
            r = subprocess.run([bash, "-c", "command -v gpg && command -v gzip && command -v tar"],
                               capture_output=True, text=True, timeout=30)
        except OSError:
            continue
        if r.returncode == 0:
            return bash
    return None


@pytest.fixture
def box(tmp_path):
    bash = _bash()
    if bash is None:
        pytest.skip("no bash with gpg, gzip and tar on this machine: backup.sh cannot be driven here")
    root = tmp_path / "repo"
    (root / "deploy").mkdir(parents=True)
    # LF as the repo stores it: a Windows checkout under core.autocrlf=true writes CRLF, which bash cannot run.
    (root / "deploy" / "backup.sh").write_bytes(_SCRIPT.read_bytes().replace(b"\r\n", b"\n"))
    key = "k" + os.urandom(24).hex()
    (root / "deploy" / ".env").write_text(f"POSTGRES_PASSWORD=x\nBACKUP_ENCRYPTION_KEY={key}\nAPI_KEY_PEPPER=y\n",
                                          encoding="utf-8", newline="\n")
    avatars = tmp_path / "avatars"
    avatars.mkdir()
    (avatars / "u1.png").write_bytes(b"\x89PNG avatar bytes")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, body in (("docker", _FAKE_DOCKER), ("gpg", _GPG_SPY)):
        (bindir / name).write_text(body, encoding="utf-8", newline="\n")
    real_gpg = subprocess.run([bash, "-c", "command -v gpg"], capture_output=True, text=True).stdout.strip()
    log = tmp_path / "argv.log"
    log.write_text("", encoding="utf-8")
    env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ.get("PATH", ""), REAL_GPG=real_gpg,
               FAKE_LOG=log.as_posix(), FAKE_AVATARS=avatars.as_posix())

    def run(*args: str, umask: str = "022", **extra: str) -> subprocess.CompletedProcess:
        # PATH again inside bash: Git's bash puts /usr/bin ahead of what it inherits, so the spies would lose to it.
        # A drive letter's colon would split a POSIX PATH entry, so Git's bash gets the directory through cygpath.
        script = (f'B="$(cygpath -u "{bindir.as_posix()}" 2>/dev/null || echo "{bindir.as_posix()}")"; '
                  f'export PATH="$B:$PATH"; chmod +x "$B"/*; umask {umask}; '
                  f'bash "{(root / "deploy" / "backup.sh").as_posix()}" "$@"')
        return subprocess.run([bash, "-c", script, "backup", *args], env=dict(env, **extra), capture_output=True,
                              timeout=120, cwd=tmp_path)

    return {"root": root, "backups": root / "deploy" / "backups", "key": key, "run": run, "log": log,
            "tmp": tmp_path}


def _names(box) -> list[str]:
    d = box["backups"]
    return sorted(p.name for p in d.iterdir()) if d.is_dir() else []


def _decrypt(box, path: pathlib.Path) -> bytes:
    r = box["run"]("--decrypt", path.as_posix())
    assert r.returncode == 0, r.stderr.decode(errors="replace")
    return r.stdout


def test_a_run_writes_only_sealed_artefacts_that_decrypt_with_the_key(box) -> None:
    r = box["run"]()
    assert r.returncode == 0, r.stdout.decode(errors="replace") + r.stderr.decode(errors="replace")
    names = _names(box)
    dumps = [n for n in names if re.fullmatch(r"foxy_\d{8}T\d{6}Z\.sql\.gz\.gpg", n)]
    tars = [n for n in names if re.fullmatch(r"avatars_\d{8}T\d{6}Z\.tar\.gz\.gpg", n)]
    assert len(dumps) == 1 and len(tars) == 1, names
    assert dumps[0][5:21] == tars[0][8:24], "the two artefacts do not share a stamp"
    assert set(names) == {dumps[0], tars[0]}, f"something else was left behind: {names}"
    for name in names:
        assert (box["backups"] / name).read_bytes()[0] in _SKESK, f"{name} is not an OpenPGP encrypted file"
    assert _DUMP_MARK in gzip.decompress(_decrypt(box, box["backups"] / dumps[0]))
    with tarfile.open(fileobj=io.BytesIO(_decrypt(box, box["backups"] / tars[0]))) as tf:
        assert "./u1.png" in tf.getnames() or "u1.png" in tf.getnames(), tf.getnames()


def test_the_artefacts_are_0600_whatever_the_callers_umask(box) -> None:
    """The cron line sets `umask 077`, but a deploy script or a hand run does not (deploy-l1's dump of 2026-10-16
    was written by hand, its mode never recorded). The script sets it itself, before it writes anything."""
    src = _SCRIPT.read_text(encoding="utf-8")
    body = src.split("set -euo pipefail", 1)[1]
    first = next(line.strip() for line in body.splitlines() if line.strip() and not line.strip().startswith("#"))
    assert first == "umask 077", f"the first command after `set -euo pipefail` is {first!r}, not `umask 077`"
    if os.name != "posix":
        return                      # file modes are not POSIX here; CI's Linux runner measures them
    assert box["run"](umask="000").returncode == 0
    for name in _names(box):
        mode = (box["backups"] / name).stat().st_mode & 0o777
        assert mode == 0o600, f"{name} is {oct(mode)} under a caller's umask 000"


def test_no_key_no_backup_and_no_plain_fallback(box) -> None:
    env_file = box["root"] / "deploy" / ".env"
    env_file.write_text("POSTGRES_PASSWORD=x\nBACKUP_ENCRYPTION_KEY=\n", encoding="utf-8", newline="\n")
    r = box["run"]()
    assert r.returncode != 0, "a run with no key succeeded"
    assert b"BACKUP_ENCRYPTION_KEY" in r.stderr, r.stderr
    assert not [n for n in _names(box) if n.startswith(("foxy_", "avatars_"))], _names(box)
    assert "pg_dump" not in box["log"].read_text(encoding="utf-8"), "the database was dumped with no key to seal it"
    env_file.write_text("POSTGRES_PASSWORD=x\n", encoding="utf-8", newline="\n")
    assert box["run"]().returncode != 0, "a run with no key line succeeded"


def test_the_key_is_in_no_argv_no_output_and_no_file_but_the_env(box) -> None:
    r = box["run"]()
    assert r.returncode == 0
    key = box["key"].encode()
    log = box["log"].read_text(encoding="utf-8")
    assert "gpg " in log and "pg_dump" in log, "the spies saw nothing; the test proves nothing"
    assert box["key"] not in log, "the key was in a command line"
    assert key not in r.stdout and key not in r.stderr, "the key was printed"
    leaks = [p for p in box["tmp"].rglob("*") if p.is_file() and p.name != ".env" and key in p.read_bytes()]
    assert not leaks, f"the key was written to {leaks}"


def test_a_crlf_key_line_is_read_without_its_carriage_return(box) -> None:
    """A `.env` edited on Windows ends its lines in CRLF; the key is the value without the CR, so the drill on the
    VM (LF) can open what was sealed."""
    env_file = box["root"] / "deploy" / ".env"
    env_file.write_bytes(f"POSTGRES_PASSWORD=x\r\nBACKUP_ENCRYPTION_KEY={box['key']}\r\n".encode())
    assert box["run"]().returncode == 0
    dump = next(p for p in box["backups"].iterdir() if p.name.startswith("foxy_"))
    env_file.write_bytes(f"BACKUP_ENCRYPTION_KEY={box['key']}\n".encode())
    assert _DUMP_MARK in gzip.decompress(_decrypt(box, dump))


def test_a_wrong_key_does_not_decrypt(box) -> None:
    """A wrong key of the right shape, so gpg is what refuses, not the shape rule below."""
    assert box["run"]().returncode == 0
    dump = next(p for p in box["backups"].iterdir() if p.name.startswith("foxy_"))
    (box["root"] / "deploy" / ".env").write_text("BACKUP_ENCRYPTION_KEY=" + "w" * 48 + "\n", encoding="utf-8")
    r = box["run"]("--decrypt", dump.as_posix())
    assert r.returncode != 0 and _DUMP_MARK not in r.stdout


#: #557 rework · the shape the key is made in on the VM, and the only one backup.sh takes.
_KEY_RULE = b"40 or more letters and digits"


@pytest.mark.parametrize("shape", ["a quoted key", "a trailing space", "a short key"])
def test_a_key_that_is_not_40_or_more_letters_and_digits_is_refused(box, shape) -> None:
    """#557 rework · the key is the raw text after `BACKUP_ENCRYPTION_KEY=`, so quotes or a trailing space became part
    of the passphrase and the dumps then opened only through backup.sh itself. Anything but 40 or more letters and
    digits is refused, to seal and to `--decrypt`: exit 1, nothing written, a FATAL naming the rule, never the value."""
    env_file = box["root"] / "deploy" / ".env"
    assert box["run"]().returncode == 0
    dump = next(p for p in box["backups"].iterdir() if p.name.startswith("foxy_"))
    before = _names(box)
    value = {"a quoted key": f'"{box["key"]}"', "a trailing space": box["key"] + " ",
             "a short key": "k" * 12}[shape]
    env_file.write_text(f"POSTGRES_PASSWORD=x\nBACKUP_ENCRYPTION_KEY={value}\n", encoding="utf-8", newline="\n")
    for args in ((), ("--decrypt", dump.as_posix())):
        r = box["run"](*args)
        assert r.returncode == 1, (shape, args, r.stderr)
        assert _KEY_RULE in r.stderr, (shape, args, r.stderr)
        for secret in (value.strip().strip('"').encode(), box["key"].encode()):
            assert secret not in r.stderr and secret not in r.stdout, f"{shape}: the value was printed"
        assert _DUMP_MARK not in r.stdout
    assert _names(box) == before, f"{shape}: something was written: {_names(box)}"


def test_a_failed_pg_dump_leaves_nothing(box) -> None:
    """#309, kept: a failed dump never leaves a file the checks could take for a backup."""
    r = box["run"](FAKE_PGDUMP_FAIL="1")
    assert r.returncode != 0
    assert not [n for n in _names(box) if n.startswith("foxy_")], _names(box)


def test_retention_prunes_both_formats_and_keeps_the_fresh(box) -> None:
    box["backups"].mkdir()
    old = time.time() - 20 * 86400
    planted = ("foxy_20260901T031501Z.sql.gz", "foxy_20260902T031501Z.sql.gz.gpg",
               "avatars_20260901T031501Z.tar.gz", "avatars_20260902T031501Z.tar.gz.gpg")
    for name in planted:
        p = box["backups"] / name
        p.write_bytes(b"old")
        os.utime(p, (old, old))
    assert box["run"]().returncode == 0
    names = _names(box)
    # By name, not by a "202609" substring: a fresh run at 20:26:09 UTC is stamped T202609Z.
    assert not set(planted) & set(names), f"a dump older than 14 days survived: {names}"
    assert len(names) == 2, names


def test_both_checks_walk_backup_sh_s_sealed_dump_to_its_last_byte(box) -> None:
    """#557 rework · real gpg output, partial body lengths and all: the dump backup.sh seals reads whole to the app's
    check and to the host's, and the same file cut by one byte, cut in half or grown by one reads "cut off or damaged"
    to both. Neither holds the key: they walk the OpenPGP packet lengths to the end of the file."""
    import importlib.util
    from app import backup_check as app_check
    spec = importlib.util.spec_from_file_location("_bc_host_557", _REPO / "backend" / "scripts" / "backup_check.py")
    host = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(host)
    assert box["run"]().returncode == 0
    dump = next(p for p in box["backups"].iterdir() if p.name.startswith("foxy_"))
    whole = dump.read_bytes()
    assert len(whole) // 2 > app_check.MIN_DUMP_BYTES, "half the dump is under the size floor, which would answer first"
    for check in (app_check, host):
        assert check.dump_problem(dump, len(whole)) is None, check.__name__
    variant = box["tmp"] / "foxy_20260101T000000Z.sql.gz.gpg"
    for name, data in (("cut by one byte", whole[:-1]), ("cut in half", whole[:len(whole) // 2]),
                       ("one byte appended", whole + b"\x00"), ("a stray literal header appended", whole + b"\xcb")):
        variant.write_bytes(data)
        verdicts = {check.dump_problem(variant, len(data)) for check in (app_check, host)}
        assert len(verdicts) == 1 and "cut off or damaged" in (next(iter(verdicts)) or ""), (name, verdicts)


def test_no_container_is_given_the_key_and_the_example_documents_it() -> None:
    """Only the host script reads the key: no compose file names it, and `deploy/.env.example` documents it empty."""
    for compose in (_REPO / "deploy" / "docker-compose.prod.yml", _REPO / "deploy" / "docker-compose.dev2.yml",
                    _REPO / "backend" / "docker-compose.yml"):
        assert "BACKUP_ENCRYPTION_KEY" not in compose.read_text(encoding="utf-8"), compose.name
    example = (_REPO / "deploy" / ".env.example").read_text(encoding="utf-8")
    assert re.search(r"^BACKUP_ENCRYPTION_KEY=$", example, re.M), "deploy/.env.example does not document the key"


def test_the_docs_say_how_the_key_is_made_and_send_no_one_to_setenv() -> None:
    """#557 (L7 rework 1, item 6; rework 2, item 3) · `~/foxy-cutover/setenv.sh` is gone from the VM (the owner's
    read-only check, 2026-10-19: no setenv, w-lib or recreate script under /home/devops), so no page tells the reader
    to set the key with it, and none names a script that is in no repository. They say what the line is, in words
    anyone can follow, matching backup.sh (rework 3): 40 or more characters drawn from A to Z, a to z and 0 to 9, the
    production key 64 (not `token_urlsafe`, whose `-` and `_` backup.sh refuses), written by a script that never prints
    it, never typed by hand or pasted into a chat; and a new key makes every older dump unreadable."""
    def flat(rel: str) -> str:
        lines = (_REPO / rel).read_text(encoding="utf-8").splitlines()
        return " ".join(" ".join(l.lstrip().lstrip("#").strip() for l in lines).split())
    for rel in ("deploy/.env.example", "deploy/BACKUP_RUNBOOK.md", "deploy/backup.sh"):
        assert "setenv.sh" not in flat(rel), f"{rel} sends the reader to setenv.sh, which is gone from the VM"
        assert "l7-key-557b" not in flat(rel), f"{rel} names a script that is in no repository"
    for rel in ("deploy/.env.example", "deploy/BACKUP_RUNBOOK.md"):
        for words in ("`BACKUP_ENCRYPTION_KEY=` followed by 40 or more characters drawn from A to Z, a to z and 0 to 9 "
                      "(the production key is 64)",
                      "`secrets.choice` over `string.ascii_letters + string.digits`", "not `token_urlsafe`",
                      "by a script that never prints it", "never typed by hand or pasted into a chat",
                      "40 or more letters and digits", "a new key makes every older dump unreadable"):
            assert words in flat(rel), f"{rel} does not say {words!r}"


def test_the_dump_keeps_the_internship_applications_table_but_none_of_its_rows(box) -> None:
    """Lane intern part B (foxy-extras `plans/sale-page-internships.md`, Amendment 1's D11 a): each application holds a
    CV and a letter and is deleted 6 months after it came, so the nightly dump keeps the table's definition and leaves
    its rows out (`--exclude-table-data`, never `--exclude-table`, which would drop the table from a restore too).
    Every dump would otherwise carry every live file, 15 days of dumps at a time, and a deleted application would
    outlive its 6 months there. The runbook says what that means for a restore and for the disk snapshots."""
    r = box["run"]()
    assert r.returncode == 0, r.stdout.decode(errors="replace") + r.stderr.decode(errors="replace")
    dumps = [line.split() for line in box["log"].read_text(encoding="utf-8").splitlines() if " pg_dump " in line]
    assert len(dumps) == 1, dumps
    args = dumps[0][dumps[0].index("pg_dump") + 1:]                 # pg_dump's own words (`exec -T` is docker's)
    assert "--exclude-table-data=internship_applications" in args, args
    assert not any(w in ("-T", "--exclude-table") or w.startswith("--exclude-table=") for w in args), args
    runbook = " ".join(line.lstrip("# ") for line in
                       (_REPO / "deploy" / "BACKUP_RUNBOOK.md").read_text(encoding="utf-8").splitlines()).split()
    flat = " ".join(runbook)
    for words in ("--exclude-table-data=internship_applications",
                  "a restored dump has the table and no applications in it",
                  "The disk snapshots do hold the table"):
        assert words in flat, words
