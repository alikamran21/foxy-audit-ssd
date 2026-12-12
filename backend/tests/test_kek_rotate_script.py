"""L48 · deploy/kek_rotate.sh, the KEK rotation on the VM, driven for real against a fake `docker`.

The script runs in a copy of the repo layout under the host's bash (Git's bash on Windows). `docker` is a script
that logs its argv and plays the stack: each container holds the key ids of the `deploy/.env` it saw at its last
recreate (ids only, never a key), the stored rows are under one key id, `--status`, `--check` and the rewrap answer
from that state as `app.rewrap_secrets` does, and `--status` prints the real command's format (pinned in
`integration/test_kek_rewrap.py`). `curl` answers the readiness probe; `sleep` returns at once. Keys are made at
run time and piped on stdin, as the owner pastes them. Without a bash that has the tools the script uses, the tests
skip and say why; CI's ubuntu runner has them.

What is held: the three steps end to end (LF and CRLF files, a file with no final newline); every precondition
STOPs with `deploy/.env` byte-identical; the worker is recreated before the backend whenever a new first key
arrives; every bad paste STOPs; each failure path restores or keeps exactly what the runbook says; a key is never in
an argv, the output or a log; and `swap` then `rewrap` and `retire` gives back the original file, byte for byte.
"""
from __future__ import annotations

import base64
import hashlib
import os
import pathlib
import shutil
import subprocess

import pytest

_REPO = pathlib.Path(__file__).resolve().parents[2]
_SCRIPT = _REPO / "deploy" / "kek_rotate.sh"
_VAR = "PROVIDER_KEY_ENCRYPTION_KEY"

_FAKE_DOCKER = r"""#!/usr/bin/env bash
printf 'docker %s\n' "$*" >> "$FAKE_LOG"
ST=$FAKE_ST
# R5 · what each compose call could read from the script's stdin, as a byte count (never the bytes). Only when
# asked: a reading fake would swallow the pastes of every other test whenever the script leaves stdin attached.
[ "$1" != compose ] || [ ! -e "$ST/count_stdin" ] || { wc -c | tr -d ' ' >> "$ST/stdin_bytes"; }
ids_from() {
    local line="" v rest k out=""
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in PROVIDER_KEY_ENCRYPTION_KEY=*) break ;; esac
    done < "$1"
    v=${line#*=}; v=${v%$'\r'}; rest=$v
    while :; do
        k=${rest%%,*}
        [ -z "$k" ] || out="${out:+$out,}$(printf '%s' "$k" | sha256sum | cut -c1-16)"
        [ "$rest" != "${rest#*,}" ] || break
        rest=${rest#*,}
    done
    printf '%s' "$out"
}
[ "$1" = compose ] || exit 9
shift
envf=""
while [ $# -gt 0 ]; do
    case "$1" in -f) shift 2 ;; --env-file) envf=$2; shift 2 ;; *) break ;; esac
done
case "$1" in
  up)
    svc=${!#}
    echo "up $svc" >> "$ST/order"
    [ ! -e "$ST/fail_up_$svc" ] || exit 1
    [ -e "$ST/stick_$svc" ] || ids_from "$envf" > "$ST/ids_$svc"
    echo " Container foxy-prod-$svc-1  Started" ;;
  exec)
    shift; [ "$1" != -T ] || shift
    svc=$1; shift
    ids=$(cat "$ST/ids_$svc"); first=${ids%%,*}; rows=$(cat "$ST/rows")
    case "${!#}" in
      --status)
        n=0; for i in ${ids//,/ }; do n=$((n + 1)); done
        echo "PROVIDER_KEY_ENCRYPTION_KEY: $n key(s), usable"
        n=0; for i in ${ids//,/ }; do n=$((n + 1)); [ $n = 1 ] && echo "key $n: $i encrypts" || echo "key $n: $i"; done ;;
      --check)
        echo "rewrap_secrets --check: 2 workspace(s) scanned"
        [ "$rows" = "$first" ] && { echo "0 row(s) not under the first key"; exit 0; }
        echo "  older: org_policies.gemini_key_enc 1 (workspace 1)"; echo "1 row(s) not under the first key"; exit 1 ;;
      app.rewrap_secrets)
        [ ! -e "$ST/rewrap_rc" ] || exit "$(cat "$ST/rewrap_rc")"
        case ",$ids," in *",$rows,"*) printf '%s' "$first" > "$ST/rows"; echo "every row is under the first key"; exit 0 ;; esac
        echo "  unreadable: org_policies.gemini_key_enc 1 (workspace 1)"; exit 1 ;;
    esac ;;
  *) echo "fake docker: unhandled $*" >&2; exit 9 ;;
esac
"""
_FAKE_CURL = r"""#!/usr/bin/env bash
printf 'curl %s\n' "$*" >> "$FAKE_LOG"
if [ "$(cat "$FAKE_ST/ready")" = 1 ]; then echo '{"status":"ready","checks":{"db":"ok","worker":"last beat 1s ago"}}'
else echo '{"status":"not_ready","checks":{"db":"ok","worker":"no heartbeat yet"}}'; fi
"""
_FAKE_SLEEP = "#!/usr/bin/env bash\nexit 0\n"
_TOOLS = "sha256sum base64 cmp od mktemp grep sed tr cut tail wc stat"


def _bash() -> str | None:
    candidates = []
    if os.name == "nt":
        candidates.append(os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Git", "bin", "bash.exe"))
    candidates += [shutil.which("bash"), "/bin/bash"]
    for bash in filter(None, candidates):
        if not os.path.isfile(bash):
            continue
        try:
            r = subprocess.run([bash, "-c", " && ".join(f"command -v {t}" for t in _TOOLS.split())],
                               capture_output=True, text=True, timeout=30)
        except OSError:
            continue
        if r.returncode == 0:
            return bash
    return None


def _key() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")


def _id(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def _env(value: str, eol: str = "\n", final: bool = True) -> bytes:
    lines = ["# deploy/.env, a test copy", "POSTGRES_PASSWORD=pg-test-value", "API_KEY_PEPPER=pepper-test-value",
             f"{_VAR}={value}", "", "SESSION_SECRET=session-test-value"]
    return (eol.join(lines) + (eol if final else "")).encode("utf-8")


@pytest.fixture
def box(tmp_path):
    bash = _bash()
    if bash is None:
        pytest.skip(f"no bash with {_TOOLS} on this machine: kek_rotate.sh cannot be driven here")
    root = tmp_path / "repo"
    (root / "deploy").mkdir(parents=True)
    # LF as the repo stores it: a Windows checkout under core.autocrlf=true writes CRLF, which bash cannot run.
    (root / "deploy" / "kek_rotate.sh").write_bytes(_SCRIPT.read_bytes().replace(b"\r\n", b"\n"))
    (root / "deploy" / "docker-compose.prod.yml").write_bytes(b"name: foxy-prod\n")
    home = tmp_path / "home"
    home.mkdir()
    st = tmp_path / "st"
    st.mkdir()
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, body in (("docker", _FAKE_DOCKER), ("curl", _FAKE_CURL), ("sleep", _FAKE_SLEEP)):
        (bindir / name).write_bytes(body.encode("utf-8"))
    log = tmp_path / "argv.log"
    log.write_bytes(b"")
    env = dict(os.environ, HOME=home.as_posix(), FAKE_LOG=log.as_posix(), FAKE_ST=st.as_posix(),
               KEK_ROTATE_TRIES="3")
    env_file = root / "deploy" / ".env"
    old = _key()

    def put(name: str, value: str) -> None:
        (st / name).write_bytes(value.encode("ascii"))

    def start(content: bytes | None = None, holds: str | None = None, rows: str | None = None) -> None:
        """The stack as production stands: one key in the file and in both containers, the rows under it."""
        env_file.write_bytes(content if content is not None else _env(old))
        for svc in ("foxy-worker", "foxy-backend"):
            put(f"ids_{svc}", holds if holds is not None else _id(old))
        put("rows", rows if rows is not None else _id(old))
        put("ready", "1")
        put("order", "")
        put("stdin_bytes", "")

    def run(step: str, stdin: str = "") -> subprocess.CompletedProcess:
        # PATH again inside bash: Git's bash puts /usr/bin ahead of what it inherits, so the fakes would lose to it.
        script = (f'B="$(cygpath -u "{bindir.as_posix()}" 2>/dev/null || echo "{bindir.as_posix()}")"; '
                  f'export PATH="$B:$PATH"; chmod +x "$B"/*; umask 022; cd "{root.as_posix()}"; '
                  f'bash deploy/kek_rotate.sh "$@"')
        return subprocess.run([bash, "-c", script, "kek", step], env=env, input=stdin.encode("ascii"),
                              capture_output=True, timeout=180)

    def state(name: str) -> str:
        return (st / name).read_text(encoding="ascii")

    start()
    return {"run": run, "start": start, "put": put, "state": state, "env": env_file, "old": old, "home": home,
            "log": log, "tmp": tmp_path, "st": st}


def _out(r: subprocess.CompletedProcess) -> str:
    return r.stdout.decode(errors="replace") + r.stderr.decode(errors="replace")


def _order(box) -> list[str]:
    return box["state"]("order").split()[1::2]


def _holds(box, svc: str) -> str:
    return box["state"](f"ids_{svc}")


def _ok(r):
    assert r.returncode == 0, _out(r)
    return r


def _stopped(r, box, before: bytes, words: str = ""):
    assert r.returncode == 1, _out(r)
    assert "STOP" in _out(r), _out(r)
    assert words in _out(r), _out(r)
    assert box["env"].read_bytes() == before, "a STOP changed deploy/.env"


# ── end to end ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("eol, final", [("\n", True), ("\r\n", True), ("\n", False), ("\r\n", False)],
                         ids=["lf", "crlf", "lf-no-final-newline", "crlf-no-final-newline"])
def test_stage_rewrap_retire_end_to_end(box, eol, final):
    old, new = box["old"], _key()
    box["start"](_env(old, eol, final))
    _ok(box["run"]("status"))

    _ok(box["run"]("stage", f"{new}\n{new}\n"))
    assert box["env"].read_bytes() == _env(f"{new},{old}", eol, final), "stage changed more than the key line"
    assert _order(box) == ["foxy-worker", "foxy-backend"], "the backend learnt the new first key before the worker"
    assert _holds(box, "foxy-worker") == _holds(box, "foxy-backend") == f"{_id(new)},{_id(old)}"
    assert box["run"]("status").returncode == 1, "status agreed while the rows were still under the old key"

    _ok(box["run"]("rewrap"))
    assert box["state"]("rows") == _id(new)
    _ok(box["run"]("status"))

    _ok(box["run"]("retire", f"{new}\n"))
    assert box["env"].read_bytes() == _env(new, eol, final)
    assert _holds(box, "foxy-worker") == _holds(box, "foxy-backend") == _id(new)
    _ok(box["run"]("status"))

    backups = {p.name.rsplit("-kek-", 1)[1]: p for p in (box["home"] / "foxy-env-backups").iterdir()}
    assert sorted(backups) == ["retire", "stage"], sorted(backups)
    assert backups["stage"].read_bytes() == _env(old, eol, final)
    assert backups["retire"].read_bytes() == _env(f"{new},{old}", eol, final)
    logs = sorted(p.name for p in (box["home"] / "foxy-ops").iterdir())
    assert {n.split("-")[1] for n in logs} == {"status", "stage", "rewrap", "retire"}, logs


@pytest.mark.skipif(os.name != "posix", reason="file modes are not POSIX here; CI's Linux runner measures them")
def test_the_files_it_writes_are_0600_and_its_directories_0700(box):
    new = _key()
    _ok(box["run"]("stage", f"{new}\n{new}\n"))
    assert box["env"].stat().st_mode & 0o777 == 0o600
    for d in ("foxy-env-backups", "foxy-ops"):
        assert (box["home"] / d).stat().st_mode & 0o777 == 0o700, d
        for f in (box["home"] / d).iterdir():
            assert f.stat().st_mode & 0o777 == 0o600, f


def test_an_unknown_step_is_a_usage_error_that_touches_nothing(box):
    before = box["env"].read_bytes()
    for args in ("rotate", "--help", ""):
        r = box["run"](args)
        assert r.returncode == 2, _out(r)
        assert "usage:" in _out(r)
    assert box["env"].read_bytes() == before
    assert box["log"].read_text(encoding="utf-8") == "", "a usage error reached docker"


# ── every precondition STOPs, nothing changed ───────────────────────────────

def _no_recreate(box):
    assert "up" not in box["state"]("order"), "a STOP before the write recreated a container"


@pytest.mark.parametrize("case", ["two-keys", "no-line", "two-lines", "malformed-in-file", "worker-disagrees",
                                  "backend-disagrees", "check-not-0", "not-ready"])
def test_each_stage_precondition_stops_with_the_file_byte_identical(box, case):
    old, other = box["old"], _key()
    new = _key()
    if case == "two-keys":
        box["start"](_env(f"{other},{old}"), holds=f"{_id(other)},{_id(old)}")
    elif case == "no-line":
        box["start"](b"POSTGRES_PASSWORD=pg-test-value\n")
    elif case == "two-lines":
        box["start"](_env(old) + f"{_VAR}={old}\n".encode())
    elif case == "malformed-in-file":
        box["start"](_env(old[:-2] + "=="))
    elif case == "worker-disagrees":
        box["put"]("ids_foxy-worker", _id(other))
    elif case == "backend-disagrees":
        box["put"]("ids_foxy-backend", f"{_id(old)},{_id(other)}")
    elif case == "check-not-0":
        box["put"]("rows", _id(other))
    elif case == "not-ready":
        box["put"]("ready", "0")
    before = box["env"].read_bytes()
    _stopped(box["run"]("stage", f"{new}\n{new}\n"), box, before, "nothing changed")
    _no_recreate(box)


@pytest.mark.parametrize("step, case", [("rewrap", "one-key"), ("rewrap", "worker-on-one"),
                                        ("rewrap", "reversed-in-backend"), ("retire", "one-key"),
                                        ("retire", "check-not-0"), ("retire", "worker-on-one"),
                                        ("swap", "one-key"), ("swap", "backend-on-one")])
def test_each_later_precondition_stops_with_the_file_byte_identical(box, step, case):
    old, new = box["old"], _key()
    both = f"{_id(new)},{_id(old)}"
    if case != "one-key":
        box["start"](_env(f"{new},{old}"), holds=both, rows=_id(new))
    if case == "worker-on-one":
        box["put"]("ids_foxy-worker", _id(old))
    elif case == "backend-on-one":
        box["put"]("ids_foxy-backend", _id(new))
    elif case == "reversed-in-backend":
        box["put"]("ids_foxy-backend", f"{_id(old)},{_id(new)}")
    elif case == "check-not-0":
        box["put"]("rows", _id(old))
    before = box["env"].read_bytes()
    _stopped(box["run"](step, f"{new}\n"), box, before, "nothing changed")
    _no_recreate(box)
    calls = box["log"].read_text(encoding="utf-8").splitlines()
    assert not [c for c in calls if c.endswith("python -m app.rewrap_secrets")], "the rewrap ran past a STOP"


# ── every bad paste STOPs ────────────────────────────────────────────────────

@pytest.mark.parametrize("case", ["two-differ", "malformed", "short", "not-base64-32", "the-current-key", "empty"])
def test_a_bad_paste_at_stage_stops_and_changes_nothing(box, case):
    old, new = box["old"], _key()
    first, second = {
        "two-differ": (new, _key()),
        "malformed": (new[:-1] + "!", new[:-1] + "!"),
        "short": (new[:20], new[:20]),
        "not-base64-32": ("A" * 42 + "==", "A" * 42 + "=="),
        "the-current-key": (old, old),
        "empty": ("", ""),
    }[case]
    before = box["env"].read_bytes()
    r = box["run"]("stage", f"{first}\n{second}\n")
    _stopped(r, box, before, "nothing changed")
    _no_recreate(box)
    for k in (first, second):
        if len(k) > 8:
            assert k not in _out(r), "a pasted value was printed"


def test_a_wrong_break_glass_paste_at_retire_stops_and_changes_nothing(box):
    old, new = box["old"], _key()
    box["start"](_env(f"{new},{old}"), holds=f"{_id(new)},{_id(old)}", rows=_id(new))
    before = box["env"].read_bytes()
    for wrong in (old, _key(), "", new[:-1]):
        _stopped(box["run"]("retire", f"{wrong}\n"), box, before, "not the key in use")
    _no_recreate(box)


# ── the failure paths after the write ────────────────────────────────────────

@pytest.mark.parametrize("step", ["stage", "swap"])
@pytest.mark.parametrize("how", ["fail_up", "stick"])
def test_a_worker_that_does_not_take_the_new_list_puts_everything_back(box, step, how):
    old, new = box["old"], _key()
    if step == "swap":
        box["start"](_env(f"{new},{old}"), holds=f"{_id(new)},{_id(old)}", rows=_id(new))
    before = box["env"].read_bytes()
    holds_before = _holds(box, "foxy-worker")
    box["put"](f"{how}_foxy-worker", "1")
    r = box["run"](step, f"{new}\n{new}\n")
    _stopped(r, box, before, "nothing changed")
    assert "foxy-backend" not in _order(box), "the backend was recreated after the worker failed"
    assert _order(box) == ["foxy-worker", "foxy-worker"], "the worker was not recreated on the restored file"
    assert _holds(box, "foxy-worker") == holds_before
    assert _holds(box, "foxy-backend") == holds_before


@pytest.mark.parametrize("step", ["stage", "swap"])
@pytest.mark.parametrize("how", ["fail_up", "stick", "not-ready"])
def test_once_the_backend_was_recreated_both_keys_stay(box, step, how):
    old, new = box["old"], _key()
    if step == "swap":
        box["start"](_env(f"{new},{old}"), holds=f"{_id(new)},{_id(old)}", rows=_id(new))
        expect = _env(f"{old},{new}")
    else:
        expect = _env(f"{new},{old}")
    if how == "not-ready":
        # ready for the preconditions, then not: the probe's state flips when the backend is recreated
        box["put"]("ready", "1")
        fake = box["tmp"] / "bin" / "docker"
        fake.write_bytes(fake.read_bytes().replace(b'echo "up $svc" >> "$ST/order"',
                                                   b'echo "up $svc" >> "$ST/order"; [ "$svc" != foxy-backend ] || echo 0 > "$ST/ready"'))
    else:
        box["put"](f"{how}_foxy-backend", "1")
    r = box["run"](step, f"{new}\n{new}\n")
    assert r.returncode == 1 and "STOP" in _out(r), _out(r)
    assert "keeps both keys" in _out(r) or "keeps BOTH keys" in _out(r), _out(r)
    assert box["env"].read_bytes() == expect, "deploy/.env did not keep both keys after the backend was recreated"
    assert _order(box) == ["foxy-worker", "foxy-backend"]


@pytest.mark.parametrize("how", ["fail_up_foxy-backend", "stick_foxy-backend", "fail_up_foxy-worker",
                                 "stick_foxy-worker"])
def test_a_retire_that_does_not_complete_restores_both_keys_and_recreates_both(box, how):
    old, new = box["old"], _key()
    both = f"{_id(new)},{_id(old)}"
    box["start"](_env(f"{new},{old}"), holds=both, rows=_id(new))
    before = box["env"].read_bytes()
    box["put"](how, "1")
    r = box["run"]("retire", f"{new}\n")
    _stopped(r, box, before, "back to both keys")
    order = _order(box)
    assert order[-2:] == ["foxy-backend", "foxy-worker"], order
    if not how.startswith("fail_up"):
        assert _holds(box, how.split("_", 1)[1]) == both


def test_a_rewrap_that_leaves_rows_stops_and_can_be_run_again(box):
    old, new = box["old"], _key()
    both = f"{_id(new)},{_id(old)}"
    box["start"](_env(f"{new},{old}"), holds=both, rows=_id(old))
    before = box["env"].read_bytes()
    box["put"]("rewrap_rc", "1")
    _stopped(box["run"]("rewrap"), box, before, "re-run")
    assert box["state"]("rows") == _id(old)
    (box["st"] / "rewrap_rc").unlink()
    _ok(box["run"]("rewrap"))
    _ok(box["run"]("rewrap"))
    assert box["state"]("rows") == _id(new)
    _no_recreate(box)


# ── the key never leaves deploy/.env ─────────────────────────────────────────

def test_a_key_is_in_no_argv_no_output_and_no_file_but_the_env_and_its_backups(box):
    old, new = box["old"], _key()
    runs = [box["run"]("status"), box["run"]("stage", f"{new}\n{new}\n"), box["run"]("rewrap"),
            box["run"]("swap"), box["run"]("rewrap"), box["run"]("swap"), box["run"]("rewrap"),
            box["run"]("retire", f"{new}\n"), box["run"]("status")]
    for r in runs:
        _ok(r)
    argv = box["log"].read_text(encoding="utf-8")
    assert "compose" in argv and "--force-recreate" in argv and "curl" in argv, "the fakes saw nothing"
    for key in (old, new):
        assert key not in argv, "a key was in a command's arguments"
        for r in runs:
            assert key.encode() not in r.stdout + r.stderr, "a key was printed"
        backups = box["home"] / "foxy-env-backups"
        leaks = [p for p in box["tmp"].rglob("*") if p.is_file() and p != box["env"] and p.parent != backups
                 and key.encode() in p.read_bytes()]
        assert not leaks, f"a key was written to {leaks}"
    assert not list((box["env"].parent).glob(".env.kek.*")), "a temporary file was left beside deploy/.env"


def test_swap_then_rewrap_and_retire_gives_back_the_original_file(box):
    old, new = box["old"], _key()
    original = box["env"].read_bytes()
    _ok(box["run"]("stage", f"{new}\n{new}\n"))
    _ok(box["run"]("rewrap"))
    box["put"]("order", "")
    _ok(box["run"]("swap"))
    assert _order(box) == ["foxy-worker", "foxy-backend"], "swap recreated the backend before the worker"
    assert box["env"].read_bytes() == _env(f"{old},{new}")
    _ok(box["run"]("rewrap"))
    assert box["state"]("rows") == _id(old)
    _ok(box["run"]("retire", f"{old}\n"))
    assert box["env"].read_bytes() == original
    assert _holds(box, "foxy-worker") == _holds(box, "foxy-backend") == _id(old)


def test_the_script_prints_the_steps_it_takes_and_keeps_its_rules():
    src = _SCRIPT.read_text(encoding="utf-8")
    assert "set -euo pipefail\numask 077\n" in src.replace("\r\n", "\n")
    assert "set -x" not in src and "export " not in src, "the script traces or exports"
    for word in ("LINES", "COLUMNS"):
        assert not __import__("re").search(rf"\b{word}\b", src), f"{word} is reset by bash in a terminal"
    for banned in (" down", "network "):
        assert f"compose{banned}" not in src and f"docker{banned}" not in src


# ── Rework 1 (plan section 9) ────────────────────────────────────────────────

def test_r3_an_interrupted_write_leaves_no_copy_of_the_keys_in_deploy(box):
    """R3 · `write_env`'s temporary file holds the whole new list; it must not outlive the run, whatever stops it
    between `mktemp` and `mv` (here a failing `mv`; a Ctrl-C or a dropped session takes the same trap)."""
    old, new = box["old"], _key()
    box["start"](_env(f"{new},{old}"), holds=f"{_id(new)},{_id(old)}", rows=_id(new))
    (box["tmp"] / "bin" / "mv").write_bytes(b"#!/usr/bin/env bash\nexit 1\n")
    before = box["env"].read_bytes()
    r = box["run"]("swap")
    assert r.returncode != 0, _out(r)
    assert list((box["home"] / "foxy-env-backups").glob("env-*-kek-swap")), "the run never reached the write"
    assert box["env"].read_bytes() == before, "deploy/.env changed although the move failed"
    left = sorted(p.name for p in box["env"].parent.iterdir() if p.name.startswith(".env.kek."))
    assert not left, f"a copy of the keys was left in deploy/: {left}"
    _no_recreate(box)


@pytest.mark.parametrize("svc", ["foxy-worker", "foxy-backend"])
def test_r4_a_retire_whose_restore_fails_too_names_the_service(box, svc):
    """R4 · after putting both keys back, `retire` waits for each service to hold them and names the one that did
    not come back, instead of saying both run on both keys."""
    old, new = box["old"], _key()
    box["start"](_env(f"{new},{old}"), holds=f"{_id(new)},{_id(old)}", rows=_id(new))
    box["put"](f"fail_up_{svc}", "1")
    r = box["run"]("retire", f"{new}\n")
    stops = [line for line in _out(r).splitlines() if line.startswith("STOP:")]
    assert r.returncode == 1 and len(stops) == 1, _out(r)
    assert svc in stops[0] and "back to both keys" in stops[0], stops[0]
    other = ({"foxy-worker", "foxy-backend"} - {svc}).pop()
    assert other not in stops[0], f"the STOP blames {other}, which came back: {stops[0]}"


def test_r4_a_retire_whose_restore_works_says_both_hold_both_keys(box):
    old, new = box["old"], _key()
    both = f"{_id(new)},{_id(old)}"
    box["start"](_env(f"{new},{old}"), holds=both, rows=_id(new))
    box["put"]("stick_foxy-worker", "1")
    r = box["run"]("retire", f"{new}\n")
    (stop,) = [line for line in _out(r).splitlines() if line.startswith("STOP:")]
    assert "both hold both keys" in stop, stop
    assert _holds(box, "foxy-worker") == _holds(box, "foxy-backend") == both


def test_r5_no_container_command_reads_the_terminal(box):
    """R5 · `compose exec` keeps stdin attached; every compose call gets `/dev/null`, so no `--status`, `--check`
    or rewrap can swallow a keystroke or a pasted key, and `stage` still reads both pastes."""
    old, new = box["old"], _key()
    box["put"]("count_stdin", "1")
    _ok(box["run"]("stage", f"{new}\n{new}\n"))
    assert box["env"].read_bytes() == _env(f"{new},{old}")
    _ok(box["run"]("rewrap"))
    _ok(box["run"]("retire", f"{new}\n"))
    counts = box["state"]("stdin_bytes").split()
    assert len(counts) > 10, "the fake saw too few compose calls: the test proves nothing"
    assert set(counts) == {"0"}, f"a compose call could read the script's stdin: {counts}"
