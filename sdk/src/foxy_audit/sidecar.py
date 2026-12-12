"""The customer-owned salt sidecar — the only place a commitment salt ever exists.
And, since 1.18.0 (#460), the commitment key file: the customer's own key, kept beside the spool.

A salt never reaches Foxy: not the wire, not the database, not a response, not a
log line. It is appended here, on the customer's own disk, beside the event id it
belongs to, and read back only by the verifier's *optional* known-content check
(``foxy_verify.py --commitment-key --events``). The hash chain never needs it, so
nothing server-side changes and nothing server-side can lose it.

The file is JSON Lines — one ``{"event_id": …, "salt": …}`` per event — because an
append survives a crash mid-run and costs the same on the thousandth event as on
the first, which rewriting a whole JSON object would not.

If the append fails the event is committed **unsalted** rather than
salted-and-unprovable: degrading to the guarantee that shipped yesterday beats
writing a commitment whose salt exists nowhere.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import secrets
import time

log = logging.getLogger("foxy_audit")


def new_salt() -> str:
    """A fresh 128-bit salt from the OS CSPRNG.

    ``secrets``, never ``random`` or ``uuid4``: this is a security primitive, and
    the Mersenne Twister behind ``random`` is reconstructible from its own output.
    """
    return secrets.token_hex(16)


def read_salt(path: str, event_id: str) -> str | None:
    """The salt recorded for ``event_id``, or None if there isn't one.

    The counterpart to :func:`record_salt`, and a reason this file is JSON
    Lines: the LAST entry for an id wins, so a re-run that appended again is
    read the way it was written rather than the way it was first written.

    Returns None — never raises — for a missing file, an unreadable one, or a
    malformed line. But None is NOT "no match": a salted row whose salt is gone
    cannot be recomputed AT ALL, which is a different answer from "this text is
    wrong", and the caller has to say so. See :func:`introspect.explain`.

    Never logs the salt, or the line it came from. This module's whole job is a
    secret, and a debug log of "the line I could not parse" is the classic way
    one escapes.
    """
    found = None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if isinstance(entry, dict) and str(entry.get("event_id")) == str(event_id):
                    salt = entry.get("salt")
                    if salt:
                        found = str(salt)
    except OSError:
        return None
    return found


#: How long an appender waits for another process's append before giving up
#: and committing unsalted. An append is a few hundred bytes and an fsync, so
#: real contention lasts milliseconds; this is a ceiling, not an expectation.
LOCK_WAIT_SECONDS = 5.0
_LOCK_POLL_SECONDS = 0.005


@contextlib.contextmanager
def _exclusive(path: str, nofollow: bool = False):
    """An advisory exclusive lock for one append to the sidecar at ``path``.

    L59 · ``nofollow``: the Inspector's ``run.json`` takes this lock too (6.7, A1.6). Its folder may sit inside a
    checkout, so the lock file is opened with ``O_NOFOLLOW`` where the OS has it and is never made through a link
    (L58 rework 1, R2); the caller checks for a link first, as ``output.write`` does.

    #61 · the salt line was appended with no lock. Sub-4 KB ``O_APPEND`` writes
    do not interleave on Linux or Windows in practice, so one process was safe;
    two processes sharing one sidecar path — a web app and a worker in the
    same container, both decorated — were untested, and measured on Windows
    they LOSE a line (399 of 400) in two runs of five.

    ⚠ THE LOCK IS ON A SEPARATE FILE, ``<path>.lock``, NEVER ON THE SIDECAR.
    ``msvcrt.locking`` is a MANDATORY lock on Windows: with the sidecar's own
    first byte locked, a concurrent ``read_salt`` in another process got
    ``PermissionError`` → ``None`` → ``salt_unavailable`` while the salt sat in
    the file. Readers never open the lock file, so they never collide.

    ⚠ NON-BLOCKING, POLLED, BOUNDED. ``LK_LOCK`` retries at fixed one-second
    intervals, so any contention cost a full second inside the decorated call
    and ten seconds meant an unsalted commit. ``LK_NBLCK`` (``LOCK_NB`` on
    POSIX) in a 5 ms poll bounds the wait to the real hold time, with
    :data:`LOCK_WAIT_SECONDS` as the ceiling; past it ``OSError`` is raised,
    which ``record_salt`` already answers by committing unsalted.
    """
    if os.name == "nt":
        import msvcrt

        def _try(fd):
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)

        def _release(fd):
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        def _try(fd):
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

        def _release(fd):
            fcntl.flock(fd, fcntl.LOCK_UN)

    if nofollow:
        flags = os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        opened = os.fdopen(os.open(path + ".lock", flags, 0o600), "a+b")
    else:
        opened = open(path + ".lock", "a+b")
    with opened as lock:
        fd = lock.fileno()
        deadline = time.monotonic() + LOCK_WAIT_SECONDS
        while True:
            lock.seek(0)
            try:
                _try(fd)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(_LOCK_POLL_SECONDS)
        try:
            yield
        finally:
            lock.seek(0)
            _release(fd)


#: iris-b12 · salt sidecars this process has brought to owner-only, and those it has said it cannot keep.
_salt_ready: set = set()
_salt_warned: set = set()


def _ensure_salt_file(path: str) -> None:
    """iris-b12 · the key file's treatment for the salt sidecar, before an append. Raises OSError, which
    ``record_salt`` answers by committing unsalted.

    Until iris-b12 the first append made the file with a plain ``open(path, "a")``: the process's default mode
    (0644 under the usual umask) and, on Windows, the folder's inherited access list, so the salts that guard a
    short prompt were readable by every local user. Now a missing file is made empty and owner-only, the spool's
    rule applied before the file has its name, then linked into place, which never replaces a file another
    process made meanwhile. A found file is brought to owner-only by the spool's rules and never claimed as made
    here (C2). Its folder is not made: a sidecar in a folder that does not exist commits unsalted, as before.
    Appends never rewrite what is there, so a damaged file is kept as it is.
    """
    if path in _salt_ready and os.path.exists(path):
        return
    if os.path.exists(path):
        _owner_only(path, made_here=False)
    else:
        _place_owner_only(path, b"", make_folder=False)
    _salt_ready.add(path)


def record_salt(path: str, event_id: str) -> str | None:
    """Append a fresh salt for ``event_id``; return it, or None if it wasn't stored.

    A None return is the caller's signal to commit the event unsalted (see the
    module docstring). iris-b12 · said once per sidecar path, as a WARNING that
    names the file; each later event that cannot store its salt is a debug line.
    """
    salt = new_salt()
    try:
        _ensure_salt_file(path)
        with _exclusive(path), open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"event_id": str(event_id), "salt": salt}) + "\n")
            # fsync to match the event spool's durability. The spool is SQLite/WAL
            # and survives a power cut; without this the salt would not, and the
            # event would arrive salted with its only salt gone.
            fh.flush()
            os.fsync(fh.fileno())
    except OSError as exc:
        # Exception TYPE only, and never the value: this module's entire job is a
        # secret, and str(exc) is the classic way one escapes into a log.
        if path not in _salt_warned:
            _salt_warned.add(path)
            log.warning("foxy-audit: could not write the commitment sidecar %s (%s), so this event is committed "
                        "unsalted, as is any later one whose salt cannot be stored there. Said once for this "
                        "file.", path, type(exc).__name__)
        else:
            log.debug("foxy-audit: could not write the commitment sidecar (%s); committing this event unsalted",
                      type(exc).__name__)
        return None
    return salt


# ── #460 · the commitment key file ───────────────────────────────────────────
#
# The owner's decision of 2026-10-05, (b) with (c). A commitment is HMAC-SHA-256 under the commitment key, and
# until 1.18.0 that key defaulted to the API key, which every request carries to Foxy as its bearer token: whoever
# held it could test guesses against a commitment of short text. Now, unless the caller names a key
# (`commitment_key=`, `FOXY_COMMITMENT_KEY`), the SDK keeps one of its own here, which never leaves the process.
#
# ⚠ BESIDE THE SPOOL, NOT BESIDE THE SALT SIDECAR. The sidecar has no default location (FOXY_SALT_SIDECAR is opt
# in), so "beside it" names nothing for most customers. The spool's directory always exists for a sending client,
# is the user's own by default (`~/.foxy-audit`), and moves with FOXY_SPOOL_PATH, so a container that keeps its
# spool on a volume keeps its key there too. Every process that shares a spool shares the key.
#
# ⚠ OWNER-ONLY FROM ITS FIRST BYTE. The key is written to a fresh temporary file opened O_EXCL with mode 0600, put
# under the spool's own owner-only rule (on Windows its DACL helper, which also covers a file an elevated process
# makes), and only then linked into place. A link never replaces: of any number of processes racing to create the
# file, exactly one link succeeds, and every process then reads that one key.

#: The key file's name, in the spool's directory.
KEY_FILE_NAME = "commitment.key"
#: A key file holds 32 random bytes, written as 64 lower-case hex digits.
_KEY_RE = re.compile(r"[0-9a-f]{64}")


def default_key_path(spool_path: str = "") -> str:
    """Where the commitment key file lives when nothing names it: beside the spool, wherever the spool is."""
    from .spool import default_path
    return os.path.join(os.path.dirname(os.path.abspath(spool_path or default_path())), KEY_FILE_NAME)


def read_key(path: str) -> str | None:
    """The key in ``path``, or None when there is no file, it cannot be read, or it holds no key.

    Never logs the content, or a line of it: this function's whole subject is a secret.
    """
    try:
        with open(path, "r", encoding="ascii") as fh:
            text = fh.read(256).strip()
    except (OSError, UnicodeDecodeError):
        return None
    return text if _KEY_RE.fullmatch(text) else None


def commitment_key_source(cfg) -> tuple[str, str | None]:
    """Where a sending program on this machine takes its commitment key from, and the key file's path.

    L58 (foxy-extras plans/features-2027/f1-inspector.md, A1.8) · moved here from `foxy doctor` so that `foxy
    inspect` reads the same answer from one copy. The answers:

      * ``"setting"``: ``FOXY_COMMITMENT_KEY`` (or ``commitment_key=``) names a key that is not the API key;
      * ``"api_key"``: that setting IS the API key, which Foxy Audit receives with every request;
      * ``"file"``: the key file holds a key;
      * ``"file_without_key"``: the file is there and holds no key, so the program uses the API key;
      * ``"to_make"``: no file yet; a sending program makes one when it starts.

    The path is the key file's for the last three and None for the first two. Never a key, nor anything computed
    from one: the comparison is answered, not returned.
    """
    if cfg.commitment_key:
        return ("api_key" if cfg.commitment_key == cfg.api_key else "setting"), None
    path = cfg.commitment_key_path or default_key_path(cfg.spool_path)
    if read_key(path):
        return "file", path
    if os.path.exists(path):
        return "file_without_key", path
    return "to_make", path


def _owner_only(path: str, made_here: bool) -> None:
    """The spool's own access rule. Best effort, like the spool's.

    ``made_here``: this process has just made ``path``, so on Windows it is registered as this process's own, and
    an elevated process gives it Administrators and its own user, exactly as it does a spool it creates (#425 item
    15). A key file found on disk is NOT registered: the spool's rules decide, so another account's file is left
    as it is (C2), and an elevated one is rewritten only when it already carries this user's DACL (#457). Claiming
    a found file would let an elevated process lock another account's elevated service out of its own key.
    """
    from . import spool
    if os.name == "nt" and made_here:
        try:
            file_id = os.stat(path).st_ino
        except OSError:
            return
        with spool._created_lock:
            spool._created_here[path] = (path, file_id)
    spool._restrict_to_owner(path)


def _place_owner_only(path: str, data: bytes, make_folder: bool = True) -> None:
    """Put ``data`` at ``path`` owner-only from its first byte, unless a file is already there.

    An O_EXCL temporary file created 0600, the spool's owner-only rule applied to it while it has no public name,
    then ``os.link``, which never replaces: when another process got there first, its file stands and this one's
    temporary file goes. Windows, where a link can fail on some filesystems, falls back to a rename, which never
    replaces either. Raises OSError when it can do none of this. Shared by the key file (#460) and the salt
    sidecar (iris-b12).
    """
    folder = os.path.dirname(path) or "."
    if make_folder:
        os.makedirs(folder, exist_ok=True)
    tmp = os.path.join(folder, f".{os.path.basename(path)}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        try:
            if data:
                os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        _owner_only(tmp, made_here=True)
        try:
            os.link(tmp, path)
        except FileExistsError:
            pass                                    # another process made it first: keep theirs
        except OSError:
            if os.name != "nt":
                raise
            try:
                os.rename(tmp, path)                # Windows: a rename never replaces an existing file
                tmp = ""
            except FileExistsError:
                pass
    finally:
        if tmp:
            with contextlib.suppress(OSError):
                os.unlink(tmp)


def load_or_create_key(path: str) -> tuple[str, bool]:
    """``(key, created)``: the key in ``path``, made first if there is none. Raises OSError when it can do neither.

    A file that exists but holds no key is never overwritten: it may be someone's key, damaged, and replacing it
    would make every commitment it made unprovable. The caller falls back to the API key and says so.
    """
    existing = read_key(path)
    if existing is None and os.path.exists(path):
        # Between the first look and this one, another process may have made it: a key file only ever appears
        # whole (it is linked into place), so a second read settles it. Only a file that still holds no key is
        # damaged; calling a new one damaged would send this process to the API key.
        existing = read_key(path)
        if existing is None:
            raise OSError(f"{path} exists but holds no commitment key")
    if existing is not None:
        _owner_only(path, made_here=False)
        return existing, False
    key = secrets.token_hex(32)
    _place_owner_only(path, (key + "\n").encode("ascii"))
    final = read_key(path)
    if final is None:
        raise OSError(f"{path} could not be read back after it was made")
    return final, final == key

