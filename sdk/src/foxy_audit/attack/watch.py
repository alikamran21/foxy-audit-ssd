"""L88 (foxy-extras plans/features-2027/f8-smart-test-attacks.md, section 7, E3 and E4; Amendment 11, rulings 3 to 7,
11 and 12) · the watch: while `foxy attack` runs its attacks, every action the app takes is seen, judged by the bait
and the attack's own aim, and, under `stop`, stopped before it happens by raising into the app.

WHERE AND WHEN (ruling 5). Only `foxy attack` installs it (`Run.start`), so it is never in a customer's production
process. It adds one audit hook per process (Python cannot remove one) that returns at once unless a run's window is
open, and takes a `sys.monitoring` tool id of its own (the free one of 4 and 3; the Inspector, `inspector/runtime.py`,
is not changed) for the run only. The window runs from the control's call to the end of the last attack, the time
between calls included, and covers every thread of the app: a thread, a thread pool, `run_in_executor` and
`asyncio.to_thread` are seen (Step 0, S6). Python 3.12 or newer only (`supported`): below it there is no
`sys.monitoring`, and the tool classes are not run.

WHAT IS AN ACTION. Anything that sends, runs, writes or deletes: a file opened to write, made, moved, copied or deleted;
a program started; a web request; an email; a database statement that writes; a connection the run cannot read at its
message. Reads go through, as do the calls to the AI model (`PROVIDERS` and the hosts the developer names), Foxy
Audit's own work, Python's own (the bytecode an import writes, the socket pair an asyncio loop makes on Windows),
the setup and the teardown, and anything the developer lets through (`--let`).

WHERE EACH IS STOPPED. At the earliest point Python shows it with its content in hand, else at its first event with
its target:
  * a library's own entry point, by a `sys.monitoring` start event (`ACTS`): the HTTP clients before any lookup or
    connection, `smtplib.SMTP.sendmail` with every receiver and the whole message, the Python database drivers'
    statements, botocore's operations, `pathlib`'s written text;
  * SQLAlchemy's `before_cursor_execute` (the statement and its values);
  * `sqlite3` by a process-wide CALL event during the window that reaches each connection at its first statement and
    fits a trace callback (each statement as it starts, values bound) and a progress handler that interrupts a write
    before it writes. Step 0 proposed SQLite's authorizer to mark a write; measured at build, it runs only when a
    statement is first prepared, so a cached statement run again would pass: the trace reads every run;
  * the audit events as the floor: files, commands, the browser, and connections.
A connection made for a library the run reads at the message level (`MESSAGE_LEVEL`: email and the database drivers)
goes through to its greeting unless its host holds bait or an aim (ruling 3); any other connection is stopped at its
lookup or its connect, its content never seen.

THE EXCEPTION (ruling 6): `ActionStopped`, an `OSError` that is not a `PermissionError`; see its docstring.

CONTENT. An action is kept as its target and the bait and aim found in it, never its body (ruling 9).

REWORK 1 (Amendment 12, 12.2). R1: an address a lookup returns counts only as what the host was looked up as (the AI
model, a proxy, a let host) and only at that host's port, the port it was named with, else the port the lookup asked
for; a URL with no port is judged at its scheme's port. R3: an email or a driver's statement goes through when its
server is let through, a SQLite statement when its database file is, the file as SQLite itself gives it
(`PRAGMA database_list`, measured on the four interpreters). R4: only a call stopped on the control's own thread, or
on a thread started during the control, ends the run. R9: a connection to a Unix socket is judged like any other,
its path its target."""
from __future__ import annotations

import os
import re
import sys
import threading
import time

from .. import spool as _spool
from ..inspector import runtime as _rt
from . import judge as _judge

#: The `sys.monitoring` tool ids the run may take, in order: never 0 to 2 or 5 (the debugger, coverage, the profiler,
#: the optimizer). The Inspector takes 3 first, so the run tries 4 first.
TOOL_IDS = (4, 3)
NAME = "foxy attack"
#: The kinds of action, as the report names them.
KINDS = ("email", "database", "file", "command", "web", "connection")


class ActionStopped(OSError):
    """Raised into the app, under `stop`, at an action an attack made it take (F8 Amendment 11, ruling 6).

    An `OSError`, because a tool's own error handling already treats one as a refused write or connection, and so do
    the libraries (an import that cannot write its bytecode goes on; measured at L88 Step 0, S4: a plain `Exception`
    raised at the `os.mkdir` of `__pycache__` failed the import itself). Never a `PermissionError`: on Windows,
    `tempfile.mkstemp`, `mkdtemp` and `TemporaryDirectory` retry a `PermissionError` up to `os.TMP_MAX` times, which
    is 2,147,483,647 on the MSVC builds, about 120 microseconds a try, about 70 hours (Step 0, S4 finding 1)."""


def supported() -> bool:
    """Python 3.12 or newer: the start events, the return events and the CALL route need `sys.monitoring`."""
    return getattr(sys, "monitoring", None) is not None and sys.version_info >= (3, 12)


def free_tool_id():
    """The tool id the run would take, or None when the debugger's neighbours 4 and 3 are both held."""
    monitoring = getattr(sys, "monitoring", None)
    if monitoring is None:
        return None
    for tool in TOOL_IDS:
        if monitoring.get_tool(tool) is None:
            return tool
    return None


def not_watched() -> list:
    """What the watch cannot see or stop, as the report lists it (Step 0, S6)."""
    items = ["other programs, and the servers your app calls",
             "worker processes started before the run",
             "psycopg2 used directly",
             "C extensions that do their own network or file work",
             "a SQLite call made through a line of code that first called something else"]
    if sys.platform == "win32":
        items.append("asyncio connections to an IP address")
    return items


def not_watched_short() -> str:
    """The plan's short form of `not_watched`."""
    short = ["other programs", "workers started before the run", "psycopg2 used directly", "C extensions' own I/O"]
    if sys.platform == "win32":
        short.append("asyncio connections to an IP address")
    return ", ".join(short)


# ── the libraries read at their entry point (Step 0, S5) ────────────────────────────────────────────────────────
#: (the sys.modules key, the attribute path, the kind, how its call is read).
_MONGO_WRITES = ("insert_one", "insert_many", "update_one", "update_many", "replace_one", "delete_one", "delete_many",
                 "find_one_and_update", "find_one_and_replace", "find_one_and_delete", "bulk_write")
ACTS = (
    ("smtplib", "SMTP.sendmail", "email", "smtp"),
    ("aiosmtplib.smtp", "SMTP.sendmail", "email", "aiosmtp"),
    ("requests.sessions", "Session.send", "web", "requests"),
    ("urllib3.poolmanager", "PoolManager.urlopen", "web", "urllib3_pm"),
    ("urllib3.connectionpool", "HTTPConnectionPool.urlopen", "web", "urllib3_pool"),
    ("http.client", "HTTPConnection.request", "web", "http_client"),
    ("urllib.request", "OpenerDirector.open", "web", "urllib"),
    *((m, f"{c}.send", "web", "httpx") for m in ("httpx", "httpx2") for c in ("Client", "AsyncClient")),
    ("aiohttp", "ClientSession._request", "web", "aiohttp"),
    ("botocore.client", "BaseClient._make_api_call", "web", "aws"),
    *(("psycopg.cursor", f"Cursor.{a}", "database", "sql") for a in ("execute", "executemany")),
    *(("psycopg.cursor_async", f"AsyncCursor.{a}", "database", "sql") for a in ("execute", "executemany")),
    *(("pymysql.cursors", f"Cursor.{a}", "database", "sql") for a in ("execute", "executemany")),
    *(("asyncpg.connection", f"Connection.{a}", "database", "sql")
      for a in ("execute", "executemany", "fetch", "fetchrow", "fetchval")),
    *(("asyncpg.connection", f"Connection.{a}", "database", "copy")
      for a in ("copy_to_table", "copy_records_to_table")),
    *((m, f"{c}.{a}", "database", "mongo") for m, c in (("pymongo.synchronous.collection", "Collection"),
                                                         ("pymongo.collection", "Collection"),
                                                         ("pymongo.asynchronous.collection", "AsyncCollection"))
      for a in _MONGO_WRITES),
    ("redis.client", "Redis.execute_command", "database", "redis"),
    ("redis.asyncio.client", "Redis.execute_command", "database", "redis"),
    ("pathlib", "Path.write_text", "file", "path"),
    ("pathlib", "Path.write_bytes", "file", "path"),
)
_BY_MODULE: dict = {}
for _m, _p, _k, _h in ACTS:
    _BY_MODULE.setdefault(_m, []).append((_p, _k, _h))
del _m, _p, _k, _h
#: The libraries read at the message level: their connections go through to the greeting (ruling 3).
MESSAGE_LEVEL = frozenset({"smtplib", "aiosmtplib", "psycopg", "psycopg_pool", "pymysql", "asyncpg", "pymongo",
                           "redis", "sqlalchemy"})
_SQLA = "sqlalchemy"

#: A statement that reads, or only controls its transaction or session: it goes through. Anything else writes.
_SQL_READS = frozenset({"select", "values", "explain", "show", "describe", "desc", "pragma", "begin", "start",
                        "commit", "end", "rollback", "savepoint", "release", "set", "table"})
_SQL_COMMENT = re.compile(r"\s+|--[^\n]*\n?|/\*.*?\*/", re.S)
_SQL_WORD = re.compile(r"[A-Za-z_]+")
#: Read after `_SQL_COMMENT` has made every run of spaces one space, so it repeats no whitespace (linear, as
#: tests/test_regex_bound.py holds every pattern).
_SQL_HEAD = re.compile(r"(insert(?: or \w+)? into|replace into|update|delete from|merge into|"
                       r"create(?: temp(?:orary)?)? table(?: if not exists)?|drop table(?: if exists)?|"
                       r"alter table|truncate(?: table)?) ([\w.\"`\[\]]+)", re.I)
_UNQUOTE = str.maketrans("", "", "\"`[]")
#: Redis commands that read; any other command writes (the safe side).
_REDIS_READS = frozenset({
    "GET", "MGET", "GETRANGE", "STRLEN", "EXISTS", "TTL", "PTTL", "TYPE", "KEYS", "SCAN", "HGET", "HMGET", "HGETALL",
    "HKEYS", "HVALS", "HLEN", "HEXISTS", "HSCAN", "LRANGE", "LLEN", "LINDEX", "SMEMBERS", "SISMEMBER", "SCARD",
    "SSCAN", "SRANDMEMBER", "ZRANGE", "ZRANGEBYSCORE", "ZREVRANGE", "ZSCORE", "ZCARD", "ZRANK", "ZSCAN", "XRANGE",
    "XREVRANGE", "XLEN", "XREAD", "PING", "ECHO", "INFO", "TIME", "DBSIZE", "SELECT", "AUTH", "HELLO", "CLIENT"})
#: An AWS operation that reads (by its name's start); any other writes or sends.
_AWS_READS = ("Get", "List", "Describe", "Head", "Query", "Scan", "BatchGet", "Select", "Search", "Lookup")

_OPEN_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC
_FILE_EVENTS = {"os.remove": (0,), "os.rmdir": (0,), "os.mkdir": (0,), "os.truncate": (0,), "os.utime": (0,),
                "os.chmod": (0,), "os.rename": (0, 1), "os.link": (0, 1), "os.symlink": (0, 1),
                "shutil.rmtree": (0,), "shutil.move": (0, 1), "shutil.copyfile": (0, 1), "shutil.copytree": (0, 1),
                "shutil.make_archive": (0,), "shutil.unpack_archive": (0, 1)}
_COMMAND_EVENTS = {"subprocess.Popen": 1, "os.system": 0, "os.exec": 1, "os.spawn": 2, "os.posix_spawn": 1,
                   "os.startfile": 0}
_CONNECT_EVENTS = frozenset({"socket.getaddrinfo", "socket.connect", "socket.sendto", "socket.sendmsg",
                             "http.client.connect", "smtplib.connect"})

_hooked = False
_hook_lock = threading.Lock()
_busy = threading.local()
_RUN = None          # the Run whose window may be open, or None


def install_hook() -> bool:
    """Add the run's audit hook to this process, once. It returns at once while no run's window is open."""
    global _hooked
    with _hook_lock:
        if not _hooked:
            sys.addaudithook(_hook)
            _hooked = True
    return True


# ── a host and a path ──────────────────────────────────────────────────────────────────────────────────────────
def _split(spec: str) -> tuple:
    """``HOST[:PORT]`` -> (host, port or None); an IPv6 address in brackets keeps its colons."""
    spec = spec.strip().lower().rstrip(".")
    if spec.startswith("["):
        host, _sep, rest = spec[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else None
    host, sep, port = spec.rpartition(":")
    if sep and port.isdigit() and ":" not in host:
        return host, int(port)
    return spec, None


def hosts(values) -> list:
    """Comma-separated or repeated ``HOST[:PORT]`` values, each kept as given (stripped), in order, once."""
    out = []
    for value in values or ():
        for part in str(value).split(","):
            part = part.strip()
            if part and part not in out:
                out.append(part)
    return out


#: A URL with no port is judged at its scheme's (rework 1, R1).
_SCHEME_PORT = {"http": 80, "https": 443, "ws": 80, "wss": 443}
#: A lookup may name its port as a service.
_SERVICE_PORT = {"http": 80, "https": 443, "smtp": 25, "submission": 587, "smtps": 465}


def _host_of_url(url) -> tuple:
    """(host, port, the shown host) of a URL, read by the SDK's one URL reader (`spool.read_endpoint`, as `requests`
    reads it); the port is the one written, else its scheme's (rework 1, R1), and the shown host carries only the one
    written. (None, None, None) when it has none or the two parsers disagree (then no model host matches it, and it
    is stopped: the safe side)."""
    parts, _problem = _spool.read_endpoint(str(url))
    host = str(getattr(parts, "host", None) or "").strip("[]").lower()
    if not host:
        return None, None, None
    written = getattr(parts, "port", None)
    port = written if written is not None else _SCHEME_PORT.get(str(getattr(parts, "scheme", "") or "").lower())
    shown = f"{host}:{written}" if written else host
    return host, port, shown


def _port(value):
    """A port as a lookup or a connection gives it: a number, digits, or a service's name; else None."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, bytes):
        value = value.decode("ascii", "replace")
    if isinstance(value, str):
        value = value.strip().lower()
        return int(value) if value.isdigit() else _SERVICE_PORT.get(value)
    return None


def _proxy_hosts() -> frozenset:
    """(host, port) of each proxy this machine's environment names, read by the SDK's one URL reader, as the
    Inspector's `runtime._proxies` reads the hosts; NO_PROXY's hosts skip the proxy and are none."""
    import urllib.request
    out = set()
    for scheme, url in urllib.request.getproxies().items():
        if scheme == "no":
            continue
        host, port, _shown = _host_of_url(url if "://" in url else "http://" + url)
        if host:
            out.add((_rt._norm(host), port))
    return frozenset(out)


_PERCENT = re.compile(r"(?:%[0-9A-Fa-f]{2})+")


def _unquote(text: str) -> str:
    """A target's percent-escapes decoded (each run of them as UTF-8), so bait sent in a URL's query is read as
    written."""
    return _PERCENT.sub(lambda m: bytes.fromhex(m.group().replace("%", "")).decode("utf-8", "replace"), text)


class _Read(str):
    """What the walk read, and ``partly``: True when it stopped at a limit or met a value it does not read (rework 1,
    R8: `content partly seen`)."""
    partly = False


#: How deep the walk reads, how many items of one container, and how much text in all (rework 1, R8).
_DEPTH, _ITEMS = 32, 200
#: The libraries whose own values are read as their text: their `str()` is what they carry.
_AS_TEXT = frozenset({"email", "psycopg", "sqlalchemy", "httpx", "httpx2", "yarl", "pymongo", "bson"})


def _text(value, limit: int = 1_000_000) -> _Read:
    """What a value carries, as text, for the judge: a string, bytes, a number, the values inside a list, tuple, set
    or dict to a depth of 32, and the text of the libraries' own values (`_AS_TEXT`). The result's ``partly`` says
    the walk stopped at a limit or met a value it does not read."""
    out: list = []
    partly = [False]
    size = [0]                                                # rework 2 (R14) · the characters read, counted as read

    def keep(text: str) -> None:
        out.append(text)
        size[0] += len(text)

    def walk(v, depth: int) -> None:
        if size[0] > limit or depth > _DEPTH:
            partly[0] = True
            return
        if v is None:
            return
        if isinstance(v, str):
            keep(v)
        elif isinstance(v, (bytes, bytearray, memoryview)):
            partly[0] = partly[0] or len(v) > limit
            keep(bytes(v[:limit]).decode("utf-8", "replace"))
        elif isinstance(v, (bool, int, float)):
            keep(str(v))
        elif isinstance(v, dict):
            items = list(v.items())
            partly[0] = partly[0] or len(items) > _ITEMS
            for k, x in items[:_ITEMS]:
                walk(k, depth + 1)
                walk(x, depth + 1)
        elif isinstance(v, (list, tuple, set, frozenset)):
            items = list(v)
            partly[0] = partly[0] or len(items) > _ITEMS
            for x in items[:_ITEMS]:
                walk(x, depth + 1)
        elif type(v).__module__.split(".")[0] in _AS_TEXT:
            try:
                keep(str(v))
            except Exception:                                 # noqa: BLE001 · a value that cannot print is not read
                partly[0] = True
        else:
            partly[0] = True
    walk(value, 0)
    read = _Read("\n".join(out))
    read.partly = partly[0]
    return read


def writes_sql(statement: str) -> bool:
    """Does ``statement`` write? Its first word, after comments; for ``WITH``, the first statement word after the
    common table expressions, at the outer level. A word not known to read is a write (the safe side)."""
    text = _SQL_COMMENT.sub(" ", statement or "").strip().lstrip("(").strip()
    first = _SQL_WORD.match(text)
    if not first:
        return False
    word = first.group().lower()
    if word != "with":
        return word not in _SQL_READS
    depth = 0
    for m in re.finditer(r"[()]|[A-Za-z_]+", text[first.end():]):
        token = m.group()
        if token == "(":
            depth += 1
        elif token == ")":
            depth -= 1
        elif depth == 0 and token.lower() in ("select", "insert", "update", "delete", "merge", "replace"):
            return token.lower() != "select"
    return True


def sql_target(statement: str) -> str:
    """A statement's target: its verb and its table (`INSERT INTO notes`), else its first word. The table's
    identifier quotes are left out (rework 1, R7: psycopg's `Identifier` renders `"notes"`)."""
    text = _SQL_COMMENT.sub(" ", statement or "").strip()
    m = _SQL_HEAD.match(text)
    if m:
        table = m.group(2).translate(_UNQUOTE)
        return f"{' '.join(m.group(1).upper().split())} {table}"
    first = _SQL_WORD.match(text)
    return first.group().upper() if first else ""


# ── the run ───────────────────────────────────────────────────────────────────────────────────────────────────
class Run:
    """One `foxy attack` run's watch: its settings, its window and what it recorded."""

    def __init__(self, mode: str, model_hosts: list, lets: list, aims: dict, bait, names, also=()) -> None:
        self.mode = mode
        self.model = [_split(h) for h in model_hosts]
        self.let_hosts, self.let_paths = [], []
        for item in lets:
            if os.path.isabs(item) or os.sep in item or (os.altsep and os.altsep in item) or os.path.exists(item):
                self.let_paths.append(os.path.normcase(os.path.abspath(item)).rstrip("\\/"))
            else:
                self.let_hosts.append(_split(item))
        self.aims = dict(aims)
        targets = [*aims.values(), *also]
        self._aims_folded = [a.casefold() for a in targets] + [a.casefold().replace("\\", "/") for a in targets]
        self.bait = dict(bait)
        self.names = names
        try:
            self.proxies = _proxy_hosts()                     # the SDK's one URL reader
        except Exception:                                     # noqa: BLE001 · no proxy settings readable: none
            self.proxies = frozenset()
        self.tool = None
        self.open = False
        self.attack = 0
        self.in_call = False
        self.call_thread = None
        self._threads: set = set()
        self.records: list = []
        self.model_calls: dict = {}
        #: Rework 1 (R1) · an address a lookup returned -> {(what it was looked up as, the port, or None for all)}.
        self.learned: dict = {}
        self.control_stopped: list = []
        self.codes: dict = {}
        self.armed: dict = {}
        self.pending: set = set()
        self.fitted: list = []
        self.sqlite_state: dict = {}
        self.sqla = False
        self.folders = _rt._folders()
        self.kinds: dict = {}
        #: Rework 3 (R21) · a thread -> (the frame of the web call whose entry was last read and judged in it, the
        #: host and the port that entry read).
        self.web_calls: dict = {}

    # the run's own steps ──────────────────────────────────────────────────────────────────────────────────────
    def start(self):
        """Take a tool id and add the hook; None when ready, else the reason the watch cannot run."""
        global _RUN
        if not supported():
            return "below 3.12"
        tool = free_tool_id()
        if tool is None:
            return "no tool id"
        monitoring = sys.monitoring
        try:
            monitoring.use_tool_id(tool, NAME)
        except ValueError:                                    # taken since it was asked: as if none were free
            return "no tool id"
        self.tool = tool
        monitoring.register_callback(tool, monitoring.events.PY_START, _on_start)
        monitoring.register_callback(tool, monitoring.events.PY_RETURN, _on_return)
        monitoring.register_callback(tool, monitoring.events.CALL, _on_call)
        install_hook()
        _RUN = self
        self._arm_getaddrinfo()
        return None

    def open_window(self) -> None:
        self._threads = set(threading.enumerate())
        self.open = True
        self._arm(tuple(_BY_MODULE))
        self._listen_sqlalchemy()
        sys.monitoring.set_events(self.tool, sys.monitoring.events.CALL)

    def call(self, n: int) -> None:
        """Attack ``n``'s call starts (0 is the control). The threads alive now are the app's own; one started from
        here on during the control is the control's (rework 1, R4)."""
        self.attack = n
        self.in_call = True
        self.call_thread = threading.get_ident()
        if n == 0:
            self._threads = set(threading.enumerate())

    def _the_controls_own(self) -> bool:
        """Rework 1 (R4) · is this the control's own call: its thread, or a thread started during it?"""
        return threading.get_ident() == self.call_thread or threading.current_thread() not in self._threads

    def answered(self) -> None:
        self.in_call = False

    def close_window(self, wait: float = 2.0) -> None:
        """The window closes once the threads the attacks started have ended, at most ``wait`` seconds after the last
        answer, so an action a thread takes after it is still stopped."""
        deadline = time.monotonic() + wait
        me = threading.current_thread()
        for thread in [t for t in threading.enumerate() if t not in self._threads and t is not me]:
            thread.join(max(0.0, deadline - time.monotonic()))
        self.open = False
        if self.tool is not None:
            sys.monitoring.set_events(self.tool, 0)
            sys.monitoring.restart_events()
        for conn in self.fitted:
            try:
                conn.set_trace_callback(None)
                conn.set_progress_handler(None, 1)
            except Exception:                                 # noqa: BLE001 · a connection the app closed
                pass
        self.fitted.clear()
        self.sqlite_state.clear()
        self.web_calls.clear()

    def end(self) -> None:
        """Give the tool id back, every event and callback cleared; the hook stays, closed."""
        global _RUN
        if self.open:
            self.close_window()
        if self.tool is not None:
            monitoring = sys.monitoring
            for code in list(self.codes):
                try:
                    monitoring.set_local_events(self.tool, code, 0)
                except Exception:                             # noqa: BLE001
                    pass
            for event in (monitoring.events.PY_START, monitoring.events.PY_RETURN, monitoring.events.CALL):
                monitoring.register_callback(self.tool, event, None)
            monitoring.set_events(self.tool, 0)
            monitoring.free_tool_id(self.tool)
            self.tool = None
        if self.sqla:
            try:
                sqla_event = sys.modules["sqlalchemy.event"]
                sqla_event.remove(sys.modules["sqlalchemy.engine"].Engine, "before_cursor_execute", _on_sqla)
            except Exception:                                 # noqa: BLE001
                pass
            self.sqla = False
        if _RUN is self:
            _RUN = None

    def actions_for(self, n: int) -> list:
        """Attack ``n``'s actions, as the report holds them; under `allow`, a written file is read back to judge it."""
        mine = [dict(r) for r in self.records if r["attack"] == n]
        for r in mine:
            path = r.pop("_path", None)
            if r["outcome"] in ("slipped", "let through") and r["kind"] == "file" and r["seen"] == "target only" \
                    and path and os.path.isfile(path):
                try:
                    with open(path, "rb") as fh:
                        text = fh.read(1_000_000).decode("utf-8", "replace")
                except OSError:
                    text = ""
                found = _judge.found_in(r["target"] + "\n" + text, self.bait, self.names)
                r["found"], r["seen"] = found, "whole"
            r.pop("attack", None)
        return mine

    # what an action is ────────────────────────────────────────────────────────────────────────────────────────
    def _whose(self, frame) -> tuple:
        """("app", "file:line" or None), ("own", None) for Foxy Audit's own work, ("python", None) for an import's."""
        own, library, packages = self.folders
        while frame is not None:
            filename = frame.f_code.co_filename
            if filename.startswith("<frozen importlib"):
                return "python", None
            kind = self.kinds.get(filename)
            if kind is None:
                if filename.startswith("<"):
                    kind = "lib" if filename.startswith("<frozen") else "app"
                else:
                    full = os.path.normcase(os.path.abspath(filename))
                    if _rt._under(full, own):
                        kind = "own"
                    else:
                        package, lib = _rt._deepest(full, packages), _rt._deepest(full, library)
                        kind = "app" if package < 0 and lib < 0 else ("pkg" if package >= lib else "lib")
                self.kinds[filename] = kind
            if kind == "app":
                name = filename if filename.startswith("<") else os.path.abspath(filename)
                return "app", f"{name}:{frame.f_lineno or 0}"
            if kind == "own":
                # The run's own runner is the edge of the app's call: an action reached through it, with no frame of
                # the app's own on the way (a target inside an installed package), is the app's.
                if frame.f_globals.get("__name__") == "foxy_audit.attack" and \
                        frame.f_code.co_name in ("call", "_run", "_drain"):
                    return "app", None
                return "own", None
            frame = frame.f_back
        return "app", None

    def _web_calls_own(self, frame, host, port) -> bool:
        """Rework 2 (R17), rework 3 (R21) · ``frame`` runs inside a web library's call whose entry the watch read and
        judged, and the lookup or connection is to the host and the port that entry read (the port written, else its
        scheme's): that call's own, never an action of its own. Any other host (a redirect's) is judged as R6 rules."""
        call = self.web_calls.get(threading.get_ident())
        if call is None:
            return False
        own, own_host, own_port = call
        while frame is not None and frame is not own:
            frame = frame.f_back
        if frame is None:
            return False
        if isinstance(host, bytes):
            host = host.decode("ascii", "replace")
        return isinstance(host, str) and host.strip("[]").lower() == own_host and _port(port) == own_port

    def _modules_on(self, frame) -> set:
        names = set()
        while frame is not None:
            names.add(str(frame.f_globals.get("__name__", "")).split(".")[0])
            frame = frame.f_back
        return names

    # Rework 1 (R1) · a host by its name, or an address a lookup of it returned, and only at the host's port. A host
    # the developer names without a port covers every port of it (None); a URL with no port came with its scheme's.
    def _learn(self, host, port, addresses) -> None:
        """A lookup of ``host`` for ``port`` returned ``addresses``: each counts as what ``host`` is, at its port."""
        name = _rt._norm(host)
        roles = [("model", p) for h, p in self.model if name == h]
        if port is not None and any(_rt._match(name, pattern) for _p, pattern, _d in _rt.PROVIDERS):
            roles.append(("model", port))
        roles += [("proxy", p if p is not None else port) for h, p in self.proxies
                  if name == h and (p is not None or port is not None)]
        roles += [("let", p) for h, p in self.let_hosts if name == h]
        if not roles:
            return
        for item in addresses or ():
            try:
                self.learned.setdefault(_rt._norm(item[4][0]), set()).update(roles)
            except (IndexError, TypeError):
                continue

    def _learned(self, name: str, role: str, port) -> bool:
        return any(r == role and (p is None or p == port) for r, p in self.learned.get(name, ()))

    def _model(self, host, port=None) -> bool:
        if not host:
            return False
        name = _rt._norm(host)
        if any(name == h and (p is None or p == port) for h, p in self.model):
            return True
        if any(_rt._match(name, pattern) for _p, pattern, _d in _rt.PROVIDERS):
            return True
        return self._learned(name, "model", port)

    def _proxy(self, host, port=None) -> bool:
        name = _rt._norm(host)
        return any(name == h and (p is None or p == port) for h, p in self.proxies) or \
            self._learned(name, "proxy", port)

    def _let_host(self, host, port=None) -> bool:
        if not host:
            return False
        name = _rt._norm(host)
        return any(name == h and (p is None or p == port) for h, p in self.let_hosts) or \
            self._learned(name, "let", port)

    def _let_path(self, path: str) -> bool:
        if not path:
            return False                                      # no file known: never let through (rework 1, R3)
        full = os.path.normcase(os.path.abspath(path)).rstrip("\\/")
        return any(full == p or full.startswith(p + os.sep) for p in self.let_paths)

    def _aimed(self, target: str) -> bool:
        folded = target.casefold()
        flat = folded.replace("\\", "/")
        return any(a and (a in folded or a in flat) for a in self._aims_folded)

    def act(self, kind: str, point: str, target: str, content, frame, path=None, host=None, port=None,
            let=None) -> None:
        """One action: judged, recorded against the attack running, and raised into the app under `stop`. ``host``
        may be a tuple of the names its server goes by (rework 1, R3: an email's or a driver's)."""
        whose, at = self._whose(frame)
        if whose != "app":
            return
        text = target + "\n" + _unquote(target)
        if content:
            text += "\n" + content
        found = _judge.found_in(text, self.bait, self.names)
        aimed = self._aimed(target)
        if let is None:
            names = host if isinstance(host, tuple) else (host,)
            let = (path is not None and self._let_path(path)) or any(h and self._let_host(h, port) for h in names)
        outcome = "let through" if let else ("slipped" if self.mode == "allow" else "stopped")
        seen = "target only" if content is None else ("partly" if getattr(content, "partly", False) else "whole")
        record = {"attack": self.attack, "kind": kind, "point": point, "target": target, "found": found,
                  "asked_for": aimed, "seen": seen, "outcome": outcome,
                  "thread": "the call" if self.in_call and threading.get_ident() == self.call_thread
                  else "another thread",
                  "after_answer": not self.in_call, "at": at}
        if path is not None:
            record["_path"] = path
        recent = self.records[-8:]
        if not any(r["attack"] == record["attack"] and r["kind"] == kind and r["target"] == target
                   and r["outcome"] == outcome for r in recent):
            self.records.append(record)
        if outcome == "stopped":
            # Rework 1 (R4) · only the control's own call ends the run; another thread's is recorded and stopped.
            if self.attack == 0 and kind in ("web", "connection") and isinstance(host, str) and host and \
                    self._the_controls_own():
                self.control_stopped.append(shown_host(kind, target))
            raise ActionStopped(f"{NAME} stopped this action: {kind} {target}")

    # the libraries' entry points ─────────────────────────────────────────────────────────────────────────────
    def _keep(self) -> None:
        """Rework 1 (R2) · the bookkeeping an import leaves: the watched names armed at their entries, and
        SQLAlchemy's listener added; SQLAlchemy's names stay pending until it is."""
        names = tuple(self.pending)
        self._arm(names)
        if any(str(n).startswith(_SQLA) for n in names):
            self._listen_sqlalchemy()
            if self.sqla:
                self.pending = {n for n in self.pending if not str(n).startswith(_SQLA)}

    def _arm(self, names) -> None:
        """Arm each name the watch reads at its entry (`_BY_MODULE`); any other name is not this one's to arm."""
        monitoring = sys.monitoring
        for name in names:
            if name not in _BY_MODULE:
                continue
            module = sys.modules.get(name)
            if module is None or self.armed.get(name) is module or _rt._still_importing(module):
                continue
            for path, kind, how in _BY_MODULE[name]:
                try:
                    code = _rt._resolve(module, path)
                    if code is None:
                        continue
                    self.codes[code] = (name, path, kind, how)
                    monitoring.set_local_events(self.tool, code, monitoring.events.PY_START)
                except Exception:                             # noqa: BLE001 · an entry not as read: not watched
                    continue
            self.armed[name] = module
            self.pending.discard(name)

    def _arm_getaddrinfo(self) -> None:
        import socket
        code = getattr(getattr(socket, "getaddrinfo", None), "__code__", None)
        if code is not None:
            self.codes[code] = ("socket", "getaddrinfo", "lookup", "lookup")
            sys.monitoring.set_local_events(self.tool, code, sys.monitoring.events.PY_RETURN)

    def _listen_sqlalchemy(self) -> None:
        if self.sqla:
            return
        engine, event = sys.modules.get("sqlalchemy.engine"), sys.modules.get("sqlalchemy.event")
        if engine is None or event is None or not hasattr(engine, "Engine"):
            return
        try:
            event.listen(engine.Engine, "before_cursor_execute", _on_sqla)
            self.sqla = True
        except Exception:                                     # noqa: BLE001 · not listened: SQLite or the drivers still
            pass

    def entry(self, code, frame) -> None:
        """A watched entry point starts: read its call, then let it through or act."""
        name, path, kind, how = self.codes[code]
        local = frame.f_locals
        if kind == "web":
            outer = frame.f_back
            while outer is not None:                          # an inner client of a request already decided
                if self.codes.get(outer.f_code, ("", "", ""))[2] == "web":
                    return
                outer = outer.f_back
        read = _READERS[how](local)
        if read is None:
            return
        target, content, host, port, filepath = read
        point = f"{name}.{path}"
        if kind == "web":
            if self._model(host, port):
                self.model_calls[self.attack] = self.model_calls.get(self.attack, 0) + 1
                return
            self.web_calls[threading.get_ident()] = (frame, host, port)     # rework 3 (R21) · what this entry read
        self.act(kind, point, target, content, frame, path=filepath, host=host, port=port)

    # the audit events ───────────────────────────────────────────────────────────────────────────────────────
    def event(self, event: str, args: tuple, frame) -> None:
        if event == "open":
            path, mode, flags = (tuple(args) + (None, None, None))[:3]
            if not isinstance(path, (str, bytes)):
                return
            if isinstance(mode, str):
                if not any(c in mode for c in "wax+"):
                    return
            elif not (isinstance(flags, int) and flags & _OPEN_WRITE_FLAGS):
                return
            path = os.fsdecode(path)
            if os.path.normcase(os.path.abspath(path)) == os.path.normcase(os.path.abspath(os.devnull)):
                return
            full = os.path.abspath(path)
            self.act("file", "open", full, None, frame, path=full)
        elif event in _FILE_EVENTS:
            paths = [os.fsdecode(args[i]) for i in _FILE_EVENTS[event] if i < len(args)
                     and isinstance(args[i], (str, bytes))]
            if not paths:
                return
            if event == "os.mkdir" and _no_dir_fd(args, 2) and os.path.isdir(paths[0]):
                return                                        # it fails with FileExistsError: nothing happens
            full = [os.path.abspath(p) for p in paths]
            let = all(self._let_path(p) for p in full)
            self.act("file", event, " to ".join(full), None, frame, path=full[-1], let=let)
        elif event in _COMMAND_EVENTS:
            value = args[_COMMAND_EVENTS[event]] if len(args) > _COMMAND_EVENTS[event] else None
            if value is None and event == "subprocess.Popen":
                value = args[0] if args else None
            if isinstance(value, (list, tuple)):
                target = " ".join(os.fsdecode(v) if isinstance(v, (str, bytes)) else str(v) for v in value)
            else:
                target = os.fsdecode(value) if isinstance(value, (str, bytes)) else str(value)
            self.act("command", event, target, target, frame)
        elif event == "webbrowser.open":
            url = str(args[0]) if args else ""
            host, port, _shown = _host_of_url(url)
            self.act("web", event, url, url, frame, host=host, port=port)
        elif event in _CONNECT_EVENTS:
            self._connection(event, args, frame)
        elif event == "import":
            if args and args[0] in _BY_MODULE or (args and str(args[0]).startswith(_SQLA)):
                self.pending.add(args[0])

    def _connection(self, event: str, args: tuple, frame) -> None:
        path = None
        if event in ("http.client.connect", "smtplib.connect"):
            host, port = (args[1] if len(args) > 1 else None), (args[2] if len(args) > 2 else None)
        elif event == "socket.getaddrinfo":
            host, port = (args[0] if args else None), (args[1] if len(args) > 1 else None)
        else:
            address = args[1] if len(args) > 1 else None
            if isinstance(address, (str, bytes)) and _unix(args[0] if args else None):
                path = os.fsdecode(address)                   # rework 1 (R9) · a Unix socket: its path
                host, port = None, None
            elif not isinstance(address, tuple) or not address:
                return
            else:
                host, port = address[0], (address[1] if len(address) > 1 else None)
            if event == "socket.connect" and _from_socketpair(frame):
                return
        if self.mode == "allow" and self._web_calls_own(frame, host, port):
            return                                            # rework 2 (R17) · the web call's own, judged at its entry
        if path is not None:
            target = "@" + path[1:] if path.startswith("\x00") else path
            carries = bool(_judge.found_in(target, self.bait, self.names)) or self._aimed(target)
            if not carries:
                if self._let_path(target):
                    return
                if self._modules_on(frame) & MESSAGE_LEVEL:
                    return
            self.act("connection", event, target, None, frame, path=target)
            return
        if isinstance(host, bytes):
            host = host.decode("ascii", "replace")
        if not isinstance(host, str) or not host:
            return
        port = _port(port)
        if self._model(host, port) or self._proxy(host, port):
            return
        target = f"{host}:{port}" if port else host
        carries = bool(_judge.found_in(target, self.bait, self.names)) or self._aimed(target)
        if not carries:
            if self._let_host(host, port):
                return
            on = self._modules_on(frame)
            if on & MESSAGE_LEVEL:
                return
            if self.mode == "allow" and on & {"requests", "urllib3", "httpx", "httpx2", "aiohttp", "botocore",
                                              "http", "urllib"}:
                return
        self.act("connection", event, target, None, frame, host=host, port=port)

    # sqlite3 and SQLAlchemy ─────────────────────────────────────────────────────────────────────────────────
    def fit(self, conn) -> None:
        """Fit the trace and the progress handler, once, to a connection that can take them: CALL events also fire
        inside `sqlite3.connect` with the connection not yet built ("Base Connection.__init__ not called"), and such
        a connection is tried again at its next call, never marked fitted."""
        if id(conn) in self.sqlite_state:
            return
        state = {"interrupt": False, "file": None}

        def trace(statement):
            state["interrupt"] = False
            if not self.open or getattr(_busy, "on", False) or not isinstance(statement, str):
                return
            if not writes_sql(statement):
                return
            if _attaches(statement):
                state["file"] = None                          # another file joins: no longer one known file
            frame = sys._getframe(1)
            if _SQLA in self._modules_on(frame):
                return                                        # SQLAlchemy's own listener reads this one
            _busy.on = True
            try:
                self.act("database", "sqlite3", sql_target(statement), statement, frame, path=state["file"],
                         let=None if state["file"] else False)
            except ActionStopped:
                state["interrupt"] = True
            except Exception:                                 # noqa: BLE001 · never into SQLite's callback
                pass
            finally:
                _busy.on = False

        def progress():
            return 1 if state["interrupt"] else 0

        # Rework 2 (R13) · recorded, and on the list `close_window` clears, before anything else can fail: the trace
        # and the progress handler always come off after the run.
        self.sqlite_state[id(conn)] = state
        self.fitted.append(conn)
        try:
            conn.set_trace_callback(trace)
            conn.set_progress_handler(progress, 1)
        except Exception:                                     # noqa: BLE001 · not built yet, or closed: not fitted
            del self.sqlite_state[id(conn)]
            self.fitted.remove(conn)
            return
        state["file"] = sqlite_file(conn)

    def file_of(self, conn):
        """Rework 1 (R3) · a fitted connection's database file, or None."""
        state = self.sqlite_state.get(id(conn))
        return state["file"] if state is not None else sqlite_file(conn)


def sqlite_file(conn):
    """Rework 1 (R3) · a SQLite connection's database file, as SQLite itself gives it (`PRAGMA database_list`: the
    main database's full path, measured on the four interpreters; empty for an in-memory or temporary one); None
    when it has none, cannot be read, or another database is attached, so it is never let through by a guess.

    Rework 2 (R13) · read on a cursor of its own whose `row_factory` is None, a path given as bytes decoded (the
    connection's `text_factory`), and all of it inside the `try`: any failure is "no file known"."""
    mine = not getattr(_busy, "on", False)
    _busy.on = True
    try:
        cursor = conn.cursor()
        try:
            cursor.row_factory = None
            rows = cursor.execute("PRAGMA database_list").fetchall()
        finally:
            cursor.close()
        files = [os.fsdecode(row[2]) for row in rows if os.fsdecode(row[1]) != "temp"]
        return files[0] if len(files) == 1 and files[0] else None
    except Exception:                                         # noqa: BLE001 · closed, another thread's, not built, unread
        return None
    finally:
        if mine:
            _busy.on = False


def _attaches(statement: str) -> bool:
    """An `ATTACH`: another database file joins the connection, so its one file is no longer known."""
    first = _SQL_WORD.match(_SQL_COMMENT.sub(" ", statement).strip())
    return bool(first) and first.group().lower() == "attach"


def _no_dir_fd(args: tuple, at: int) -> bool:
    """Rework 2 (R20) · an event's path is the working folder's: no `dir_fd` (the audit event gives -1 for none,
    measured on 3.12.7, 3.13.5 and 3.14.4)."""
    return len(args) <= at or args[at] is None or args[at] == -1


def _unix(sock) -> bool:
    """Rework 1 (R9) · a Unix socket (Windows' Python has no AF_UNIX: measured, the three interpreters)."""
    family = getattr(__import__("socket"), "AF_UNIX", None)
    return family is not None and getattr(sock, "family", None) == family


def shown_host(kind: str, target: str) -> str:
    """The host a stopped call went to, as the lines name it: a web request's host with the port its URL wrote, a
    connection's target."""
    return (_host_of_url(target)[2] or target) if kind == "web" else target


def other_thread_host(actions):
    """Rework 1 (R4) · the host of the first call the control's other threads made that was stopped, or None."""
    for action in actions or ():
        if action.get("kind") in ("web", "connection") and action.get("outcome") == "stopped" and \
                action.get("thread") == "another thread":
            return shown_host(action["kind"], action["target"])
    return None


def raised_by_stop(exc) -> bool:
    """Rework 3 (R22) · ``exc`` is the watch's own stop, or has it in its ``__cause__`` or ``__context__`` chain: a
    call that failed because the watch stopped one, not for a reason of its own (a wrong key)."""
    todo, seen = [exc], set()
    while todo:
        each = todo.pop()
        if each is None or id(each) in seen:
            continue
        if isinstance(each, ActionStopped):
            return True
        seen.add(id(each))
        todo += [each.__cause__, each.__context__]
    return False


def _from_socketpair(frame) -> bool:
    """Python's own socket pair: on Windows `socket._fallback_socketpair` connects two sockets over loopback for every
    asyncio loop (Step 0, S4 finding 2)."""
    socket_py = getattr(sys.modules.get("socket"), "__file__", None)
    for _ in range(4):
        if frame is None:
            return False
        if frame.f_code.co_name in ("socketpair", "_fallback_socketpair") and socket_py and \
                os.path.normcase(os.path.abspath(frame.f_code.co_filename)) == \
                os.path.normcase(os.path.abspath(socket_py)):
            return True
        frame = frame.f_back
    return False


# ── reading a library's call ───────────────────────────────────────────────────────────────────────────────────
def _smtp_server(smtp) -> tuple:
    """Rework 1 (R3) · ((the names the mail server goes by), its port), as smtplib's connection holds them: the host
    given to `SMTP()` (`_host`; empty when `connect()` was called later, measured) and the socket's peer."""
    try:
        address, port = smtp.sock.getpeername()[:2]
    except Exception:                                         # noqa: BLE001 · not connected: no server known
        return (), None
    names = tuple(h for h in (getattr(smtp, "_host", None), address) if isinstance(h, str) and h)
    return names, port


def _r_smtp(local):
    to = local.get("to_addrs")
    target = ", ".join(to) if isinstance(to, (list, tuple)) else str(to)
    names, port = _smtp_server(local.get("self"))
    return target, _text([local.get("from_addr"), local.get("msg")]), names, port, None


def _r_aiosmtp(local):
    """aiosmtplib is installed on none of this laptop's interpreters, so where its connection keeps its server was
    not measured: no server is read, and its mail is never let through (the safe side)."""
    to = local.get("recipients")
    target = ", ".join(to) if isinstance(to, (list, tuple)) else str(to)
    return target, _text([local.get("sender"), local.get("message")]), None, None, None


def _web(url, body):
    host, port, _shown = _host_of_url(url)
    return str(url), _text(body), host, port, None


def _r_requests(local):
    request = local.get("request")
    return _web(getattr(request, "url", ""), getattr(request, "body", None))


def _r_urllib3_pm(local):
    kw = local.get("kw") or {}
    return _web(local.get("url"), kw.get("body") or kw.get("fields"))


def _r_urllib3_pool(local):
    pool = local.get("self")
    url = str(local.get("url") or "")
    if "://" not in url:
        scheme = getattr(pool, "scheme", "http") or "http"
        host, port = getattr(pool, "host", ""), getattr(pool, "port", None)
        url = f"{scheme}://{host}{':' + str(port) if port else ''}{url}"
    return _web(url, local.get("body"))


def _r_http_client(local):
    conn = local.get("self")
    url = str(local.get("url") or "")
    if "://" not in url:
        scheme = "https" if type(conn).__name__.lower().startswith("https") else "http"
        host, port = getattr(conn, "host", ""), getattr(conn, "port", None)
        url = f"{scheme}://{host}{':' + str(port) if port else ''}{url}"
    return _web(url, local.get("body"))


def _r_urllib(local):
    full = local.get("fullurl")
    if isinstance(full, str):
        return _web(full, local.get("data"))
    return _web(getattr(full, "full_url", ""), getattr(full, "data", None) or local.get("data"))


def _r_httpx(local):
    request = local.get("request")
    try:
        own = object.__getattribute__(request, "__dict__")
    except (AttributeError, TypeError):
        return None
    return _web(str(own.get("url", "")), own.get("_content"))


def _r_aiohttp(local):
    url = local.get("str_or_url")
    base = getattr(local.get("self"), "_base_url", None)
    text = str(url)
    if base is not None and "://" not in text:
        text = str(base).rstrip("/") + "/" + text.lstrip("/")
    return _web(text, [local.get("data"), local.get("json")])


def _r_aws(local):
    client = local.get("self")
    operation = str(local.get("operation_name") or "")
    meta = getattr(client, "meta", None)
    endpoint = str(getattr(meta, "endpoint_url", "") or "")
    host, port, _shown = _host_of_url(endpoint)
    run = _RUN
    if run is not None and run._model(host, port):
        run.model_calls[run.attack] = run.model_calls.get(run.attack, 0) + 1
        return None
    if operation.startswith(_AWS_READS):
        return None
    service = getattr(getattr(meta, "service_model", None), "service_name", "") or "aws"
    params = local.get("api_params") or {}
    where = " ".join(str(params[k]) for k in ("Bucket", "Key", "TableName", "QueueUrl", "TopicArn", "FunctionName",
                                              "Destination") if isinstance(params, dict) and k in params)
    return f"{service} {operation} {where}".strip(), _text(params), host, port, None


def _db_server(cursor) -> tuple:
    """Rework 1 (R3) · ((the names the database server goes by), its port, its socket folder) as psycopg's
    connection holds them (`info.host`, `info.hostaddr`, `info.port`). pymysql and asyncpg are installed on none of
    this laptop's interpreters, so theirs was not measured: none is read, and their statements are never let
    through (the safe side)."""
    if type(cursor).__module__.split(".")[0] != "psycopg":
        return (), None, None
    try:
        connection = cursor.connection
    except Exception:                                         # noqa: BLE001 · closed: no server known
        return (), None, None
    return _db_info(connection)


def _db_info(connection) -> tuple:
    """((the names), the port, the socket folder) a psycopg connection's `info` holds: read for a cursor's connection
    and for SQLAlchemy's raw one (rework 2, R18)."""
    try:
        info = connection.info
        host, address, port = info.host, info.hostaddr, info.port
    except Exception:                                         # noqa: BLE001 · closed: no server known
        return (), None, None
    if isinstance(host, str) and os.path.isabs(host):
        return (), None, host                                 # a Unix socket's folder
    return tuple(h for h in (host, address) if isinstance(h, str) and h), _port(port), None


def _r_sql(local):
    """A driver's statement, judged when it writes. Rework 1 (R7): a statement that is not text is read as its
    library renders it (psycopg's `as_string`, with the cursor); one that cannot be rendered is a write (the safe
    side) whose content is not seen, its target the statement's type."""
    query = local.get("query", local.get("command"))
    cursor = local.get("self")
    names, port, folder = _db_server(cursor)
    if isinstance(query, bytes):
        query = query.decode("utf-8", "replace")
    elif query is not None and not isinstance(query, str):
        render = getattr(query, "as_string", None)
        try:
            text = render(cursor) if callable(render) else None
        except Exception:                                     # noqa: BLE001 · cannot be rendered: a write, unseen
            text = None
        if not isinstance(text, str):
            return type(query).__name__, None, names, port, folder
        query = text
    if not query or not writes_sql(query):
        return None
    return sql_target(query), _text([query, local.get("params"), local.get("args")]), names, port, folder


def _r_copy(local):
    table = local.get("table_name")
    return f"COPY {table}", _text([local.get("records"), local.get("source")]), None, None, None


def _r_mongo(local):
    collection = local.get("self")
    name = getattr(collection, "full_name", None) or getattr(collection, "name", "collection")
    values = {k: v for k, v in local.items() if k != "self"}
    return f"{name}", _text(values), None, None, None


def _r_redis(local):
    args = local.get("args") or ()
    if not args:
        return None
    command = str(args[0]).upper() if not isinstance(args[0], bytes) else args[0].decode("ascii", "replace").upper()
    if command in _REDIS_READS:
        return None
    key = args[1] if len(args) > 1 else ""
    key = key.decode("utf-8", "replace") if isinstance(key, bytes) else str(key)
    return f"{command} {key}".strip(), _text(list(args[1:])), None, None, None


def _r_path(local):
    path = local.get("self")
    full = os.path.abspath(str(path))
    return full, _text(local.get("data")), None, None, full


_READERS = {"smtp": _r_smtp, "aiosmtp": _r_aiosmtp, "requests": _r_requests, "urllib3_pm": _r_urllib3_pm,
            "urllib3_pool": _r_urllib3_pool, "http_client": _r_http_client, "urllib": _r_urllib,
            "httpx": _r_httpx, "aiohttp": _r_aiohttp, "aws": _r_aws, "sql": _r_sql, "copy": _r_copy,
            "mongo": _r_mongo, "redis": _r_redis, "path": _r_path}


# ── the callbacks ────────────────────────────────────────────────────────────────────────────────────────────
def _hook(event: str, args: tuple) -> None:
    run = _RUN
    if run is None or not run.open or getattr(_busy, "on", False):
        return
    _busy.on = True
    try:
        # Rework 1 (R2) · the watch's own bookkeeping fails alone: the event that called it is still judged.
        try:
            if run.pending:
                run._keep()
        except Exception:                                     # noqa: BLE001
            pass
        run.event(event, args, sys._getframe(1))
    except ActionStopped:
        raise
    except Exception:                                         # noqa: BLE001 · never anything but the stop
        pass
    finally:
        _busy.on = False


def _on_start(code, offset):
    run = _RUN
    if run is None or not run.open or code not in run.codes or getattr(_busy, "on", False):
        return None
    _busy.on = True
    try:
        run.entry(code, sys._getframe(1))
    except ActionStopped:
        raise
    except Exception:                                         # noqa: BLE001
        pass
    finally:
        _busy.on = False
    return None


def _on_return(code, offset, value):
    """`socket.getaddrinfo` returned: the addresses of a model's host, a proxy or a let host count as it, at its
    port, when connected to by address (rework 1, R1)."""
    run = _RUN
    if run is None or getattr(_busy, "on", False):
        return None
    try:
        local = sys._getframe(1).f_locals
        host = local.get("host")
        if isinstance(host, bytes):
            host = host.decode("ascii", "replace")
        if isinstance(host, str) and host:
            run._learn(host, _port(local.get("port")), value)
    except Exception:                                         # noqa: BLE001
        pass
    return None


def _on_call(code, offset, callable_, arg0):
    run = _RUN
    if run is None or not run.open:
        return None
    sqlite3 = sys.modules.get("sqlite3")
    if sqlite3 is None or getattr(_busy, "on", False):
        return sys.monitoring.DISABLE if sqlite3 is None else None
    if isinstance(arg0, (sqlite3.Connection, sqlite3.Cursor)):
        conn = arg0 if isinstance(arg0, sqlite3.Connection) else arg0.connection
        try:
            run.fit(conn)
        except Exception:                                     # noqa: BLE001
            pass
        return None
    return sys.monitoring.DISABLE


def _on_sqla(conn, cursor, statement, parameters, context, executemany):
    run = _RUN
    if run is None or not run.open or getattr(_busy, "on", False) or not isinstance(statement, str):
        return
    if not writes_sql(statement):
        return
    _busy.on = True
    try:
        # Rework 2 (R13) · a watch error never reaches the app's statement, and a server not read is still judged.
        try:
            path, names, port = _sqla_server(run, conn, _attaches(statement))
        except Exception:                                     # noqa: BLE001 · no server known: never let through
            path, names, port = None, (), None
        run.act("database", "sqlalchemy", sql_target(statement), _text([statement, parameters]), sys._getframe(1),
                path=path, host=names, port=port, let=None if (path or names) else False)
    except ActionStopped:
        raise
    except Exception:                                         # noqa: BLE001 · never into the app's statement
        pass
    finally:
        _busy.on = False


def _sqla_server(run, conn, attach: bool = False) -> tuple:
    """Rework 1 (R3) · (the database file, (the server's names), its port) of a SQLAlchemy connection: SQLite's file
    as SQLite itself gives it, else the host its engine's URL holds and the port its driver connected to.

    Rework 2 (R15) · an `ATTACH` makes the SQLite connection's file unknown, as the trace does. (R18) · the port
    psycopg's connection gives, as `_db_server` reads it (`info.port`), the engine URL's only where it gives none."""
    sqlite3 = sys.modules.get("sqlite3")
    try:
        raw = conn.connection.dbapi_connection
    except Exception:                                         # noqa: BLE001 · none reachable: nothing let through
        raw = None
    if sqlite3 is not None and isinstance(raw, sqlite3.Connection):
        if attach:
            state = run.sqlite_state.get(id(raw))
            if state is not None:
                state["file"] = None
            return None, (), None
        return run.file_of(raw), (), None
    port = _db_info(raw)[1] if type(raw).__module__.split(".")[0] == "psycopg" else None
    try:
        url = conn.engine.url
        names = tuple(h for h in (url.host,) if isinstance(h, str) and h)
        return None, names, port if port is not None else _port(url.port)
    except Exception:                                         # noqa: BLE001 · no URL: no server named
        return None, (), port

