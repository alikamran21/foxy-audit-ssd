"""The Inspector while the program runs: ``FOXY_INSPECT=deep`` (L59).

foxy-extras plans/features-2027/f1-inspector.md, section 6 and Amendment 1 (6.7); the SRS's INS-4 to INS-6, CB-1,
CB-5, CB-6 and NFR-1 to NFR-3. Every rule here was measured at Step 0 on Windows 3.12 and 3.13 and on Linux 3.14
(foxy-extras ``evidence/l59/step0/``).

WHAT IS WATCHED, AND WHEN (A1.7). Each audited call of a client that runs ``deep`` opens a *window*: an object held
in the context variable :data:`WINDOW` while the wrapped function runs, and for a stream while each chunk is made,
never while the consumer holds it. Foxy's own work around it (the checks, the scan, the spool, the sidecar, the
send, the desktop ping) runs with the variable set to none, so Foxy's own I/O is never a finding, even inside an
outer audited function. asyncio tasks and ``asyncio.to_thread`` copy the context and are watched while the call is
open; ``threading.Thread``, a thread pool and ``run_in_executor`` do not copy it and are not watched. A window is
closed when its call ends, so a task that outlives the call reports nothing into it. A finding goes to the
innermost audited function running.

ONE AUDIT HOOK PER PROCESS (INS-5), added by the first client that runs deep and never removed (Python cannot). It
returns at once outside a window, never re-enters itself and never raises into the host: a failure is caught,
counted and shown in the report (NFR-2). Everything it needs is computed when it is installed; Step 0's first probe
deadlocked by calling ``tempfile.gettempdir()`` from inside its hook. On Python 3.12 and later RUN-007 adds one
``sys.monitoring`` callback, on a free tool id that is never the debugger's, coverage's or the profiler's; with
none free, RUN-007 is off for the process and the report says so. Installing never raises into the host and is
never half done (rework 1, Q6): everything that can fail runs before the process is marked installed, and a failure
leaves the Inspector off with one WARNING naming the reason, until a later deep client installs it.

NEVER A DEADLOCK (rework 1, Q9; rework 2, Q12 and Q13). The collector can close a generator, or run a finalizer,
in the middle of any allocation, including one inside the Inspector's own locked section, and that close notes
INT-007 on the same thread. The lock is re-entrant, so that thread never waits on itself, and what a thread notes
while it is inside a locked section is queued and applied as the section ends, so nothing the section is reading
changes under it. An interrupt at the lock, or one a queued note raises, never leaves the thread counted in or the
lock held. A forked child gets new locks: a thread of the parent may have held either at the fork.

CONTENT-BLIND (CB-1, CB-6). The report holds function names, file paths and lines, host names, a program's file
name, an argument's name and an exception type's name; never a prompt, a reply, a URL's path or query, a program's
arguments, an environment variable's value or an exception's message. Only types and shapes are read from a call's
arguments and its reply. Nothing new is spooled, sent, logged at INFO or above, or sent to the desktop, and a
record is byte for byte the record with the Inspector off (CMP-3).

THE ANSWERS FOLLOWED (L78; foxy-extras plans/features-2027/f7-answer-safety.md, section 7 and Amendment 18). When an
audited call of a deep client hands its answer over (``follow``, from the wrappers' four hand-over points), the answer
is fingerprinted (``follow.py``) and held in its conversation. While any answer is held, the same hook compares, in
every thread and outside every window, what the places of R5 announce: a command, code compiled, a database command
sent through SQLAlchemy (a listener of its own), a file or folder, a host, an email's addresses and headers, a setting.
An event the import machinery raises is never compared, nor code that Python's library, an installed package or Foxy
Audit compiles. A match raises RUN-101 to RUN-115 under the function whose answer it was, at the line one walk up the
stack finds (R7); the same walk drops Foxy Audit's own work, in any thread. No answer held: one check, then return.

WHAT GOES INTO THE AI (L84; f7-answer-safety.md, section 13 and Amendments 51 and 52). While an audited function's
window is open, the body of each request it sends to an AI provider's host is read: through `http.client.send`'s event
(3.10+; the one send after the headers, whole when its length is the request's Content-Length, the only thing read
from the header block) and, on 3.12+, through a `sys.monitoring` start event on httpx's, httpx2's and aiohttp's send
(the body already bytes). Never a request's headers. Where no body was read, the prompt the function was given stands in
(a). Each part of the prompt (follow.prompt_parts: instructions first, then the newest message back) is compared with
the texts from outside and the secrets held (follow.Inputs) and with L78's answers: RUN-201 to RUN-203, at the line one
walk finds. Texts from outside are what the readers of READERS return (3.12+, a `sys.monitoring` return event on each,
set when a window opens and its module is loaded; Foxy Audit imports nothing); secrets are the settings whose names
`names.secret_name` reads as a secret's, at install and on `os.putenv`, and on 3.12+ a secrets store's value. In
observe mode the checks block mode runs before the call run after it (W5): RUN-204 with each rule. A wrapper hands
over through `after` (and `after_async`, off the event loop).
"""
from __future__ import annotations

import array
import atexit
import codecs
import collections
import contextvars
import inspect
import ipaddress
import itertools
import json
import logging
import numbers
import os
import site
import sys
import sysconfig
import tempfile
import threading
import time
import types
import weakref

from . import catalogue
from . import follow as _answers
from . import names

log = logging.getLogger("foxy_audit")

#: The window of the audited call running in this context, or None.
WINDOW: contextvars.ContextVar = contextvars.ContextVar("foxy_inspect_window", default=None)

#: The facts the report states for a call that is not a fault (A1.11), and the words of a finding's detail.
NO_TEXT_INPUT = "no text input: the text checks do not apply"
NOT_TEXT_REPLY = "not text: the reply scan does not apply"
THROUGH_PROXY = "a connection through a proxy: the host behind it is not seen"
STILL_OPEN = "still open when the report was made"
CLOSED_EARLY = "closed before its end"
SCAN_FAILED = "the scan failed"
A_PROGRAM = "a program"
UNREADABLE = "unreadable"
DEGRADED = "degraded"
MORE = "more"
#: The details that are words, not a name, a path or a host: the page sets them as prose.
PROSE_DETAILS = frozenset({STILL_OPEN, CLOSED_EARLY, SCAN_FAILED, A_PROGRAM, UNREADABLE, DEGRADED, MORE})

#: The `sys.monitoring` tool ids RUN-007 may take: never 0 (debugger), 1 (coverage), 2 (profiler) or 5 (optimizer).
TOOL_IDS = (3, 4)

#: INS-6 · the AI providers' API hosts, each from the provider's own documentation, read on this date. `*.` at the
#: start names any host under a domain; any other `*` is one label.
PROVIDERS_READ = "2026-11-12"
PROVIDERS = (
    ("openai", "api.openai.com", "https://github.com/openai/openai-python"),
    ("openai", "mtls.api.openai.com", "https://github.com/openai/openai-python"),
    ("anthropic", "api.anthropic.com", "https://platform.claude.com/docs/en/api/getting-started"),
    ("google-gemini", "generativelanguage.googleapis.com", "https://aistudio.google.com/api-reference"),
    ("google-vertex", "aiplatform.googleapis.com", "https://docs.cloud.google.com/vertex-ai/docs/reference/rest"),
    ("google-vertex", "*-aiplatform.googleapis.com", "https://docs.cloud.google.com/vertex-ai/docs/reference/rest"),
    ("azure-openai", "*.openai.azure.com", "https://learn.microsoft.com/en-us/azure/foundry/openai/reference"),
    ("aws-bedrock", "bedrock-runtime.*.amazonaws.com", "https://docs.aws.amazon.com/general/latest/gr/bedrock.html"),
    ("aws-bedrock", "bedrock-runtime-fips.*.amazonaws.com",
     "https://docs.aws.amazon.com/general/latest/gr/bedrock.html"),
    ("mistral", "api.mistral.ai", "https://docs.mistral.ai/api/"),
    ("cohere", "api.cohere.com", "https://docs.cohere.com/reference/chat"),
    ("groq", "api.groq.com", "https://console.groq.com/docs/api-reference"),
    ("together", "api.together.ai", "https://docs.together.ai/docs/openai-api-compatibility"),
    ("together", "us-api.together.ai", "https://docs.together.ai/docs/openai-api-compatibility"),
    ("deepseek", "api.deepseek.com", "https://api-docs.deepseek.com/"),
    ("xai", "api.x.ai", "https://docs.x.ai/docs/api-reference"),
    ("openrouter", "openrouter.ai", "https://openrouter.ai/docs/quickstart"),
    ("alibaba-model-studio", "*.ap-southeast-1.maas.aliyuncs.com",
     "https://www.alibabacloud.com/help/en/model-studio/first-api-call-to-qwen"),
    ("huggingface", "router.huggingface.co", "https://huggingface.co/docs/inference-providers/index"),
    ("perplexity", "api.perplexity.ai", "https://docs.perplexity.ai/api-reference/chat-completions-post"),
    ("fireworks", "api.fireworks.ai", "https://docs.fireworks.ai/getting-started/quickstart"),
)

#: A1.11 · argument names whose value is text but never a prompt: a model, a voice, an id, a setting.
NOT_PROMPT_NAMES = frozenset({
    "model", "model_name", "model_id", "engine", "deployment", "deployment_id", "deployment_name", "voice",
    "language", "lang", "format", "response_format", "output_format", "size", "quality", "style", "user",
    "user_id", "session_id", "request_id", "conversation_id", "thread_id", "id", "name", "role", "stop",
    "api_key", "base_url", "url", "endpoint", "region", "project", "organization", "tool_choice", "mode",
    "policy", "agent", "system_id", "encoding_format", "mime_type", "content_type"})

#: A1.11 · libraries whose values are arrays, tensors or images: not text, known by the module's name alone (the
#: Inspector never imports them).
NOT_TEXT_LIBRARIES = frozenset({"numpy", "torch", "PIL", "tensorflow", "jax"})

_DETAILS_KEPT = 20          # distinct details kept per finding per function; the rest are counted as "more"
_ITEMS_LOOKED_AT = 64       # items of a list or dict read for its shape
_DEPTH = 3                  # how far into nested lists and dicts
_BYTES_LOOKED_AT = 4096     # bytes read to tell text from not

# ── the process's state ─────────────────────────────────────────────────────────────────────────────────────────

_lock = threading.RLock()       # taken only through _LOCKED and _under_lock (Q9)
_holding = threading.local()    # how deep this thread is inside a locked section
_deferred: collections.deque = collections.deque()  # what a thread noted while inside one, applied as it ends
_install_lock = threading.Lock()
_busy = threading.local()       # the hook and the monitoring callback never re-enter themselves
_spawn = threading.local()      # a subprocess.Popen whose low-level start event is still to come
_installed = False
_hooked = False                 # the audit hook, the exit write and the fork reset are each added once, ever
_exit_registered = False
_fork_registered = False
_FOLDER = ""
_TEMP_ROOTS: tuple = ()
_DEVNULL: frozenset = frozenset()
_DECLARED: tuple = ()
#: L85 (D6) · every deep client's settings, kept by install: a process rates its RUN-201 to RUN-204 by their copies of
#: the workspace's policy as refreshed while it runs. A fork keeps its parent's clients, so `_clear` keeps these too.
_DEEP: tuple = ()
_PROXIES: frozenset = frozenset()
_SSL_SOCKETS: tuple = ()
_TUNNEL = None                  # the code of http.client's own tunnel opening (Q15; a class's own too, Q21)
_TOOL_ID = None
_TOOL_STATE = ""
_pid = 0
_started = ""
_hook_errors = 0
_warned = False
_FNS: dict = {}
_OPEN: "weakref.WeakSet" = weakref.WeakSet()
_INFO: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()
# L78 · the answers followed (follow.py): the table, made anew with a new key for each process's first state.
_TABLE = _answers.Table(os.urandom(32))
_CEILING = _answers.CEILING
# L84 · what goes into the AI: the texts from outside and the secrets held (W3, W4, W6), under the same key as _TABLE.
_INPUTS = _answers.Inputs(_TABLE.key)
_INPUTS_CEILING = _answers.CEILING   # 51.1 · <M2>, a table of its own
_SEND_CODES: dict = {}               # W1 · a send's code object: how its request is read
_READ_CODES: dict = {}               # W4 · a reader's code object: how its return is held
_ARMED: dict = {}                    # the module each watched name was found as, once all its entries were armed
_PENDING: set = set()                # Amendment 56, H2 · watched names whose import event was seen, armed when done
_WIKI = None                         # Amendment 52 · wikipedia.summary, read when a module is armed
_sending = threading.local()         # W1 · a connection's request whose headers went and whose body is next
_monotonic = time.monotonic     # R6's clock; a test sets its own
_next_quiet = 0.0               # R6 · the hook looks for quiet conversations at most once a second
_SQLA = False                   # RUN-104's listener is on SQLAlchemy's Engine class
_sqla_lock = threading.Lock()
# R7 · the folders found at install: Foxy Audit's own, Python's library, installed packages; each file's kind, kept.
_FOXY: tuple = ()
_LIBRARY: tuple = ()
_PACKAGES: tuple = ()
_KINDS: dict = {}
_APP, _LIB, _PKG, _OWN = range(4)


class _Locked:
    """The one way into a section that reads or changes the process's state (Q9). The thread takes the lock, then
    counts itself in, and counts itself out before it lets go: a note made while it is counted in is queued, never
    waited for, and the queue is applied when the outermost section starts and ends, while the lock is held. The
    lock is re-entrant, so a note made on this thread before it is counted in never waits either. An exception
    raised at the acquire, or by a queued note as the section starts, leaves the thread outside and the lock free
    (rework 2, Q13): an interrupt there once left every later note on the thread queued for good, or the lock held
    against every other thread."""
    __slots__ = ()

    def __enter__(self) -> None:
        depth = getattr(_holding, "depth", 0)
        _lock.acquire()
        try:
            _holding.depth = depth + 1
            if not depth:
                _drain()
        except BaseException:
            _holding.depth = depth
            _lock.release()
            raise

    def __exit__(self, *exc) -> None:
        try:
            if _holding.depth == 1:
                _drain()
        finally:
            _holding.depth -= 1
            _lock.release()


_LOCKED = _Locked()


def _under_lock(apply, *args) -> None:
    """Apply a change under the lock, or queue it when this thread is already inside a locked section: a collection
    there closed a stream, or ran a finalizer, whose note must neither wait nor change what the section reads."""
    if getattr(_holding, "depth", 0):
        _deferred.append((apply, args))
        return
    with _LOCKED:
        apply(*args)


def _drain() -> None:
    """Apply what was queued. Called holding the lock; a note queued while this runs is applied by this loop."""
    global _hook_errors
    while _deferred:
        try:
            apply, args = _deferred.popleft()
        except IndexError:
            return
        try:
            apply(*args)
        except Exception:                                     # noqa: BLE001 · never into the host
            _hook_errors += 1


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _report_folder() -> str:
    from . import report_folder
    return report_folder()


def _temp_roots(given=None) -> tuple:
    roots = set(given) if given else {tempfile.gettempdir(), *(os.environ.get(k) for k in ("TMPDIR", "TEMP", "TMP"))}
    if not given and os.name != "nt":
        roots.update(("/tmp", "/var/tmp", "/dev/shm"))
    out = set()
    for root in roots:
        if root:
            full = os.path.abspath(root)
            out.add(os.path.normcase(full))
            out.add(os.path.normcase(os.path.realpath(full)))
    return tuple(sorted(out))


def _proxies() -> frozenset:
    """The proxy hosts this machine's environment names, read by the SDK's one URL reader (``spool.read_endpoint``;
    rework 3 · W10: no second parser). ``getproxies`` returns NO_PROXY under ``no``: those are the hosts that skip
    the proxy, never a proxy (rework 1, Q5)."""
    import urllib.request
    from .. import spool
    hosts = set()
    for scheme, url in urllib.request.getproxies().items():
        if scheme == "no":
            continue
        parts, _problem = spool.read_endpoint(url if "://" in url else "http://" + url)
        host = getattr(parts, "host", None)
        if host:
            hosts.add(_norm(host))
    return frozenset(hosts)


def run_001_state(version) -> str:
    """RUN-001 needs `http.client.send`, which Python raises from 3.10 (D6)."""
    major, minor = tuple(version)[:2]
    return "on" if (major, minor) >= (3, 10) else f"off: Python {major}.{minor} raises no http.client event"


def run_007_state(version, tool_id) -> str:
    major, minor = tuple(version)[:2]
    if (major, minor) < (3, 12):
        return f"off: Python {major}.{minor} has no sys.monitoring"
    if tool_id is None:
        return "off: no sys.monitoring tool id was free (another tool holds 3 and 4)"
    return f"on (sys.monitoring tool {tool_id})"


def _partly(version, tool_id, tail: str) -> str:
    major, minor = tuple(version)[:2]
    if (major, minor) < (3, 12):
        return f"partly: Python {major}.{minor} has no sys.monitoring, so {tail}"
    if tool_id is None:
        return f"partly: no sys.monitoring tool id was free (another tool holds 3 and 4), so {tail}"
    return "on"


def run_201_state(version, tool_id) -> str:
    """51.7 · RUN-201 and RUN-202: text from outside needs sys.monitoring and a free tool id."""
    return _partly(version, tool_id, "only another AI's answers and tools' results are followed")


def run_203_state(version, tool_id) -> str:
    """51.7 · RUN-203: a secrets store needs sys.monitoring and a free tool id; settings do not."""
    return _partly(version, tool_id, "settings are followed, not secrets stores")


def _watching() -> dict:
    return {
        "RUN-001": run_001_state(sys.version_info),
        "RUN-002": "on: synchronous clients",
        "RUN-004": "on",
        "RUN-005": "on",
        "RUN-007": _TOOL_STATE or run_007_state(sys.version_info, _TOOL_ID),
        # L78 (7.4, 18.4) · the answers followed while the program runs
        **{fid: "on" for fid in _answers.IDS},
        "RUN-104": "on: through SQLAlchemy" if _SQLA else "on: no SQLAlchemy was loaded",
        # L84 (51.7) · what goes into the AI while the program runs
        "RUN-201": run_201_state(sys.version_info, _TOOL_ID),
        "RUN-202": run_201_state(sys.version_info, _TOOL_ID),
        "RUN-203": run_203_state(sys.version_info, _TOOL_ID),
        "RUN-204": "on: functions in observe mode",
    }


def _clear(folder: str | None = None, temp_roots=None) -> None:
    """Forget every count, as a new process would; the hook stays. Tests name a report folder and a temp folder."""
    _keep(os.path.abspath(folder) if folder else _report_folder(), _temp_roots(temp_roots))


def _keep(folder: str, temp_roots: tuple) -> None:
    """The state a process starts from, with its report folder and temp folders already found: nothing here fails.
    L78 · no answer held, under a new key (R2)."""
    global _FOLDER, _TEMP_ROOTS, _pid, _started, _hook_errors, _warned, _FNS, _OPEN, _TABLE, _next_quiet, _INPUTS
    key = os.urandom(32)
    table = _answers.Table(key)
    inputs = _answers.Inputs(key)       # L84 · one key per process; W3: each setting whose name is a secret's
    # Amendment 56, H5 · another thread may remove a setting while they are read: what was read is held, one error
    # is counted, and install never fails on it.
    read: list = []
    failed = False
    try:
        for name, value in os.environ.items():
            read.append((name, value))
    except Exception:                                         # noqa: BLE001
        failed = True
    for name, value in read:
        if _holds_setting(name, value):
            keys = inputs.secret_keys(value)
            if keys:
                inputs.add_secret(name, keys)
    with _LOCKED:
        _TABLE = table
        _INPUTS = inputs
        _next_quiet = 0.0
        _FNS = {}
        _OPEN = weakref.WeakSet()
        _hook_errors = 1 if failed else 0
        _warned = False
        _pid = os.getpid()
        _started = _now()
        _FOLDER = folder
        _TEMP_ROOTS = temp_roots


def install(cfg) -> bool:
    """Install the Inspector for this process, once (INS-5). Called by FoxyClient for a client that runs deep; True
    once it is installed. Never raises and is never half done (rework 1, Q6): every step that can fail runs before
    anything is kept, and a failure leaves the process as it was, with one WARNING naming the reason and never a
    path (CB-1), so a later deep client tries again. Every deep client's hosts are kept, however many build at once."""
    global _installed, _hooked, _exit_registered, _fork_registered, _DEEP
    global _DEVNULL, _DECLARED, _PROXIES, _SSL_SOCKETS, _TUNNEL, _TOOL_ID, _TOOL_STATE, _FOXY, _LIBRARY, _PACKAGES
    step = "its client's settings could not be read"
    try:
        with _install_lock:
            hosts = tuple(cfg.inspect_hosts)
            deep = _with_deep(cfg)
            if _installed:
                _DECLARED = tuple(dict.fromkeys(_DECLARED + hosts))
                _DEEP = deep
                return True
            step = "the proxy settings could not be read"
            import http.client
            import ssl
            ssl_sockets = (ssl.SSLSocket,)
            tunnel = getattr(getattr(http.client.HTTPConnection, "_tunnel", None), "__code__", None)
            devnull = frozenset({os.path.normcase(os.path.abspath(os.devnull)), os.path.normcase(os.devnull)})
            proxies = _proxies()
            step = "the folders of Python's library and of installed packages could not be found"
            foxy, library, packages = _folders()
            # The process's first state: its report folder, its temp folders. Already set only when a test named
            # its own before the first deep client was built, and then kept.
            step = "the report folder or a temp folder could not be found"
            first = None if _started else (_report_folder(), _temp_roots())
            step = "the audit hook could not be added"
            if not _hooked:
                sys.addaudithook(_hook)
                _hooked = True
            step = "the exit report could not be registered"
            if not _exit_registered:
                # After the dispatcher's flush, which registers when foxy_audit is imported: `atexit` runs LIFO, so
                # the run report is written first (A1.6).
                atexit.register(_at_exit)
                _exit_registered = True
            if not _fork_registered and hasattr(os, "register_at_fork"):
                os.register_at_fork(after_in_child=_after_fork)
                _fork_registered = True
            tool, state = _start_monitoring()           # never fails: a failure is RUN-007 off, and said so
            # Nothing below can fail.
            _SSL_SOCKETS, _TUNNEL, _DEVNULL, _PROXIES = ssl_sockets, tunnel, devnull, proxies
            _FOXY, _LIBRARY, _PACKAGES = foxy, library, packages
            _DECLARED = tuple(dict.fromkeys(_DECLARED + hosts))
            _DEEP = deep
            if first is not None:
                _keep(*first)
            _TOOL_ID, _TOOL_STATE = tool, state
            _installed = True
            _safely(_arm)               # Amendment 56, H2 · each watched module loaded by now, armed from install
            return True
    except Exception as exc:                                  # noqa: BLE001 · never into the host
        log.warning("foxy-audit: the Inspector is off in this process: %s (%s). A client built later with "
                    "inspect='deep' tries again.", step, type(exc).__name__)
        return False


def _mark(cfg) -> tuple:
    """What decides which copy of the workspace's policy a client has: its address, its key, FOXY_ORG_POLICY. Read
    with getattr: install never fails on a client's settings (Q6), whatever object they are."""
    return tuple(getattr(cfg, name, None) for name in ("endpoint", "api_key", "org_policy_enabled"))


def _with_deep(cfg) -> tuple:
    """L85 (D6) · the deep clients' settings with ``cfg``'s, one per :func:`_mark` (the latest kept). Amendment 61, G3a
    · a client built again keeps its place, so the first-built client stays the first."""
    mark = _mark(cfg)
    if any(_mark(c) == mark for c in _DEEP):
        return tuple(cfg if _mark(c) == mark else c for c in _DEEP)
    return _DEEP + (cfg,)


def _copy_of(cfg) -> tuple:
    """L85 (D6) · one deep client's copy of the workspace's policy, as refreshed while the program runs, in the state
    ``catalogue.levels`` takes; where it has none, `foxy inspect`'s reason in the same words."""
    from .. import org_policy
    _, api_key, enabled = _mark(cfg)
    if not enabled:
        return "unknown", "FOXY_ORG_POLICY is off"
    if not api_key:
        return "unknown", "there is no FOXY_API_KEY here"
    entry = org_policy.held(cfg)                                # Amendment 61, G3b · by org_policy's own key
    if not entry:
        return "unknown", "no program here has fetched it yet"
    return catalogue.copy_state(entry)


def _levels() -> tuple[bool, str]:
    """L85 (D6) · (all high, the words) for this process, as of now: FOXY_INSPECT_SERIOUS in its environment, or any
    deep client's copy that says yes. Of several, the most raising state is the one named (``catalogue.COPY_STATES``),
    the first such client's."""
    copies = [_copy_of(cfg) for cfg in _DEEP] or [("unknown", "no program here has fetched it yet")]
    copy = min(copies, key=lambda c: catalogue.COPY_STATES.index(c[0]))
    return catalogue.levels(copy, catalogue.serious_here())


def _after_fork() -> None:
    """A forked child starts from zero, so it never reports its parent's calls (A1.6). Its locks are new, the state
    lock and the install lock (rework 2, Q12): a thread of the parent may have held either at the fork, and no thread
    of the child would ever release it. What the parent queued under the lock is the parent's (Q9)."""
    global _lock, _holding, _install_lock, _sqla_lock
    _lock = threading.RLock()
    _holding = threading.local()
    _install_lock = threading.Lock()
    _sqla_lock = threading.Lock()
    _deferred.clear()
    try:
        _clear(folder=_FOLDER, temp_roots=None)
    except Exception:                                         # noqa: BLE001 · never into the host
        pass


# ── one audited function, one call ─────────────────────────────────────────────────────────────────────────────

class _Fn:
    __slots__ = ("key", "function", "module", "file", "line", "calls", "findings", "facts")

    def __init__(self, key: tuple) -> None:
        self.key = key
        self.module, self.function, self.file, self.line = key
        self.calls = 0
        self.findings: dict = {}
        self.facts: dict = {}


class _Window:
    __slots__ = ("fn", "open", "seen", "own", "swallowed", "read")

    def __init__(self, fn: _Fn, own) -> None:
        self.fn, self.own = fn, own
        self.open = True
        self.seen: set = set()
        self.swallowed = None
        self.read = False           # L84 · W1 (b2) read a request's body in this window


class _Call:
    """One audited call of a client that runs deep: its window, and what the wrappers tell the Inspector."""
    __slots__ = ("fn", "window", "started", "__weakref__")

    def __init__(self, fn: _Fn, own) -> None:
        self.fn = fn
        self.window = _Window(fn, own)
        self.started = False        # Amendment 56, H9 · a plain function's stream took its first step

    def step(self) -> None:
        """H9 · the stream a plain function returned takes its first step: its own close runs `after` from now."""
        self.started = True

    def scan_failed(self) -> None:
        _safely(_note, self.window, "INT-002", SCAN_FAILED)

    def reply(self, value, rules, scan_on: bool) -> None:
        """INT-002 from the scan's own coverage, only where the reply may hold text (A1.11)."""
        _safely(_reply, self.window, value, rules, scan_on)

    def cut(self) -> None:
        _safely(_note, self.window, "INT-007", CLOSED_EARLY)


def _safely(fn, *args):
    """Every call the SDK's wrappers make into the Inspector: never into the host (NFR-2), counted instead."""
    try:
        return fn(*args)
    except Exception:                                         # noqa: BLE001
        _count_error()
        return None


def _reply(window, value, rules, scan_on: bool) -> None:
    if not scan_on:
        return
    if not may_hold_text(value):
        _fact(window, NOT_TEXT_REPLY)
        return
    rules = set(rules or ())
    if "response_scan.unreadable" in rules:
        _note(window, "INT-002", UNREADABLE)
    elif "response_scan.degraded" in rules:
        _note(window, "INT-002", DEGRADED)


def _info(fn) -> tuple:
    """(key, own code) for the function a decorator wraps, read once per function."""
    try:
        return _INFO[fn]
    except (KeyError, TypeError):
        pass
    try:
        inner = inspect.unwrap(fn)
    except Exception:                                         # noqa: BLE001
        inner = fn
    code = getattr(inner, "__code__", None)
    key = (getattr(inner, "__module__", None) or "?", getattr(inner, "__qualname__", None) or repr(inner),
           code.co_filename if code else "?", code.co_firstlineno if code else 0)
    try:
        _INFO[fn] = (key, code)
    except TypeError:
        pass
    return key, code


def begin(fn, args: tuple, kwargs: dict, prompt_found: bool):
    """A call of an audited function starts; INT-001 is decided here from the one prompt search (A1.3). None, and
    the call goes unwatched, if the Inspector itself fails."""
    return _safely(_begin, fn, args, kwargs, prompt_found)


def _begin(fn, args: tuple, kwargs: dict, prompt_found: bool) -> _Call:
    key, code = _info(fn)
    with _LOCKED:
        rec = _FNS.get(key)
        if rec is None:
            rec = _FNS[key] = _Fn(key)
        rec.calls += 1
    call = _Call(rec, code)
    _safely(_arm)                    # L84 · W1 and W4: the modules loaded by now (H2: a failure never unwatches)
    _under_lock(_forget_texts, _monotonic())
    if not prompt_found:
        names = text_argument_names(args, kwargs)
        if names:
            for name in names[:8]:
                _note(call.window, "INT-001", name)
        else:
            _fact(call.window, NO_TEXT_INPUT)
    return call


def stream_open(call: _Call) -> None:
    _safely(_under_lock, _open_add, call)


def _open_add(call: _Call) -> None:
    _OPEN.add(call)


def _open_discard(call: _Call) -> None:
    _OPEN.discard(call)


def unstarted(stream, call: _Call, check=None) -> None:
    """A plain ``def`` returned this stream: the function has run and the call is counted, so a stream dropped before
    its first step leaves no record, which is INT-007's case (rework 1, Q8). It is open from now, and if it is
    collected before its end it is closed early. Not at exit: a stream still held then is still open. Amendment 56,
    H9: ``check`` is `after`'s arguments, run when it is collected before its first step."""
    _safely(_watch_unstarted, stream, call, check)


def _watch_unstarted(stream, call: _Call, check) -> None:
    _under_lock(_open_add, call)
    weakref.finalize(stream, _dropped, call, check).atexit = False


def _dropped(call: _Call, check=None) -> None:
    """The stream was collected: nothing, if it ended; else closed before its end. The collector runs this on
    whatever thread it is on, maybe inside another call's program start, so it never touches that thread's pending
    start (rework 2, Q16). Amendment 56, H9: a stream collected before its first step runs `after` first (the function
    returned); one that started runs it in its own close, which the collector runs after this."""
    if call.window.open:
        if check is not None and not call.started:
            prompt, policy_tag, observe, classifier, line = check
            after(call, prompt, policy_tag, observe, classifier, True, line)
        call.cut()
        _safely(_close, call, False)


def finish(call: _Call, returned: bool) -> None:
    """The call ends: its window closes, and RUN-007 counts only if the function returned normally."""
    _safely(_finish, call, returned)


def _finish(call: _Call, returned: bool) -> None:
    """A wrapper's own finish, on its own thread: a start its call left pending is not carried into the next."""
    _spawn.pending = False
    _close(call, returned)


def _close(call: _Call, returned: bool) -> None:
    window = call.window
    window.open = False
    _under_lock(_open_discard, call)
    if returned and window.swallowed is not None:
        _note(window, "RUN-007", window.swallowed)


def _note(window: _Window, fid: str, what: str) -> None:
    if (fid, what) in window.seen:
        return
    window.seen.add((fid, what))
    _under_lock(_tally, window.fn, fid, what)


def _tally(rec_fn: _Fn, fid: str, what: str) -> None:
    rec = rec_fn.findings.setdefault(fid, {"count": 0, "details": {}})
    rec["count"] += 1
    details = rec["details"]
    if what not in details and len(details) >= _DETAILS_KEPT:
        what = MORE
    details[what] = details.get(what, 0) + 1


def _fact(window: _Window, fact: str) -> None:
    if ("fact", fact) in window.seen:
        return
    window.seen.add(("fact", fact))
    _under_lock(_tally_fact, window.fn, fact)


def _tally_fact(rec_fn: _Fn, fact: str) -> None:
    rec_fn.facts[fact] = rec_fn.facts.get(fact, 0) + 1


# ── the shapes of arguments and replies (A1.11): types, lengths and UTF-8 only, never a value ───────────────────

def _bytes_text(value) -> bool:
    head = bytes(memoryview(value)[:_BYTES_LOOKED_AT])
    if not head or b"\x00" in head:
        return False
    try:
        codecs.getincrementaldecoder("utf-8")().decode(head, final=False)
    except UnicodeDecodeError:
        return False
    return True


def _not_text_type(value) -> bool:
    if value is None or isinstance(value, (numbers.Number, array.array)):
        return True
    return (type(value).__module__ or "").split(".", 1)[0] in NOT_TEXT_LIBRARIES


def may_hold_text(value, _depth: int = 0) -> bool:
    """May this reply hold text? A number, an array, a tensor, an image, or bytes that are not UTF-8 text do not; an
    object the Inspector does not know may."""
    if isinstance(value, str):
        return True
    if isinstance(value, (bytes, bytearray, memoryview)):
        return _bytes_text(value)
    if _not_text_type(value):
        return False
    if isinstance(value, dict):
        items = value.values()
    elif isinstance(value, (list, tuple, set, frozenset)):
        items = value
    else:
        return True
    # The first items only, never a copy of the container (rework 1, Q10).
    return _depth >= _DEPTH or any(may_hold_text(v, _depth + 1)
                                   for v in itertools.islice(items, _ITEMS_LOOKED_AT))


def _arg_text(value, depth: int = 0) -> bool:
    if isinstance(value, str):
        return bool(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return _bytes_text(value)
    if isinstance(value, dict):
        items = value.values()
    elif isinstance(value, (list, tuple)):
        items = value
    else:
        return False            # a number, an array, an object: not text in a call's arguments
    return depth < _DEPTH and any(_arg_text(v, depth + 1) for v in itertools.islice(items, _ITEMS_LOOKED_AT))


def text_argument_names(args: tuple, kwargs: dict) -> list:
    """The arguments that hold text (a string, or messages in a list or dict), by name or position; never a value."""
    names = [f"argument {i + 1}" for i, a in enumerate(args) if _arg_text(a)]
    names += sorted(k for k, v in kwargs.items() if k not in NOT_PROMPT_NAMES and _arg_text(v))
    return names


# ── hosts (INS-6) ──────────────────────────────────────────────────────────────────────────────────────────────

def _norm(host) -> str:
    if isinstance(host, (bytes, bytearray)):
        host = bytes(host).decode("ascii", "ignore")
    if not isinstance(host, str):
        return ""
    return host.strip().strip("[]").rstrip(".").lower()


def _is_loopback(name: str) -> bool:
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(name.split("%", 1)[0])
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified


def _label(label: str, pattern: str) -> bool:
    if pattern.startswith("*"):
        return label.endswith(pattern[1:]) and len(label) > len(pattern) - 1
    return label == pattern


def _match(name: str, pattern: str) -> bool:
    """Linear, label by label, and no regular expression (`test_regex_bound`): `*.` at the start is any host under
    the domain; a `*` in a label is one or more characters of that one label."""
    if pattern.startswith("*."):
        return name.endswith(pattern[1:]) and len(name) > len(pattern) - 1
    if "*" not in pattern:
        return name == pattern
    names, patterns = name.split("."), pattern.split(".")
    return len(names) == len(patterns) and all(_label(n, p) for n, p in zip(names, patterns))


def classify(host) -> str:
    """`provider:<name>`, `declared`, `loopback`, `proxy` or `other`."""
    name = _norm(host)
    if _is_loopback(name):
        return "loopback"
    for provider, pattern, _ in PROVIDERS:
        if _match(name, pattern):
            return "provider:" + provider
    if any(_match(name, pattern) for pattern in _DECLARED):
        return "declared"
    if name in _PROXIES:
        return "proxy"
    return "other"


# ── the hook (INS-5) ───────────────────────────────────────────────────────────────────────────────────────────

def _hook(event: str, args: tuple) -> None:
    if event == "import":                                     # Amendment 56, H2 · a watched module is being imported
        if args and args[0] in _BY_MODULE:
            _PENDING.add(args[0])
    elif _PENDING:                                            # the first event after its import finished arms it
        _safely(_arm_pending)
    if _TABLE.held:                                           # L78 · an answer is held: compare (R5)
        _follow_event(event, args)
    if event in _SETTINGS:                                    # L84 · W3: a setting set or unset, anywhere
        _on_setting(event, args)
    window = WINDOW.get()
    if window is None or not window.open:
        return
    handler = _HANDLERS.get(event)
    if handler is None or getattr(_busy, "on", False):
        return
    _busy.on = True
    try:
        handler(window, args)
    except Exception:                                         # noqa: BLE001 · NFR-2: never into the host
        _count_error()
    finally:
        _busy.on = False


def _count_error() -> None:
    _under_lock(_add_error)


def _add_error() -> None:
    global _hook_errors
    _hook_errors += 1


def _host_seen(window: _Window, host) -> None:
    name = _norm(host)
    if not name:
        return
    kind = classify(name)
    if kind == "other":
        _note(window, "RUN-002", name)
    elif kind == "proxy":
        _fact(window, THROUGH_PROXY)


def _on_lookup(window, args) -> None:
    _host_seen(window, args[0])


def _on_connect(window, args) -> None:
    _host_seen(window, args[1])


def _on_send(window, args) -> None:
    """RUN-001 and RUN-002 from `http.client.send` (3.10+): the connection's host, and whether its socket is TLS.
    L84, W1 (Amendment 56, H10): the data the event carries is read only for a request to an AI provider's host: its
    body, and of its headers the one number, Content-Length; never another header. The sends a tunnel's own code
    makes (the CONNECT; on 3.10 and 3.11
    http.client also sends each header and the blank line on its own) go to the proxy in plain text before TLS
    starts: not plain HTTP (rework 1, Q4). Only those are skipped (rework 2, Q15): a request sent through the tunnel
    on a socket that never becomes TLS is plain HTTP, and so is a plain http:// request through a proxy. The check
    is the condition's last, so a TLS or loopback send never walks the stack (rework 3, Q21)."""
    conn = args[0]
    host = getattr(conn, "host", None)
    _host_seen(window, host)
    sock = getattr(conn, "sock", None)
    name = _norm(host)
    if sock is not None and name and not _is_tls(sock) and not _is_loopback(name) and not _from_tunnel(conn):
        _note(window, "RUN-001", name)
    _w1_send(window, conn, args[1])


#: L84 · W1 (51.3, Amendment 52): a send that starts with a request line is a request's headers. The one number read
#: from them is Content-Length (its name in any case, digits only); no header text is compared or held. Read with byte
#: splits, not a pattern (test_regex_bound applies every pattern of the SDK to text).
_HEADERS_READ = 65536


def _request_line(head: bytes) -> bool:
    """A request line: a method of capital letters, a target and HTTP/ (``POST /v1/chat/completions HTTP/1.1``)."""
    parts = head[:8300].split(b"\r\n", 1)[0].split(b" ")
    return len(parts) == 3 and parts[0].isalpha() and parts[0].isupper() and parts[2].startswith(b"HTTP/")


def _content_length(head: bytes):
    """The request's Content-Length, digits only, or None (chunked, or not given)."""
    for line in head[:_HEADERS_READ].split(b"\r\n\r\n", 1)[0].split(b"\r\n")[1:]:
        name, colon, value = line.partition(b":")
        if colon and name.strip().lower() == b"content-length":
            value = value.strip()
            return int(value) if value.isdigit() and len(value) <= 12 else None
    return None


def _w1_send(window, conn, data) -> None:
    """The body of a request to an AI provider's host: the connection's one send after its headers, read when its
    length is the request's Content-Length; one with no Content-Length (chunked), or in more than one piece, is counted
    unread. The state is the connection's, dropped at its next send."""
    if not isinstance(data, (bytes, bytearray)):
        return
    if _request_line(bytes(data[:8300])):
        if bytes(data[:8]) == b"CONNECT ":
            # Amendment 56, H6 · a tunnel's CONNECT is no request: on 3.10 and 3.11 its headers and blank line go
            # on their own after it, and none of them is a body
            _sending.request = None
            return
        host = getattr(conn, "_tunnel_host", None) or getattr(conn, "host", None)
        if _provider(host):
            _sending.request = (conn, _content_length(bytes(data[:_HEADERS_READ])))
        else:
            _sending.request = None
        return
    pending = getattr(_sending, "request", None)
    _sending.request = None
    if pending is None or pending[0] is not conn:
        return
    if pending[1] is None or pending[1] != len(data):
        _count_input("prompts_unread")
        return
    _read_body(window, bytes(data), sys._getframe(3))         # 0 here, 1 _on_send, 2 _hook, 3 the send


def _from_tunnel(conn) -> bool:
    """Was this send made by a tunnel's own code? Known by the code on the stack (the hook's callers: `_hook`, then
    `send`, then `_tunnel`, a few more for a `send` a subclass wraps or an override that calls `super()._tunnel()`):
    http.client's own `_tunnel`, or the `_tunnel` the connection's own class resolves to (rework 3, Q21). So a
    library's override is known on any Python: urllib3 2.x carries its own on older ones (2.8.0: before 3.11.16, and
    3.12 before 3.12.14). Never by the connection's class: urllib3's HTTPSConnection is not a subclass of
    http.client's."""
    own = _own_tunnel(conn)
    frame = sys._getframe(1)
    for _ in range(8):
        if frame is None:
            return False
        code = frame.f_code
        if code is _TUNNEL or code is own:
            return True
        frame = frame.f_back
    return False


def _own_tunnel(conn):
    """The code of the `_tunnel` the connection's class resolves to, or None. Never raises: a `_tunnel` that cannot
    be read is not looked for, and nor is one that is not a plain function (asked by its exact type, which runs no
    code of the object's own)."""
    try:
        fn = type(conn)._tunnel
    except Exception:                                         # noqa: BLE001 · a class's lookup, never into the host
        return None
    return fn.__code__ if type(fn) is types.FunctionType else None


def _is_tls(sock) -> bool:
    """An `ssl.SSLSocket`, or urllib3's TLS inside TLS through an https proxy, known by its type's name so that only
    `spool` imports urllib3 (rework 3 · W10)."""
    if isinstance(sock, _SSL_SOCKETS):
        return True
    kind = type(sock)
    return kind.__name__ == "SSLTransport" and (kind.__module__ or "").startswith("urllib3.")


def _outside(path) -> str | None:
    """The full path, when it is outside every temp folder; else None. `__pycache__` and the null device are not
    files a program writes (Step 0, item 2)."""
    if isinstance(path, int):
        return None
    try:
        text = os.fsdecode(os.fspath(path))
    except TypeError:
        return None
    if text == os.devnull:
        return None
    full = os.path.abspath(text)
    norm = os.path.normcase(full)
    if norm in _DEVNULL or _under_temp(norm):
        return None
    parts = norm.replace("\\", "/").split("/")
    if "__pycache__" in parts[:-1] and ".pyc" in parts[-1]:
        return None
    real = os.path.normcase(os.path.realpath(full))
    if real != norm and _under_temp(real):
        return None
    return full


def _under_temp(norm: str) -> bool:
    return any(norm == root or norm.startswith(root.rstrip(os.sep) + os.sep) for root in _TEMP_ROOTS)


_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC


def _on_open(window, args) -> None:
    path, mode, flags = args[0], args[1], args[2]
    writes = any(c in mode for c in "wax+") if isinstance(mode, str) else bool((flags or 0) & _WRITE_FLAGS)
    if writes:
        where = _outside(path)
        if where:
            _note(window, "RUN-004", where)


def _on_move(window, args) -> None:
    where = _outside(args[1])
    if where:
        _note(window, "RUN-004", where)


def _text(value) -> str | None:
    try:
        return os.fsdecode(os.fspath(value))
    except TypeError:
        return None


def _has_scheme(text: str) -> bool:
    """`https:`, `mailto:`, `ms-settings:`: two or more letters, digits, `+`, `-` or `.` before the first colon,
    starting with a letter. One letter is a Windows drive.

    Not the SDK's URL reader, and not a second one in W10's sense (rework 2, Q20): it is a display rule that only
    ever turns a name into "a program", and it reads no host, port or path. URLs the SDK acts on are read by
    `spool.read_endpoint` alone."""
    head, colon, _ = text.partition(":")
    return bool(colon) and len(head) > 1 and head[0].isascii() and head[0].isalpha() and all(
        c.isascii() and (c.isalnum() or c in "+-.") for c in head)


def _program(value, argv=None) -> str:
    """RUN-005's detail (rework 1, Q3): the file name of a program or a document, only where the value can be nothing
    else; "a program" where it may carry arguments or a URL. That is: no value; a target with a scheme (a URL); an
    executable equal to a one-item argument list (POSIX's ``Popen("tool --key=...")`` gives the whole string as both);
    and a value with whitespace that is not an existing file. Otherwise the base name."""
    text = _text(value)
    if not text or _has_scheme(text):
        return A_PROGRAM
    if isinstance(argv, (list, tuple)) and len(argv) == 1 and _text(argv[0]) == text:
        return A_PROGRAM
    if any(c.isspace() for c in text) and not os.path.isfile(text):
        return A_PROGRAM
    return os.path.basename(text) or A_PROGRAM


def _on_popen(window, args) -> None:
    """A program's file name only where the event gives it apart from its arguments: on POSIX `subprocess` sets the
    event's executable to `executable=` or the list's first item. On Windows the event carries one command line and
    no executable unless one was given, so the program is "a program"."""
    executable, argv = args[0], args[1]
    _spawn.pending = True
    _note(window, "RUN-005", _program(executable, argv))


def _low_level(index):
    """The start event below `subprocess.Popen` (Windows' process start, `posix_spawn`, `fork_exec`): counted only
    when no `subprocess.Popen` on this thread raised it."""
    def handler(window, args) -> None:
        if getattr(_spawn, "pending", False):
            _spawn.pending = False
            return
        _note(window, "RUN-005", _program(args[index]) if index is not None and len(args) > index else A_PROGRAM)
    return handler


def _on_system(window, args) -> None:
    _note(window, "RUN-005", A_PROGRAM)


def _named(index):
    def handler(window, args) -> None:
        _note(window, "RUN-005", _program(args[index]) if len(args) > index else A_PROGRAM)
    return handler


_HANDLERS = {
    "socket.getaddrinfo": _on_lookup,
    "http.client.connect": _on_connect,
    "http.client.send": _on_send,
    "open": _on_open,
    "os.rename": _on_move,
    "shutil.copyfile": _on_move,
    "subprocess.Popen": _on_popen,
    "os.system": _on_system,
    "os.exec": _named(0),
    "os.spawn": _named(1),
    "os.startfile": _named(0),
    "os.posix_spawn": _low_level(0),
    "_winapi.CreateProcess": _low_level(0),
    "_posixsubprocess.fork_exec": _low_level(None),
}


# ── L78 · the answers followed (f7-answer-safety.md, 7.3 and 18.5) ───────────────────────────────────────────────

def _folders() -> tuple:
    """(Foxy Audit's own, Python's library, installed packages): each a tuple of normalised folders, the full path
    and the real one (R7). Found at install, so the walk calls nothing that can fail or wait."""
    def norm(paths) -> tuple:
        out = set()
        for path in paths:
            if path:
                full = os.path.abspath(path)
                out.add(os.path.normcase(full).rstrip("\\/"))
                out.add(os.path.normcase(os.path.realpath(full)).rstrip("\\/"))
        return tuple(sorted(out))
    paths = sysconfig.get_paths()
    library = [paths.get("stdlib"), paths.get("platstdlib"), os.path.dirname(os.__file__)]
    packages = [paths.get("purelib"), paths.get("platlib")]
    try:
        packages += list(site.getsitepackages())
    except Exception:                                         # noqa: BLE001 · an old virtualenv's site lacks it
        pass
    try:
        packages.append(site.getusersitepackages())
    except Exception:                                         # noqa: BLE001
        pass
    packages += [p for p in sys.path if p and os.path.basename(os.path.normpath(p)) in ("site-packages",
                                                                                          "dist-packages")]
    # L84, W0 (#807): a launcher an installer wrote into the interpreter's scripts folder is an installed package's:
    # the default scheme's, every scheme's the interpreter names (Amendment 54, G10: Debian's `/usr/bin`, where `apt`
    # writes launchers, is no default scheme's), each read on its own, and the user scheme's (full and real paths, as
    # every folder here).
    packages.append(paths.get("scripts"))
    try:
        schemes = tuple(sysconfig.get_scheme_names())
    except Exception:                                         # noqa: BLE001
        schemes = ()
    for scheme in schemes:
        try:
            packages.append(sysconfig.get_path("scripts", scheme))
        except Exception:                                     # noqa: BLE001 · a scheme this interpreter cannot expand
            pass
    try:
        preferred = getattr(sysconfig, "get_preferred_scheme", None)
        user = preferred("user") if preferred else ("nt_user" if os.name == "nt" else "posix_user")
        packages.append(sysconfig.get_path("scripts", user))
    except Exception:                                         # noqa: BLE001 · no user scheme here
        pass
    own = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return norm([own]), norm(library), norm(packages)


def _under(path: str, roots: tuple) -> bool:
    return any(path == root or path.startswith(root + os.sep) for root in roots)


def _sort(filename: str) -> int:
    if filename.startswith("<"):
        return _LIB if filename.startswith("<frozen") else _APP
    full = os.path.normcase(os.path.abspath(filename))
    real = os.path.normcase(os.path.realpath(full))
    # Foxy Audit first, wherever it is installed.
    if _under(full, _FOXY) or _under(real, _FOXY):
        return _OWN
    # L84, W0b (D): the deepest root that holds the file decides between packages and the library, so a package root
    # that holds the library (Windows outside a venv: site.getsitepackages() names the installation's root) leaves the
    # library's files the library's, and site-packages inside the library stays a package's; equal depth, a package's.
    package = max(_deepest(full, _PACKAGES), _deepest(real, _PACKAGES))
    library = max(_deepest(full, _LIBRARY), _deepest(real, _LIBRARY))
    if package < 0 and library < 0:
        return _APP
    return _PKG if package >= library else _LIB


def _deepest(path: str, roots: tuple) -> int:
    """The length of the longest root that holds ``path``, or -1."""
    return max((len(root) for root in roots if path == root or path.startswith(root + os.sep)), default=-1)


def _kind(filename: str) -> int:
    kinds = _KINDS
    kind = kinds.get(filename)
    if kind is None:
        kind = kinds[filename] = _sort(filename)
    return kind


def _line(frame, first: bool = False) -> str:
    """``<full path>:<line>``: the line the frame is on, or (``first``) its function's first line (L79, K3)."""
    code = frame.f_code
    name = code.co_filename
    line = code.co_firstlineno if first else frame.f_lineno or 0
    return f"{name if name.startswith('<') else os.path.abspath(name)}:{line}"


def _walk(frame):
    """R7 (1) on one chain: the first frame that is neither Python's library nor a package; None when it is Foxy
    Audit's (its own work, dropped, R8). (False, None) when the chain has none."""
    while frame is not None:
        kind = _kind(frame.f_code.co_filename)
        if kind == _APP:
            return True, _line(frame)
        if kind == _OWN:
            return True, None
        frame = frame.f_back
    return False, None


def _arrival(frame):
    """R7 · the detail of a match, ``<full path>:<line>``, from one walk up the stack; None for Foxy Audit's own work.
    When no step takes a frame, a line of Python's library (Amendment 19, W5): the function the thread was started to
    run, named by its first line, so every event under one library call names one line (Amendment 20, X1; L79, K3);
    else the frame that raised the event."""
    raised = frame
    found, detail = _walk(frame)
    if found:
        return detail
    greenlet = sys.modules.get("greenlet")                    # (2) never imported: an async engine's child greenlet
    if greenlet is not None:
        try:
            parent = greenlet.getcurrent().parent
            start = getattr(parent, "gr_frame", None) if parent is not None else None
        except Exception:                                     # noqa: BLE001
            start = None
        found, detail = _walk(start)
        if found:
            return detail
    while frame is not None:                                  # (3) an app installed as a package
        if _kind(frame.f_code.co_filename) != _LIB:
            return _line(frame)
        frame = frame.f_back
    below, frame = None, raised                               # (4) a thread of Python's own code
    while frame is not None:
        if _starts_a_thread(frame.f_code.co_filename):
            return _line(below, first=True) if below is not None else _line(raised)
        below, frame = frame, frame.f_back
    return _line(raised)


def _starts_a_thread(filename: str) -> bool:
    """R7 (4) · a frame of Python's own thread start: `threading.py` or `concurrent/futures/thread.py`, in the
    library. The frame just below it is the function the thread was started to run."""
    return _kind(filename) == _LIB and filename.replace("\\", "/").endswith(
        ("/threading.py", "/concurrent/futures/thread.py"))


def _importing(filename: str) -> bool:
    """R5 · a frame of the import machinery's own."""
    if filename.startswith("<frozen importlib"):
        return True
    return filename.replace("\\", "/").endswith(("importlib/_bootstrap.py", "importlib/_bootstrap_external.py"))


def _follow_event(event: str, args: tuple) -> None:
    """An event while an answer is held (R5): its place's texts, compared; a match raised (R7). Never raises. The frame
    that raised the event is taken only once this thread is marked busy: ``sys._getframe`` raises an event of its own
    (3.11+), which then returns here at once."""
    global _next_quiet
    place = _answers.PLACES.get(event)
    if place is None or getattr(_busy, "on", False):
        return
    _busy.on = True
    try:
        try:
            frame = sys._getframe(2)                          # 0 this function, 1 the hook, 2 what raised the event
        except ValueError:                                    # raised from C, with no frame of Python's
            return
        now = _monotonic()
        if now >= _next_quiet:
            _next_quiet = now + 1.0
            _under_lock(_forget_quiet, now)
        name = frame.f_code.co_filename
        if _importing(name):
            return
        fid, texts_of = place
        if fid == "RUN-102" and _kind(name) != _APP:          # compiled by the library, a package or Foxy Audit
            return
        texts = texts_of(args)
        if texts:
            table = _TABLE
            found: set = set()
            for text in texts:
                found |= table.match(text)
            if found:
                _raise(fid, found, frame)
    except Exception:                                         # noqa: BLE001 · NFR-2: never into the host
        _count_error()
    finally:
        _busy.on = False


def _raise(fid: str, found: set, frame) -> None:
    detail = _arrival(frame)
    if detail is None:
        return
    for answer in found:
        _under_lock(_count_once, answer, fid, detail)


def _count_once(answer, fid: str, detail: str) -> None:
    """R7 · each (id, detail) counted once per answer, under the function whose answer it was."""
    if (fid, detail) in answer.seen:
        return
    answer.seen.add((fid, detail))
    _tally(answer.fn, fid, detail)


def _forget_quiet(now: float) -> None:
    _TABLE.forget_quiet(now)


def _close_table() -> None:
    _TABLE.close()


def _on_statement(conn, cursor, statement, parameters, context, executemany) -> None:
    """RUN-104 · SQLAlchemy's ``before_cursor_execute``: the statement, never its parameters. Returns nothing and
    never raises."""
    if not _TABLE.held or getattr(_busy, "on", False):
        return
    _busy.on = True
    try:
        if isinstance(statement, str):
            found = _TABLE.match(statement)
            if found:
                _raise("RUN-104", found, sys._getframe(1))
    except Exception:                                         # noqa: BLE001
        _count_error()
    finally:
        _busy.on = False


def _add_sqlalchemy() -> None:
    """RUN-104's listener, on SQLAlchemy's Engine class, once, and only when the app has loaded SQLAlchemy's engine:
    Foxy Audit imports nothing."""
    global _SQLA
    if _SQLA:
        return
    engine = sys.modules.get("sqlalchemy.engine")
    event = sys.modules.get("sqlalchemy.event")
    if engine is None or event is None or not hasattr(engine, "Engine"):
        return
    with _sqla_lock:
        if not _SQLA:
            event.listen(engine.Engine, "before_cursor_execute", _on_statement)
            _SQLA = True


def follow(call, value, session=None, stream: bool = False) -> None:
    """R1 · an audited call of a deep client handed ``value`` to its caller (a stream: ran to its end): follow it.
    ``session`` is the ``session_id`` as the record carries it (R6). Foxy Audit's own work: never raises (NFR-2)."""
    _safely(_follow, call, value, session, stream)


def _follow(call, value, session, stream: bool) -> None:
    texts, cut = _answers.answer_texts(value, stream)
    table, ceiling = _TABLE, _CEILING
    grams, whole, over = table.fingerprints(texts, ceiling)    # L80 rework 1, R1: no text gives no fingerprint
    if not grams and not whole:     # L79, K1 (a): an answer that gives no fingerprint is neither held nor counted
        if isinstance(session, str):    # L80, M1: but it keeps its conversation's clock; a call without one, nothing
            _under_lock(table.spoke, session, _monotonic())
        return
    conversation = session if isinstance(session, str) else object()
    _under_lock(table.add, call.fn, conversation, (grams, whole), cut or over, _monotonic(), ceiling)
    _safely(_add_sqlalchemy)        # Amendment 19, W3: after the answer is held, so a failure there never drops it


# ── RUN-007: sys.monitoring (3.12+) ────────────────────────────────────────────────────────────────────────────

def _start_monitoring() -> tuple:
    """(tool id or None, RUN-007's state). Never raises (Q6): a start that fails gives its tool id back, and RUN-007
    is off for the process, with the reason."""
    monitoring = getattr(sys, "monitoring", None)
    if monitoring is None:
        return None, run_007_state(sys.version_info, None)
    for tool in TOOL_IDS:
        try:
            if monitoring.get_tool(tool) is not None:
                continue
            monitoring.use_tool_id(tool, "foxy-audit inspector")
        except ValueError:
            continue
        except Exception as exc:                              # noqa: BLE001
            return None, f"off: sys.monitoring could not be started ({type(exc).__name__})"
        try:
            monitoring.register_callback(tool, monitoring.events.EXCEPTION_HANDLED, _on_handled)
            # Process-wide: EXCEPTION_HANDLED cannot be a per-function event (Step 0). The callback returns at once
            # unless the handler is the audited function's own code, inside its window.
            monitoring.set_events(tool, monitoring.get_events(tool) | monitoring.events.EXCEPTION_HANDLED)
            # L84 · W1's sends and W4's readers: callbacks only; each code object's own event is set by `_arm`.
            monitoring.register_callback(tool, monitoring.events.PY_START, _on_start)
            monitoring.register_callback(tool, monitoring.events.PY_RETURN, _on_return)
        except Exception as exc:                              # noqa: BLE001
            try:
                monitoring.free_tool_id(tool)
            except Exception:                                 # noqa: BLE001
                pass
            return None, f"off: sys.monitoring could not be started ({type(exc).__name__})"
        return tool, run_007_state(sys.version_info, tool)
    return None, run_007_state(sys.version_info, None)


def _on_handled(code, offset, exc) -> None:
    window = WINDOW.get()
    if window is None or not window.open or code is not window.own or getattr(_busy, "on", False):
        return
    _busy.on = True
    try:
        tb = exc.__traceback__
        while tb is not None and tb.tb_next is not None:
            tb = tb.tb_next
        if tb is not None and tb.tb_frame.f_code is not code:
            window.swallowed = type(exc).__name__       # the type's name only, never the message (CB-1)
    except Exception:                                         # noqa: BLE001
        _count_error()
    finally:
        _busy.on = False


# ── the report (A1.6) ──────────────────────────────────────────────────────────────────────────────────────────

_RANK = {s: i for i, s in enumerate(catalogue.SEVERITIES)}


def entry(why: str = "report()") -> dict:
    """This process's run report: what each audited function did, and what was watched."""
    from .. import __version__
    with _LOCKED:
        records = list(_FNS.values())
        snapshot = [(r, {k: {"count": v["count"], "details": dict(v["details"])} for k, v in r.findings.items()},
                     dict(r.facts), r.calls) for r in records]
        still_open: dict = {}
        for call in list(_OPEN):
            still_open[call.fn.key] = still_open.get(call.fn.key, 0) + 1
        errors = _hook_errors
        answers = dict(_TABLE.counts)
        inputs = dict(_INPUTS.counts)
    # L85 (D6) · this process's levels as of this entry, outside the state lock (the copies have their own lock)
    all_high, levels = _levels()
    functions = []
    summary = {"findings": 0, **{s: 0 for s in catalogue.SEVERITIES}}
    for rec, findings, facts, calls in sorted(snapshot, key=lambda s: (s[0].file, s[0].line, s[0].function)):
        n_open = still_open.get(rec.key, 0)
        if n_open:      # read when the report is made, never stored (A1.3)
            held = findings.setdefault("INT-007", {"count": 0, "details": {}})
            held["count"] += n_open
            held["details"][STILL_OPEN] = held["details"].get(STILL_OPEN, 0) + n_open
        shown = []
        for fid, rec_f in findings.items():
            f = catalogue.BY_ID[fid]
            level = catalogue.severity(f, all_high)
            shown.append({"id": fid, "severity": level, "title": f.title, "count": rec_f["count"],
                          "details": [{"what": w, "count": n} for w, n in
                                      sorted(rec_f["details"].items(), key=lambda d: (-d[1], d[0]))]})
            summary["findings"] += 1
            summary[level] += 1
        shown.sort(key=lambda f: (_RANK[f["severity"]], f["id"]))
        functions.append({"function": rec.function, "module": rec.module, "file": rec.file, "line": rec.line,
                          "calls": calls, "findings": shown,
                          "facts": [{"fact": k, "count": v} for k, v in sorted(facts.items())]})
    return {"pid": _pid or os.getpid(), "python": ".".join(map(str, sys.version_info[:3])),
            "platform": sys.platform, "sdk_version": __version__, "started": _started or _now(),
            "written": _now(), "why": why, "watching": _watching(), "hook_errors": errors,
            "answers": answers, "inputs": inputs, "levels": levels, "summary": summary, "functions": functions}


def report() -> dict | None:
    """Write this process's entry into ``run.json`` and return it; None when no client here runs deep."""
    if not _installed:
        return None
    made = entry("report()")
    _write(made)
    return made


def _write(made: dict) -> None:
    from . import output
    try:
        output.write_run(made, _FOLDER)
    except output.NotWritten as exc:
        _warn("a file in the report folder is a link" if exc.why == output.LINK
              else "a file in the report folder was not written by the Inspector")
    except Exception as exc:                                  # noqa: BLE001 · never into the host
        _warn(f"the report folder could not be written ({type(exc).__name__})")


def _warn(reason: str) -> None:
    """One WARNING per process, naming the reason and never a path (A1.6, CB-1)."""
    global _warned
    if _warned:
        return
    _warned = True
    log.warning("foxy-audit: the Inspector's run report was not written: %s. Set FOXY_INSPECT_REPORT to a "
                "folder of its own.", reason)


def _at_exit() -> None:
    if not _installed:          # registered by an install that then failed (Q6): the Inspector is off here
        return
    try:
        _write(entry("exit"))
    except Exception:                                         # noqa: BLE001 · never into the host, at exit
        pass
    try:
        _under_lock(_close_table)                             # L78 · R6: every answer forgotten when the program ends
    except Exception:                                         # noqa: BLE001
        pass
    try:
        _under_lock(_close_inputs)                            # L84 · W6: every text and secret forgotten too
    except Exception:                                         # noqa: BLE001
        pass


# ── L84 · what goes into the AI while it runs (f7-answer-safety.md, section 13, Amendments 51 and 52) ────────────────

#: W1 (51.3) · the sends read on Python 3.12 and later, found through the package each is imported from: (the
#: sys.modules key, the attribute path, how its request is read).
SENDS = (("httpx", "Client.send", "request"), ("httpx", "AsyncClient.send", "request"),
         ("httpx2", "Client.send", "request"), ("httpx2", "AsyncClient.send", "request"),
         ("aiohttp", "ClientSession._request", "aiohttp"))
#: W4 (51.5, Amendment 52) · the readers watched on Python 3.12 and later, each read at its latest tag on 2026-12-03
#: (foxy-extras evidence/l84/build/readers_tip.md; the table with each version is in
#: sdk/tests/test_inspector_watch_inputs.py): (the sys.modules key, the attribute path, how its return is held).
#: "text": text from outside; "requests", "httpx", "aiohttp": text from outside unless the response came from an AI
#: provider's host (Amendment 54, G4: a provider's own reply is no text from outside); "app": only when the app's own
#: code called it; "wiki": only for wikipedia.summary's cache; "redis": by the command's name; "aws": by the operation;
#: "store": a secret; "hvac1", "hvac2": a secret's values.
READERS = (
    *(("requests.models", f"Response.{a}", "requests") for a in ("text", "content", "json")),
    *((m, f"Response.{a}", "httpx") for m in ("httpx._models", "httpx2._models") for a in ("text", "content", "json",
                                                                                           "read")),
    *(("aiohttp.client_reqrep", f"ClientResponse.{a}", "aiohttp") for a in ("text", "read", "json")),
    ("http.client", "HTTPResponse.read", "app"),
    ("trafilatura.downloads", "fetch_url", "text"), ("trafilatura.core", "extract", "text"),
    ("email.message", "Message.get_payload", "text"),
    *(("mailbox", f"{c}.get_bytes", "text") for c in ("Maildir", "_mboxMMDF", "MH", "Babyl")),
    ("imaplib", "IMAP4.fetch", "text"), ("poplib", "POP3.retr", "text"),
    ("imap_tools.message", "MailMessage.text", "text"),
    ("pypdf._page", "PageObject.extract_text", "text"), ("pdfplumber.page", "Page.extract_text", "text"),
    ("pdfminer.high_level", "extract_text", "text"), ("pymupdf", "Page.get_text", "text"),
    ("docx.text.paragraph", "Paragraph.text", "text"), ("docx2txt.docx2txt", "process", "text"),
    ("pptx.text.text", "TextFrame.text", "text"), ("openpyxl.cell.cell", "Cell.value", "text"),
    ("wikipedia.util", "cache.__call__", "wiki"), ("wikipedia.wikipedia", "WikipediaPage.content", "text"),
    *(("tavily.tavily", f"TavilyClient.{a}", "text") for a in ("search", "get_search_context", "qna_search",
                                                                "extract")),
    ("ddgs.ddgs", "DDGS.text", "text"), ("ddgs.ddgs", "DDGS.news", "text"),
    ("chromadb.api.models.Collection", "Collection.query", "text"),
    ("chromadb.api.models.Collection", "Collection.get", "text"),
    ("llama_index.core.schema", "NodeWithScore.text", "text"),
    *((m, f"{c}.{a}", "text") for m, c in (("psycopg.cursor", "Cursor"), ("psycopg._server_cursor", "ServerCursor"),
                                            ("pymysql.cursors", "Cursor"), ("pymysql.cursors", "SSCursor"))
      for a in ("fetchone", "fetchmany", "fetchall")),
    ("redis.commands.core", "BasicKeyCommands.get", "text"), ("redis.commands.core", "HashCommands.hget", "text"),
    ("redis.commands.core", "HashCommands.hgetall", "text"), ("redis.commands.core", "ListCommands.lrange", "text"),
    ("redis.commands.core", "BasicKeyCommands.mget", "text"),
    ("redis.asyncio.client", "Redis.execute_command", "redis"),
    ("pymongo.synchronous.collection", "Collection.find_one", "text"),
    ("sqlalchemy.engine.result", "Result.scalar", "text"), ("sqlalchemy.engine.result", "Result.scalar_one", "text"),
    ("botocore.response", "StreamingBody.read", "text"),
    ("botocore.httpchecksum", "StreamingChecksumBody.read", "text"),
    ("botocore.client", "BaseClient._make_api_call", "aws"),
    *(("google.cloud.storage.blob", f"Blob.{a}", "text") for a in ("download_as_text", "download_as_bytes",
                                                                   "download_as_string")),
    ("kafka.consumer.group", "KafkaConsumer.poll", "text"),
    ("pika.adapters.blocking_connection", "BlockingChannel.basic_get", "text"),
    ("pytesseract.pytesseract", "image_to_string", "text"), ("pytesseract.pytesseract", "image_to_data", "text"),
    ("whisper.transcribe", "transcribe", "text"), ("easyocr.easyocr", "Reader.readtext", "text"),
    ("keyring.core", "get_password", "store"),
    ("hvac.api.secrets_engines.kv_v2", "KvV2.read_secret_version", "hvac2"),
    ("hvac.api.secrets_engines.kv_v1", "KvV1.read_secret", "hvac1"),
)
_BY_MODULE: dict = {}
for _m, _p, _h in SENDS:
    _BY_MODULE.setdefault(_m, []).append((_p, "send", _h))
for _m, _p, _h in READERS:
    _BY_MODULE.setdefault(_m, []).append((_p, "read", _h))
del _m, _p, _h
#: Amendment 52 · async redis, by its command's name; 51.5 and 51.6 · botocore, by its operation.
_REDIS_READS = frozenset({"GET", "HGET", "HGETALL", "LRANGE", "MGET"})
_AWS_TEXT = frozenset({"ReceiveMessage", "DetectDocumentText", "AnalyzeDocument"})
_AWS_SECRETS = frozenset({"GetSecretValue", "GetParameter", "GetParameters", "GetParametersByPath"})
_SETTINGS = frozenset({"os.putenv", "os.unsetenv"})
_HTTP_READS = frozenset({"requests", "httpx", "aiohttp"})
_FROM_STACK = object()          # W1 (a): the caller's line, found from the stack where `after` runs


def _resolve(module, path: str):
    """The code object at ``path`` in ``module``, found through the modules' and classes' own dicts (no attribute of
    the library's runs): a property's getter, a cached property's function, a decorated function's own; else None."""
    obj = module
    for part in path.split("."):
        if isinstance(obj, types.ModuleType):
            obj = vars(obj).get(part)
        elif isinstance(obj, type):
            obj = next((vars(c)[part] for c in obj.__mro__ if part in vars(c)), None)
        else:
            return None
        if obj is None:
            return None
    if isinstance(obj, property):
        obj = obj.fget
    elif isinstance(obj, (staticmethod, classmethod)):
        obj = obj.__func__
    elif type(obj).__name__ == "cached_property":
        obj = getattr(obj, "func", None)
    for _ in range(8):
        inner = vars(obj).get("__wrapped__") if isinstance(obj, types.FunctionType) else None
        if not isinstance(inner, types.FunctionType):
            break
        obj = inner
    return obj.__code__ if isinstance(obj, types.FunctionType) else None


def _arm() -> None:
    """W1 and W4 (3.12+) · at install and when a window opens (Amendment 56, H2), each watched module loaded by now
    (and not yet armed as this module object) gets its sends' start events and its readers' return events, on
    RUN-007's tool id. Foxy imports nothing."""
    _arm_names(_BY_MODULE)


def _arm_pending() -> None:
    """Amendment 56, H2 · from the hook: the watched modules an import event named, each armed once its import has
    finished (the first audit event after it)."""
    _arm_names(tuple(_PENDING), pending=True)


def _arm_names(names, pending: bool = False) -> None:
    global _WIKI
    if _TOOL_ID is None or getattr(sys, "monitoring", None) is None:
        return
    loaded = sys.modules
    armed = not pending
    for name in names:
        module = loaded.get(name)
        if module is None or _still_importing(module):
            continue                                          # not loaded yet, or still importing: a later event
        if pending:
            _PENDING.discard(name)
        if _ARMED.get(name) is not module:
            _arm_module(name, module)
            armed = True
    if armed:
        wiki = loaded.get("wikipedia")
        _WIKI = vars(wiki).get("summary") if isinstance(wiki, types.ModuleType) else None


def _arm_module(name: str, module) -> None:
    """Amendment 56, H2 · each entry armed on its own, a failure counted; the module is recorded as armed only when
    every entry was, so one that failed is tried again when a window opens."""
    tool, monitoring = _TOOL_ID, sys.monitoring
    whole = True
    for path, role, how in _BY_MODULE[name]:
        try:
            code = _resolve(module, path)
            if code is None:
                continue
            if role == "send":
                _SEND_CODES[code] = how
                monitoring.set_local_events(tool, code, monitoring.events.PY_START)
            else:
                _READ_CODES[code] = how
                monitoring.set_local_events(tool, code, monitoring.events.PY_RETURN)
        except Exception:                                     # noqa: BLE001 · never into the host
            whole = False
            _count_error()
    if whole:
        _ARMED[name] = module


def _still_importing(module) -> bool:
    """Amendment 54, G5 · a module whose import has not finished (another thread is running it): its spec's
    `_initializing`, which importlib sets while the module runs, read through `vars`. Left for a later window."""
    try:
        return vars(vars(module).get("__spec__")).get("_initializing") is True
    except Exception:                                         # noqa: BLE001 · no spec, or no dict: done importing
        return False


def _provider(host) -> bool:
    """W1 · an AI provider's host: INS-6's list or FOXY_INSPECT_HOSTS."""
    if not host:
        return False
    kind = classify(host)
    return kind.startswith("provider:") or kind == "declared"


def _count_input(key: str) -> None:
    _under_lock(_add_input, key)


def _add_input(key: str) -> None:
    _INPUTS.counts[key] += 1


def _forget_texts(now: float) -> None:
    _INPUTS.forget_quiet(now)


def _close_inputs() -> None:
    _INPUTS.close()


def _hold_text(keys: tuple, cut: bool, now: float) -> None:
    _INPUTS.add_text(keys, cut, now, _INPUTS_CEILING)


def _hold_secret(name, keys: tuple) -> None:
    _INPUTS.add_secret(name, keys)


def _drop_secret(name) -> None:
    _INPUTS.drop_secret(name)


def _on_start(code, offset) -> None:
    """W1 (3.12+) · httpx's, httpx2's or aiohttp's send starts in an audited function's window: its request's body,
    when it is whole already (httpx's `_content`, aiohttp's `data` or `json`); else counted unread. Never raises."""
    how = _SEND_CODES.get(code)
    if how is None or getattr(_busy, "on", False):
        return
    window = WINDOW.get()
    if window is None or not window.open:
        return
    _busy.on = True
    try:
        frame = sys._getframe(1)
        local = frame.f_locals
        if how == "aiohttp":
            url = local.get("str_or_url")
            text = _url_text(url)
            if text is not None and _relative(text):
                url = _base_url(local.get("self"))             # Amendment 56, H8 · the session's base_url decides
            if not _provider_of(url):
                return
            data, parsed = local.get("data"), local.get("json")
            if isinstance(data, (bytes, bytearray, str)):
                _read_body(window, data, frame)
            elif data is None and isinstance(parsed, (dict, list, str)):
                window.read = True
                _prompt(window, parsed, frame)
            else:
                _count_input("prompts_unread")
            return
        own = object.__getattribute__(local.get("request"), "__dict__")
        if not _provider(_request_host(own.get("url"))):
            return
        body = own.get("_content")
        if isinstance(body, (bytes, bytearray, str)):
            _read_body(window, body, frame)
        else:
            _count_input("prompts_unread")
    except Exception:                                         # noqa: BLE001 · NFR-2: never into the host
        _count_error()
    finally:
        _busy.on = False


def _request_host(url):
    """An httpx or httpx2 request's host, from its URL's own parsed reference (a field, no code of the library's)."""
    try:
        ref = object.__getattribute__(url, "__dict__").get("_uri_reference")
    except Exception:                                         # noqa: BLE001
        return None
    host = getattr(ref, "host", None)
    return host if isinstance(host, str) else None


def _read_in_its_init(frame, caller) -> bool:
    """Amendment 56, H1 · httpx's and httpx2's `Response.__init__` reads content it is given (a mock transport's reply,
    `respx`, a recorded one) before any request is attached: that `read` holds nothing, and the client's read after it
    attaches the request decides (G4)."""
    if frame.f_code.co_name != "read" or caller.f_code.co_name != "__init__":
        return False
    response = frame.f_locals.get("self")
    return response is not None and caller.f_locals.get("self") is response


def _from_provider(how: str, response) -> bool:
    """Amendment 54, G4 · the response came from an AI provider's host: requests' by its own `url`, httpx's and
    httpx2's by their request's URL (as `_request_host` reads it), aiohttp's by its `_url` (as `_provider_of` reads
    it); each field through `__dict__`, running none of the library's code. Unreadable: not a provider's."""
    try:
        own = object.__getattribute__(response, "__dict__")
        if how == "httpx":
            return _provider(_request_host(object.__getattribute__(own.get("_request"), "__dict__").get("url")))
    except Exception:                                         # noqa: BLE001
        return False
    return _provider_of(own.get("url" if how == "requests" else "_url"))


def _url_text(url):
    """aiohttp's URL as text: a string; a `yarl.URL` of exactly that type, through its own `str` (Amendment 52, the one
    exception); anything else None, not read."""
    if isinstance(url, str):
        return url
    yarl = sys.modules.get("yarl")
    if yarl is None or type(url) is not vars(yarl).get("URL"):
        return None
    return str(url)


def _provider_of(url) -> bool:
    """aiohttp's URL, read by the SDK's one URL reader: an AI provider's host."""
    text = _url_text(url)
    return text is not None and any(_provider(host) for host in _answers._host(text))


def _relative(text: str) -> bool:
    """Amendment 56, H8 · a URL with no scheme and no `//` before its query (`chat/completions`, `/v1/x`): aiohttp
    joins it to the session's `base_url`."""
    head = text.split("?", 1)[0].split("#", 1)[0]
    return not (head.startswith("//") or "://" in head)


def _base_url(session):
    """aiohttp's session's own `_base_url`, through `__dict__`; None when it has none."""
    try:
        return object.__getattribute__(session, "__dict__").get("_base_url")
    except Exception:                                         # noqa: BLE001
        return None


def _read_body(window, body, frame) -> None:
    """A whole request body: parsed as JSON, or one ordinary message when it is not JSON; over `_CEILING`, unread."""
    if len(body) > _CEILING:
        _count_input("prompts_unread")
        return
    window.read = True
    try:
        value = json.loads(body)
    except (ValueError, RecursionError):
        value = bytes(body).decode("utf-8", "ignore") if isinstance(body, (bytes, bytearray)) else body
    if not isinstance(value, (dict, list, str)):
        value = json.dumps(value)
    _prompt(window, value, frame)


def _prompt(window, value, frame, line=None) -> None:
    """W1, W2, W7 · one prompt's parts compared with what is held: RUN-201 or RUN-202 for text from outside (a tool's
    result by its part, another AI's answer through L78's table), RUN-203 for a secret, each (id, detail) once per call,
    at R7's line where the body was read, or at ``line`` (the line that called the function, for (a))."""
    parts, tools, cut = _answers.prompt_parts(value)
    _count_input("prompts_compared")
    if cut:
        _count_input("prompts_cut")
    inputs, answers = _INPUTS, _TABLE
    found: set = set()
    for where, text in parts:
        outside = where == "tool"
        secret = False
        if inputs.held:
            seen, secret = inputs.compare(text)
            outside = outside or seen
        if not outside and answers.held and answers.match(text):
            outside = True
        if outside:
            found.add(_answers.level(where, tools))
        if secret:
            found.add(_answers.SECRET)
    if not found:
        return
    detail = line if frame is None else _arrival(frame)
    if detail:
        for fid in sorted(found):
            _note(window, fid, detail)


def _on_setting(event: str, args: tuple) -> None:
    """W3 · a setting set (`os.putenv`, which `os.environ[...] = ...` raises) whose name is a secret's is held, as its
    value allows; one unset (`os.unsetenv`) is forgotten. Any thread, any time; never raises."""
    if getattr(_busy, "on", False):
        return
    _busy.on = True
    try:
        name = args[0]
        if isinstance(name, (bytes, bytearray)):
            name = os.fsdecode(bytes(name))
        if not isinstance(name, str):
            return
        if event == "os.unsetenv":
            if name in _INPUTS.settings:
                _under_lock(_drop_secret, name)
            return
        if not names.secret_name(name):
            return
        keys = _INPUTS.secret_keys(args[1]) if _holds_setting(name, args[1]) else None
        if keys:
            _under_lock(_hold_secret, name, keys)
        else:
            _under_lock(_drop_secret, name)
    except Exception:                                         # noqa: BLE001 · NFR-2: never into the host
        _count_error()
    finally:
        _busy.on = False


def _holds_setting(name, value) -> bool:
    """Amendment 56, H4 · W3: a setting's value is held when its name says a secret by its last word, or reads
    DATABASE then URL, or is a webhook's URL; for any other name `secret_name` reads as a secret's, only when the value
    looks like a key. Secrets stores are unchanged."""
    return names.secret_name(name) and (names.says_by_its_last_word(name) or _answers.looks_like_a_key(value))


def _store_values(how: str, value, frame) -> list | None:
    """51.6 · a secrets store's answer: the secrets in it, never an ARN, a name or a version; None when the return is
    not a store's (an AWS operation of text, 51.5)."""
    if how == "store":
        return [value] if isinstance(value, str) else []
    if how in ("hvac1", "hvac2"):
        data = dict.get(value, "data") if isinstance(value, dict) else None
        if how == "hvac2":
            data = dict.get(data, "data") if isinstance(data, dict) else None
        return [v for v in dict.values(data) if isinstance(v, str)] if isinstance(data, dict) else []
    local = frame.f_locals
    operation, params = local.get("operation_name"), local.get("api_params")
    if operation in _AWS_TEXT:
        return None
    if operation not in _AWS_SECRETS or not isinstance(value, dict):
        return []
    if operation == "GetSecretValue":
        secret = dict.get(value, "SecretString")
        return [secret] if isinstance(secret, str) else []
    if not (isinstance(params, dict) and dict.get(params, "WithDecryption") is True):
        return []
    items = [dict.get(value, "Parameter")] if operation == "GetParameter" else dict.get(value, "Parameters") or []
    return [dict.get(p, "Value") for p in items if isinstance(p, dict) and isinstance(dict.get(p, "Value"), str)]


def _on_return(code, offset, value) -> None:
    """W4 (3.12+) · a watched reader returns: what it gives is held as text from outside (or, from a secrets store,
    as a secret), unless the frame that called it is another watched reader's (the outer reader holds) or the read is
    Foxy Audit's own (R7's walk). Any thread, any time; never raises."""
    how = _READ_CODES.get(code)
    if how is None or getattr(_busy, "on", False):
        return
    _busy.on = True
    try:
        frame = sys._getframe(1)
        caller = frame.f_back
        if caller is not None and caller.f_code in _READ_CODES:
            return
        if how == "app" and (caller is None or _kind(caller.f_code.co_filename) != _APP):
            return
        if how == "wiki" and frame.f_locals.get("self") is not _WIKI:
            return
        if how == "redis":
            args = frame.f_locals.get("args")
            command = args[0] if isinstance(args, tuple) and args else None
            if isinstance(command, (bytes, bytearray)):
                command = bytes(command).decode("ascii", "ignore")
            if not isinstance(command, str) or command.upper() not in _REDIS_READS:
                return
        if how == "httpx" and caller is not None and _read_in_its_init(frame, caller):
            return
        if how in _HTTP_READS and _from_provider(how, frame.f_locals.get("self")):
            return
        found, detail = _walk(caller)
        if found and detail is None:                          # Foxy Audit's own read (R8)
            return
        secrets = _store_values(how, value, frame) if how in ("store", "hvac1", "hvac2", "aws") else None
        if secrets is not None:
            for secret in secrets:
                keys = _INPUTS.secret_keys(secret)
                if keys:
                    _under_lock(_hold_secret, None, keys)
            return
        pieces, cut = _answers.return_texts(value)
        if pieces:
            _under_lock(_hold_text, _INPUTS.text_keys(pieces), cut, _monotonic())
    except Exception:                                         # noqa: BLE001 · NFR-2: never into the host
        _count_error()
    finally:
        _busy.on = False


def _caller_line(frame):
    """W7 · the line that called the audited function: the first frame up from ``frame`` that is the app's."""
    while frame is not None:
        if _kind(frame.f_code.co_filename) == _APP:
            return _line(frame)
        frame = frame.f_back
    return None


def caller_line():
    """Amendment 54 and 55, G9 · from a wrapper, a stream's line for W1 (a): the first frame of the app's above it,
    found where `begin` runs (a sync stream's call; an async stream's first step)."""
    return _safely(_caller_line, sys._getframe(1))


def _stands_in(call, prompt, returned: bool) -> bool:
    """51.3 (a) and Amendment 52 · the function's prompt stands in for a call that returned, in whose window no body
    was read, and that was given a prompt."""
    return bool(returned and not call.window.read and prompt is not None and not (isinstance(prompt, str)
                                                                                    and not prompt))


def after(call, prompt, policy_tag, observe: bool, classifier, returned: bool, line=_FROM_STACK) -> None:
    """From a wrapper's `finally` (sync), the window closed: (a) for a call in whose window no body was read, at
    ``line`` (a stream's, found where `begin` ran: G9) or the stack's; W5 on the observe path, whether the function
    returned or raised. Foxy Audit's own work; never raises into the host."""
    _safely(_stand_in, call, prompt, returned, line)
    if observe:
        _safely(_check, call, prompt, policy_tag, classifier)


async def after_async(call, prompt, policy_tag, observe: bool, classifier, returned: bool, line=_FROM_STACK) -> None:
    """`after` for an async wrapper: (a)'s line is ``line`` (an async stream's first step: G9) or found here, on the
    event loop's thread, and the rest runs off the loop (`asyncio.to_thread`, as L78's `follow`); with no running loop
    (an async generator closed outside one), inline; with nothing to do (no stand-in and not observe), nothing and no
    thread (Amendment 54, G6). Never raises into the host but a cancellation of its own."""
    stands = _stands_in(call, prompt, returned)
    if not (stands or observe):
        return
    import asyncio
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        after(call, prompt, policy_tag, observe, classifier, returned, line)
        return
    if line is _FROM_STACK:
        line = _safely(_caller_line, sys._getframe(1)) if stands else None
    try:
        await asyncio.to_thread(_after_off_loop, call, prompt, policy_tag, observe, classifier, returned, line)
    except Exception:                                         # noqa: BLE001 · never into the host
        _count_error()


def _after_off_loop(call, prompt, policy_tag, observe: bool, classifier, returned: bool, line) -> None:
    _safely(_stand_in, call, prompt, returned, line)
    if observe:
        _safely(_check, call, prompt, policy_tag, classifier)


def _stand_in(call, prompt, returned: bool, line) -> None:
    """W1 (a): the prompt the function was given, compared as its parts, at the line that called the function; where
    no frame of the app's called it (a web framework, a thread pool), the function's own first line (Amendment 56,
    H3)."""
    if not _stands_in(call, prompt, returned):
        return
    if line is _FROM_STACK:
        line = _caller_line(sys._getframe(2))                 # 0 here, 1 _safely, 2 after, then the wrapper
    if line is None:
        line = _first_line(call.fn)
    _prompt(call.window, prompt, None, line)


def _first_line(fn: _Fn):
    """H3 · ``<full path>:<line>`` of the audited function's own first line, as `_line` writes it; None when unknown."""
    name, first = fn.file, fn.line
    if not name or name == "?" or not first:
        return None
    return f"{name if name.startswith('<') else os.path.abspath(name)}:{first}"


def _check(call, prompt, policy_tag, classifier) -> None:
    """W5 (RUN-204) · the checks block mode runs before the call (`client._evaluate_preflight`), on the same prompt
    with the function's policy tag and its client's classifier setting; each rule that fires, once per call."""
    from .. import policy
    decision = policy.evaluate(prompt, policy_tag, classifier=classifier)
    _count_input("prompts_checked")
    for rule in decision.rules:
        _note(call.window, "RUN-204", rule)
