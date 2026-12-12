"""`foxy inspect`'s answer paths: each AI call's answer followed through the code to the places where a steered answer
can act, OUT-001 to OUT-017.

L75 (foxy-extras plans/features-2027/f7-answer-safety.md, section 4 with Amendments 1 to 4) and L76 (section 5 with
Amendment 6, G1 to G7). ``scan`` hands this module the trees it parsed and the AI calls it recognised, before the trees
are dropped: no second parse, no tree kept. It reads trees only; it never imports or runs the project.

THE ANSWER is the value of an AI call (awaited or not; the target of a ``with`` over a streaming call), and every value
made from it (:func:`_Run.state`): assignment, unpacking and ``:=``, augmented assignment, a name a ``match`` case
captures (Amendment 3, R7), attribute and index reads, slices, f-strings, ``+``, ``%``, ``str.format``, the methods of
:data:`_CARRIERS` (R1; ``.get``, ``pop`` and ``setdefault`` with their default, Amendment 4's R18) on what holds the
answer, ``str.<method>(x)`` and its kin as ``x.<method>()`` (L76, G5 (a)), ``getattr`` with a fixed name and its
default (R18; G5 (e)), the calls of :data:`_MADE_BY` (``str()``, ``bytes()``, ``json.loads``, ``ast.literal_eval``,
``dict()``, ``list()``, ``tuple()``, ``shlex.split``, ``shlex.quote``, ``os.path.join``, ``pathlib.Path`` and fifteen
common builtins, R8), a path built from it with ``/`` or ``joinpath`` (G7 (b)), a ``for`` target over it, a
comprehension over it, a name it is put into by ``append``, ``extend``, ``insert``, ``add``, ``update`` or
``setdefault`` (:data:`_FILLS`, R18; never a method's ``self`` or ``cls``, G5 (c)), and a call of a lambda bound in the
same scope, which holds what its body holds (G7 (c)). Two more, named at the gate as departures: a list, tuple, set or
dict that holds it, and ``.get`` on it (a parsed tool call's arguments). Each AI call is followed on its own, so a
place names the call whose answer reached it.

HOW FAR (D2): inside the function that holds the call, a lambda's body included (R10); one step into a project function
the answer is handed to (from the parameter it lands in, inside that function only); one step back, when the function
holding the call returns or yields the answer: each call of it in the scanned folder is an answer in its caller,
followed there only. A project function is found by name in the same file, through ``from x import name`` or
``import x`` then ``x.name`` within the scanned folder, or as ``self.name(...)`` in the same class (a ``@staticmethod``
from its first parameter, R19), before a carrier's, a reader's or a fill's name is read (G5 (b)). What a function one
step in returns to the function holding the call is followed there (a departure named at the gate: it never leaves
the steps). Not followed, and counted by reason (:data:`STOPPED`): a value handed or returned past those steps; handed
to a function imported from outside the scanned folder; stored on an object or in a global (an attribute assignment;
a fill, an item or slice assignment on anything but a name the function binds itself, G5 (d); a ``nonlocal`` or
``global`` name; ``setattr``; a binding in a class body; a module-level answer a function of the file reads, R20); an
expression deeper than Python's own limit, which stops the following of that one AI call (R11; working out what a name
holds never stops, R16); and handed to code it could not find (R17): a call that takes the answer and is none of a
place, a check, a project function, a function from outside, or a builtin, nor a carrier or a reading method
(:data:`_READS`) of what holds the answer or of something written out (G5 (a)). A fill never counts there.

A CHECK ON THE WAY (no finding; counted as checked): ``int``, ``float``, ``bool`` and ``decimal.Decimal`` at every place
(:data:`_CHECKS`); each escape of :data:`_ESCAPES` only at the places :data:`_CLEARS` names (R4): the HTML escapes at
OUT-005 only (R15), ``re.escape`` at OUT-013; ``os.path.basename`` or a path's ``.name`` only at ``open``,
``io.open`` and ``os.open`` (R5); ``urllib.parse.quote`` or ``quote_plus`` in a request or redirect address when the
fixed text right before the quoted part fixes the address (R3, :meth:`_Run.address`). An escape holds only while its
result reaches the place with nothing done to it (G1, :func:`_undone`): alone, as one whole part of text joined with
``+``, exactly ``%s``, a plain ``str.format`` field or an f-string part with no conversion or format spec, as one part
of a path joined with ``os.path.join``, ``/`` or ``joinpath``, or as an item fixed text joins with ``.join``
(Amendment 6, Q1); a followed function or lambda is read, not taken as a call that undoes it. ``shlex.quote`` is no
check (G2). A fixed-list guard on the name the place reads, until that name may have changed (R6, R12; G3): the body
of an ``if`` or ``elif`` testing ``name in X`` or ``name == <literal>``; the rest of the block after ``if name not in
X:`` whose body ends in ``return``, ``raise``, ``continue`` or ``break``; a ``case`` of literals under ``match name:``,
and a name a case captures under fixed values only (G7 (a)). It ends in a simple statement that binds the name, in a
compound statement's header that does, in a ``try``'s handlers, ``else`` and ``finally`` for a name its body binds,
and in its ``finally`` for a name a handler or the ``else`` binds. ``X`` is written out in the test, or a name in
capitals that the module only imports or sets to values written out (R13, :meth:`_Module.fixed`), that the file only
reads when it is a list, set or dict or an import (G4, :meth:`_Module._changed`), and that neither the scope followed
nor a function around it binds (G3 (c)). A request or redirect address whose fixed text starts with
``scheme://host/``, or with ``/`` and then a character that is neither a slash nor a backslash (R2). A database command
whose statement is fixed text and takes the answer only as its parameters is no place at all, and counts nothing
(G5 (f)). A flask view's ``return`` that holds the answer, and ``flask.make_response``, are OUT-005 (G6, #760). A place
whose line ends with ``# foxy: checked`` raises nothing and its line is counted.

CONTENT-BLIND: the result holds file paths, line numbers, function names and counts. A string of the project is read
only to see whether an address starts fixed or a format's fields are plain, and never kept.
"""
from __future__ import annotations

import ast
import builtins
import collections
import re
import string
import tokenize
from dataclasses import dataclass, field

from .scan import _chain, _module_names

#: The reasons a followed value is not followed further, the report's keys in this order (4.2 C; the fourth,
#: Amendment 3's R11; the fifth, Amendment 4's R17).
STOPPED = ("beyond one step", "outside the scanned folder", "stored on an object or in a global",
           "an expression too long to follow", "handed to code it could not find")
MARK = "# foxy: checked"
_STORED, _NOT_FOUND = STOPPED[2], STOPPED[4]

#: A value's marks: raw; checked at every place; or through one escape, checked only at that escape's places, and only
#: while nothing is done to it (L76, G1: :func:`_undone`). shlex.quote is no check (L76, G2).
_RAW, _CHECKED, _FILE, _URL, _HTML, _PATTERN = "raw", "checked", "file", "url", "html", "pattern"
_ESCAPED = frozenset({_FILE, _URL, _HTML, _PATTERN})
_NONE: frozenset = frozenset()
_IS_RAW = frozenset({_RAW})
_IS_CHECKED = frozenset({_CHECKED})

_MATCH = getattr(ast, "Match", None)
_TRY = tuple(t for t in (ast.Try, getattr(ast, "TryStar", None)) if t is not None)
_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef)
_COMPS = (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)
_BINDS = (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.NamedExpr, ast.For, ast.AsyncFor, ast.With, ast.AsyncWith,
          *((_MATCH,) if _MATCH is not None else ()))

#: Amendment 3, R8: the builtins whose value is made from their arguments.
_CARRY = ("enumerate", "sorted", "reversed", "zip", "set", "frozenset", "repr", "ascii", "format", "map", "filter",
          "min", "max", "next", "iter")
#: The builtins a place or a check names, read as ``builtins.<name>`` unless the file binds the name itself.
_BUILTINS = frozenset({"eval", "exec", "compile", "open", "getattr", "setattr", "delattr", "globals", "locals", "vars",
                       "__import__", "int", "float", "bool", "str", "bytes", "dict", "list", "tuple", *_CARRY})
#: A value that went through one of these is checked, whatever the place (4.2 A, Amendment 3 R4).
_CHECKS = frozenset({"builtins.int", "builtins.float", "builtins.bool", "decimal.Decimal"})
#: Each escape and the mark a value takes through it: checked only at the places :data:`_CLEARS` names (R4; the HTML
#: escapes a web page only, Amendment 4's R15), a file's own name only where a file is opened (R5), a quoted part
#: only after fixed text that fixes the address (R3).
_ESCAPES = {"html.escape": _HTML, "markupsafe.escape": _HTML, "bleach.clean": _HTML, "re.escape": _PATTERN,
            "os.path.basename": _FILE, "urllib.parse.quote": _URL, "urllib.parse.quote_plus": _URL}
_CLEARS = {_HTML: frozenset({"OUT-005"}), _PATTERN: frozenset({"OUT-013"})}
#: Calls whose value is made from their arguments. ``pandas.DataFrame`` so that OUT-014 sees a frame built from it;
#: ``shlex.split`` (R1), ``os.path.join`` (kept when ``os.path`` is imported as itself, R1), ``pathlib.Path`` (R9) and
#: ``shlex.quote`` (L76, G2: no check, so the answer is kept, not dropped as an outside call). Each undoes an escape
#: (G1), but ``os.path.join``, whose parts are kept whole (Amendment 6, Q1).
_MADE_BY = frozenset({"builtins.str", "builtins.bytes", "json.loads", "ast.literal_eval", "builtins.dict",
                      "builtins.list", "builtins.tuple", "pandas.DataFrame", "shlex.split", "os.path.join",
                      "pathlib.Path", "shlex.quote", *(f"builtins.{name}" for name in _CARRY)})
_JOINS_PATHS = "os.path.join"
#: Methods of str, bytes, dict and list whose value is made from their receiver, by name, on anything but a module the
#: file imports (R1): "all", from their arguments too; "rest", from their arguments after the first, a default (R18).
_CARRIERS = {
    **{name: "" for name in ("strip", "lstrip", "rstrip", "lower", "upper", "title", "casefold", "split", "rsplit",
                             "splitlines", "partition", "rpartition", "removeprefix", "removesuffix", "encode",
                             "decode", "capitalize", "swapcase", "center", "ljust", "rjust", "zfill", "expandtabs",
                             "translate", "items", "values", "keys", "copy")},
    **{name: "all" for name in ("format", "join", "replace")},
    **{name: "rest" for name in ("get", "pop", "setdefault")},
}
#: R18: methods that put their arguments into the list, set or dict they are called on; and (L76, G5 (d) and (e))
#: ``setdefault``'s value, which also carries (:data:`_CARRIERS`).
_FILLS = frozenset({"append", "extend", "insert", "add", "update", "setdefault"})
#: L76, G5 (a): ``str.<method>(x)`` and its kin take their receiver as the first argument.
_TYPES = frozenset({"str", "bytes", "dict", "list", "set"})       # rework 2, R18: set too
#: L76, Amendment 6's Q3 (i): Python's own functions that only read a list, set or dict handed to them alone.
_READ_ONLY = frozenset({"len", "sorted", "list", "tuple", "set", "frozenset", "str", "repr", "print", "min", "max",
                        "any", "all", "enumerate", "iter", "reversed"})
#: L76, G6: the decorators that make a function a flask view, on a name bound to flask.Flask(...) or Blueprint(...).
_ROUTES = frozenset({"route", "get", "post", "put", "patch", "delete"})
#: R17: methods of str, bytes, dict and list that only read; a call of one hands the answer nowhere.
_READS = frozenset({"startswith", "endswith", "count", "find", "rfind", "index", "rindex", "isalnum", "isalpha",
                    "isascii", "isdecimal", "isdigit", "isidentifier", "islower", "isnumeric", "isprintable",
                    "isspace", "istitle", "isupper"})
#: R17: Python's own builtins; a call of one is no code the follower could not find.
_PY_BUILTINS = frozenset(dir(builtins))
#: R13: what a fixed list written out may be wrapped in.
_WRAPS = frozenset({"builtins.frozenset", "builtins.set", "builtins.tuple", "builtins.list"})
_EXITS = (ast.Return, ast.Raise, ast.Continue, ast.Break)
_CAPITALS = re.compile(r"[A-Z][A-Z0-9_]*")
#: A fixed scheme and host, then a slash: what a request or redirect address must start with to be checked. Bounded
#: (a scheme of at most 32 characters, a host of at most 253, DNS's own limit) so it runs in linear time on any text
#: (test_regex_bound.py measured the unbounded form at x4.0 for twice the text).
_FIXED_HOST = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,31}://[^/?#\s]{1,253}/")


@dataclass(frozen=True)
class _Spec:
    """A place: its finding, and the argument that must not hold the answer (positions and keywords; ``every``: all
    of them). ``itself``: only the answer itself, not a list or dict built at the call (pymongo's filters).
    ``receiver``: the object the method is called on too (a frame's ``to_csv``, a path's ``unlink``, R9). ``opens``: a
    place that only opens a file, where a file's own name is a check (R5). ``first``: a tuple built at the call is
    weighed by its first item (flask's ``make_response((body, status))``, L76 rework 1, R10)."""
    finding: str
    positions: tuple = (0,)
    keywords: tuple = ()
    every: bool = False
    itself: bool = False
    receiver: bool = False
    opens: bool = False
    first: bool = False


def _s(finding: str, *positions, kw: tuple = (), itself: bool = False) -> _Spec:
    return _Spec(finding, positions, kw, itself=itself)


def _any(finding: str) -> _Spec:
    return _Spec(finding, (), (), every=True)


def _table() -> dict:
    """Module functions and classes by their qualified name (4.3)."""
    t: dict = {}
    for name in ("run", "call", "check_call", "check_output", "Popen"):
        t[f"subprocess.{name}"] = _s("OUT-001", 0, kw=("args",))
    for name in ("getoutput", "getstatusoutput"):
        t[f"subprocess.{name}"] = _s("OUT-001", 0, kw=("cmd",))
    t["os.system"] = _s("OUT-001", 0, kw=("command",))
    t["os.popen"] = _s("OUT-001", 0, kw=("cmd",))
    for stem in ("exec", "spawn"):
        for tail in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe"):
            t[f"os.{stem}{tail}"] = _any("OUT-001")
    for name in ("create_subprocess_shell", "create_subprocess_exec"):
        t[f"asyncio.{name}"] = t[f"asyncio.subprocess.{name}"] = _any("OUT-001")
    t["pty.spawn"] = _s("OUT-001", 0, kw=("argv",))

    for name in ("eval", "exec", "compile"):
        t[f"builtins.{name}"] = _s("OUT-002", 0, kw=("source",))
    t["pandas.eval"] = _s("OUT-002", 0, kw=("expr",))
    t["numexpr.evaluate"] = _s("OUT-002", 0, kw=("ex",))
    t["jinja2.Template"] = _s("OUT-002", 0, kw=("source",))
    t["flask.render_template_string"] = _s("OUT-002", 0, kw=("source",))
    t["mako.template.Template"] = _s("OUT-002", 0, kw=("text",))
    t["django.template.Template"] = _s("OUT-002", 0, kw=("template_string",))

    for lib in ("pickle", "dill", "cloudpickle"):
        t[f"{lib}.loads"] = _s("OUT-003", 0, kw=("data", "str"))
        t[f"{lib}.load"] = _s("OUT-003", 0, kw=("file",))
    t["marshal.loads"] = _s("OUT-003", 0, kw=("bytes",))
    t["jsonpickle.decode"] = _s("OUT-003", 0, kw=("string",))
    t["yaml.unsafe_load"] = t["yaml.load"] = _s("OUT-003", 0, kw=("stream",))

    t["sqlalchemy.text"] = _s("OUT-004", 0, kw=("text",))
    for name in ("read_sql", "read_sql_query"):
        t[f"pandas.{name}"] = _s("OUT-004", 0, kw=("sql",))

    for name in ("markupsafe.Markup", "flask.Markup"):
        t[name] = _s("OUT-005", 0, kw=("object",))
    t["django.utils.safestring.mark_safe"] = _s("OUT-005", 0, kw=("s",))
    t["django.utils.safestring.SafeString"] = _s("OUT-005", 0)
    for name in ("starlette.responses.HTMLResponse", "fastapi.responses.HTMLResponse"):
        t[name] = _s("OUT-005", 0, kw=("content",))
    t["django.http.HttpResponse"] = _s("OUT-005", 0, kw=("content",))
    t["streamlit.html"] = _s("OUT-005", 0, kw=("body",))
    t["streamlit.components.v1.html"] = _s("OUT-005", 0, kw=("html",))
    t["gradio.HTML"] = _s("OUT-005", 0, kw=("value",))
    t["IPython.display.HTML"] = _s("OUT-005", 0, kw=("data",))
    t["mistune.html"] = _s("OUT-005", 0, kw=("s", "text"))     # Amendment 2, item 3: built with escape=False
    t["flask.make_response"] = _Spec("OUT-005", itself=True, first=True)   # L76, G6 (#760): HTML unless JSON

    for name in ("markdown.markdown", "mistune.markdown", "commonmark.commonmark", "markdown2.markdown"):
        t[name] = _s("OUT-006", 0, kw=("text",))
    t["gradio.Markdown"] = _s("OUT-006", 0, kw=("value",))

    t["flask.redirect"] = _s("OUT-007", 0, kw=("location",))
    t["django.shortcuts.redirect"] = _s("OUT-007", 0, kw=("to",))
    for name in ("HttpResponseRedirect", "HttpResponsePermanentRedirect"):
        t[f"django.http.{name}"] = _s("OUT-007", 0, kw=("redirect_to",))
    for name in ("starlette.responses.RedirectResponse", "fastapi.responses.RedirectResponse"):
        t[name] = _s("OUT-007", 0, kw=("url",))

    t["builtins.open"] = t["io.open"] = _Spec("OUT-008", (0,), ("file",), opens=True)
    t["os.open"] = _Spec("OUT-008", (0,), ("path",), opens=True)
    for name in ("remove", "unlink", "rmdir", "mkdir", "chmod", "chown"):
        t[f"os.{name}"] = _s("OUT-008", 0, kw=("path",))
    for name in ("removedirs", "makedirs"):
        t[f"os.{name}"] = _s("OUT-008", 0, kw=("name",))
    for name in ("rename", "replace"):
        t[f"os.{name}"] = _s("OUT-008", 0, 1, kw=("src", "dst"))
    t["shutil.rmtree"] = _s("OUT-008", 0, kw=("path",))
    for name in ("move", "copy", "copy2", "copyfile", "copytree"):
        t[f"shutil.{name}"] = _s("OUT-008", 0, 1, kw=("src", "dst"))
    t["pathlib.Path"] = _any("OUT-008")

    for lib in ("requests", "httpx"):                    # Amendment 2, item 1: requests has no stream
        for name in ("get", "post", "put", "patch", "delete", "head", "options"):
            t[f"{lib}.{name}"] = _s("OUT-009", 0, kw=("url",))
        t[f"{lib}.request"] = _s("OUT-009", 1, kw=("url",))
    t["httpx.stream"] = _s("OUT-009", 1, kw=("url",))
    t["urllib.request.urlopen"] = t["urllib.request.Request"] = _s("OUT-009", 0, kw=("url",))
    for name in ("HTTPConnection", "HTTPSConnection"):
        t[f"http.client.{name}"] = _s("OUT-009", 0, kw=("host",))
    t["socket.create_connection"] = _s("OUT-009", 0, kw=("address",))
    t["webbrowser.open"] = _s("OUT-009", 0, kw=("url",))

    for name in ("getattr", "setattr", "delattr"):
        t[f"builtins.{name}"] = _s("OUT-011", 1, kw=("name",))
    t["importlib.import_module"] = t["builtins.__import__"] = _s("OUT-011", 0, kw=("name",))
    t["operator.attrgetter"] = _any("OUT-011")
    t["operator.methodcaller"] = _s("OUT-011", 0, kw=("name",))

    for lib in ("re", "regex"):
        for name in ("compile", "search", "match", "fullmatch", "sub", "subn", "split", "findall", "finditer"):
            t[f"{lib}.{name}"] = _s("OUT-013", 0, kw=("pattern",))

    t["os.environ.update"] = t["os.environ.setdefault"] = t["os.putenv"] = _any("OUT-015")

    for name in ("fromstring", "XML"):
        t[f"lxml.etree.{name}"] = _s("OUT-016", 0, kw=("text",))
    t["lxml.etree.parse"] = _s("OUT-016", 0, kw=("source",))

    for name in ("debug", "info", "warning", "warn", "error", "exception", "critical", "log"):
        t[f"logging.{name}"] = _any("OUT-017")
    return t


_FUNCTIONS = _table()

#: A method matched by its name alone, in a file that imports one of the libraries named (None: any file).
_PYMONGO = ("find", "find_one", "find_one_and_update", "find_one_and_delete", "find_one_and_replace", "update_one",
            "update_many", "delete_one", "delete_many", "count_documents")
_METHODS = {
    **{name: (None, _s("OUT-004", 0, kw=("sql", "query", "statement", "operation")))
       for name in ("execute", "executemany", "executescript", "exec_driver_sql")},
    "query": ({"pandas"}, _s("OUT-002", 0, kw=("expr",))),
    "eval": ({"pandas"}, _s("OUT-002", 0, kw=("expr",))),
    "from_string": ({"jinja2"}, _s("OUT-002", 0, kw=("source",))),
    "raw": ({"django"}, _s("OUT-004", 0, kw=("raw_query",))),
    **{name: ({"pymongo", "motor"}, _s("OUT-004", 0, kw=("filter",), itself=True)) for name in _PYMONGO},
    "aggregate": ({"pymongo", "motor"}, _s("OUT-004", 0, kw=("pipeline",), itself=True)),
    "extract": ({"zipfile", "tarfile"}, _s("OUT-008", 1, kw=("path",))),
    "extractall": ({"zipfile", "tarfile"}, _s("OUT-008", 0, kw=("path",))),
    "sendmail": ({"smtplib"}, _s("OUT-010", 0, 1, kw=("from_addr", "to_addrs"))),
    "send_message": ({"smtplib"}, _s("OUT-010", 1, 2, kw=("from_addr", "to_addrs"))),
}

#: What a constructor makes: the receivers whose methods are places.
_KINDS = {
    "requests.Session": "requests", "requests.session": "requests", "httpx.Client": "httpx",
    "httpx.AsyncClient": "httpx", "aiohttp.ClientSession": "aiohttp", "openpyxl.Workbook": "openpyxl.book",
    "openpyxl.load_workbook": "openpyxl.book", "xlsxwriter.Workbook": "xlsxwriter.book", "csv.writer": "csv",
    "csv.DictWriter": "csv", "markdown.Markdown": "markdown", "markdown_it.MarkdownIt": "markdown_it",
    "logging.getLogger": "logger", "email.message.EmailMessage": "email", "email.message.Message": "email",
    "email.mime.text.MIMEText": "email", "email.mime.multipart.MIMEMultipart": "email", "pathlib.Path": "path",
    "pandas.DataFrame": "frame", "flask.Flask": "flask", "flask.Blueprint": "flask",
}
_HTTP = {name: _s("OUT-009", 0, kw=("url",)) for name in ("get", "post", "put", "patch", "delete", "head", "options")}
_KIND_METHODS = {
    "requests": {**_HTTP, "request": _s("OUT-009", 1, kw=("url",))},
    "httpx": {**_HTTP, "request": _s("OUT-009", 1, kw=("url",)), "stream": _s("OUT-009", 1, kw=("url",))},
    "aiohttp": {**_HTTP, "request": _s("OUT-009", 1, kw=("url",)), "ws_connect": _s("OUT-009", 0, kw=("url",))},
    "markdown": {"convert": _s("OUT-006", 0, kw=("source",))},
    "markdown_it": {"render": _s("OUT-006", 0, kw=("src",))},
    "csv": {"writerow": _s("OUT-014", 0, kw=("row", "rowdict")),
            "writerows": _s("OUT-014", 0, kw=("rows", "rowdicts"))},
    "openpyxl.sheet": {"append": _s("OUT-014", 0, kw=("iterable",)), "cell": _s("OUT-014", 2, kw=("value",))},
    "xlsxwriter.sheet": {name: _any("OUT-014") for name in ("write", "write_string", "write_row")},
    "logger": {name: _any("OUT-017") for name in ("debug", "info", "warning", "warn", "error", "exception",
                                                   "critical", "log")},
    "frame": {name: _Spec("OUT-014", (), (), receiver=True) for name in ("to_csv", "to_excel")},
    # Amendment 3, R9: a path made from the answer, where it acts on a file; the four that take a second path take
    # it from their argument too (a departure named at the gate)
    "path": {**{name: _Spec("OUT-008", (), (), receiver=True)
                for name in ("unlink", "rmdir", "write_text", "write_bytes", "open", "read_text", "read_bytes",
                             "touch", "mkdir", "chmod")},
             **{name: _Spec("OUT-008", (0,), ("target",), receiver=True)
                for name in ("rename", "replace", "symlink_to", "hardlink_to")}},
}
#: Amendment 3, R9: flask's Response is text/html when no type is named (flask/wrappers.py). werkzeug's is
#: text/plain (werkzeug/sansio/response.py, 3.1.8), so it is not here.
_HTML_BY_DEFAULT = frozenset({"flask.Response", "flask.wrappers.Response"})
#: OUT-012: the tools that run what the AI writes, by the top package they come from (Amendment 2, item 2).
_TOOLS = (
    ({"langchain", "langchain_experimental", "langchain_community", "langchain_classic"},
     {"PythonREPLTool", "PythonAstREPLTool", "PythonREPL", "ShellTool", "create_python_agent",
      "create_pandas_dataframe_agent", "create_csv_agent", "create_spark_dataframe_agent", "create_sql_agent",
      "SQLDatabaseToolkit", "SQLDatabaseChain", "QuerySQLDataBaseTool", "QuerySQLDatabaseTool"}),
    ({"llama_index"}, {"PandasQueryEngine"}),
    ({"autogen", "autogen_ext"}, {"LocalCommandLineCodeExecutor"}),
)
_TOOL_TOPS = frozenset().union(*(tops for tops, _ in _TOOLS))
_ADDRESS_PLACES = ("OUT-007", "OUT-009")
_STREAMLIT_TEXT = ("streamlit.markdown", "streamlit.write", "streamlit.caption")


@dataclass
class Answers:
    """What the follower found: the places (finding id, where), and the report's `answer_paths` block."""
    places: list = field(default_factory=list)
    block: dict = field(default_factory=dict)


class _Scope:
    def __init__(self, node, cls=None):
        self.node, self.cls = node, cls
        self.name = None if isinstance(node, ast.Module) else node.name

    def body(self) -> list:
        return self.node.body


_NOT_OWN = (*_DEFS, ast.Lambda)


def _head(node) -> list:
    """L77 rework 1, R7: the parts of a definition that run where it stands: a function's decorators and defaults, a
    class's decorators, bases and keywords."""
    if isinstance(node, ast.ClassDef):
        return [*node.decorator_list, *node.bases, *(k.value for k in node.keywords)]
    a = node.args
    return [*node.decorator_list, *a.defaults, *(d for d in a.kw_defaults if d is not None)]


def _own(stmts, classes: bool = True) -> list:
    """Every node of a scope's own code: not inside a nested function or lambda. A class body is part of it, unless
    ``classes`` is False (L77, H7 (a): a class body's names are its own); a class's decorators, bases and keywords are
    the scope's either way, and (rework 1, R7) so are a nested function's decorators and defaults."""
    out, stack = [], []
    children = stmts
    while True:
        kept = []
        for c in children:
            if not isinstance(c, _NOT_OWN):
                kept.append(c)
            elif not isinstance(c, ast.Lambda):
                kept += _head(c)
        stack.extend(reversed(kept))
        if not stack:
            return out
        node = stack.pop()
        out.append(node)
        if not classes and isinstance(node, ast.ClassDef):         # rework 1, R6: no test when class bodies count
            children = [*node.decorator_list, *node.bases, *node.keywords]
        else:
            children = ast.iter_child_nodes(node)


def _own_defs(stmts, classes: bool = True) -> list:
    """The functions a scope's own code defines (a class body's too, unless ``classes`` is False)."""
    out = [s for s in stmts if isinstance(s, _DEFS)]
    for node in _own(stmts, classes):
        if classes or not isinstance(node, ast.ClassDef):
            out += [c for c in ast.iter_child_nodes(node) if isinstance(c, _DEFS)]
    return out


def _bare(nodes) -> set:
    """L77, H3 (a): the targets of annotations with no value, which bind nothing (by id)."""
    return {id(n.target) for n in nodes if isinstance(n, ast.AnnAssign) and n.value is None}


def _names_in(target) -> set:
    """The names a target binds."""
    return {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}


def _without(guards: frozenset, names) -> frozenset:
    """L77, H8 (a): the guards, less names a lambda's parameters or a comprehension's targets bind anew."""
    return guards - frozenset(names) if guards else guards


def _lambda_names(stmts, other: set) -> frozenset:
    """Rework 2, R13: the names a scope's own code (its class bodies left out, L77's H7 (a)) binds only to lambdas;
    ``other`` names it binds some other way from beyond that code (its parameters, its nonlocal and global names, a
    rebinding from another function). A bare annotation binds nothing (L77, H3 (a))."""
    nodes = _own(stmts, classes=False)
    lam, plain, other = set(), set(), set(other)
    bare = _bare(nodes)
    for n in nodes:
        if isinstance(n, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and n.value is not None:
            for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                if isinstance(t, ast.Name):
                    plain.add(id(t))
                    (lam if isinstance(n.value, ast.Lambda) else other).add(t.id)
    for n in nodes:
        if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load) and id(n) not in plain and id(n) not in bare:
            other.add(n.id)                       # a for, a with, an unpacking, +=, a del
        elif isinstance(n, ast.ClassDef):
            other.add(n.name)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            other.update((a.asname or a.name).split(".")[0] for a in n.names)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            other.add(n.name)
        else:
            other.update(_captures(n, deep=False))
    other.update(d.name for d in _own_defs(stmts, classes=False))
    return frozenset(lam - other)


class _Module:
    """One parsed file as the follower reads it: its import table, its functions, its receivers' kinds. Each is
    read the first time it is needed, so a file no answer reaches costs one name list (S2's base, Amendment 2,
    item 8)."""

    def __init__(self, f, above, full: str):
        self.f, self.rel, self.tree = f, f.rel, f.tree
        self.names = _module_names(f.rel, above)
        self.full = full
        self.is_init = f.rel.endswith("__init__.py")
        # L81 · every name an import binds anywhere in the file: no other root name resolves to an import
        self._imported = frozenset(f.origin) | frozenset(f.plain)
        self._index = None
        self._scopes = None
        self._kinds = None
        self._rebinds: dict = {}
        self._fixed = None
        self._read_free = None
        self._module_names = None
        self._by_def = None
        self._imported_only = None
        self._names: dict = {}
        self._rebound: dict = {}
        self._class_names: dict = {}

    def index(self) -> tuple:
        """(import table, module-level functions, names bound at module level, every function by name, the modules
        imported, by the names the file calls them). L77, H6: the import table holds only the imports outside every
        function and class body (a module-level if, try, with or loop included), in ``ast.walk``'s order."""
        if self._index is None:
            table: dict = {}
            by_name: dict = {}
            modules: set = set()
            for node in ast.walk(self.tree):
                if isinstance(node, _DEFS):
                    by_name.setdefault(node.name, []).append(node)
            queue = collections.deque(self.tree.body)
            while queue:
                node = queue.popleft()
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    self._enter(node, table, modules)
                elif not isinstance(node, (*_DEFS, ast.ClassDef)):
                    queue.extend(ast.iter_child_nodes(node))
            defs: dict = {}
            bound: set = set(table)
            for node in self.tree.body:
                if isinstance(node, (*_DEFS, ast.ClassDef)):
                    bound.add(node.name)
                    if isinstance(node, _DEFS):
                        defs[node.name] = node
                elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                    if isinstance(node, ast.AnnAssign) and node.value is None:
                        continue                                   # L77, H3 (a): binds nothing
                    for t in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                        bound.update(n.id for n in ast.walk(t) if isinstance(n, ast.Name))
            self._index = (table, defs, bound, by_name, frozenset(modules))
        return self._index

    def _enter(self, node, table: dict, modules: set) -> None:
        """An import's names into an import table, and the modules it makes known."""
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    table[a.asname] = a.name
                    modules.add(a.asname)
                else:
                    top = a.name.split(".")[0]
                    table[top] = top
                    parts = a.name.split(".")
                    modules.update(".".join(parts[:i]) for i in range(1, len(parts) + 1))
        else:
            module = self._absolute(node)
            for a in node.names:
                if a.name != "*":
                    table[a.asname or a.name] = f"{module}.{a.name}" if module else a.name

    def names_of(self, scope) -> tuple:
        """L77, H5 and H6: how a function or a class body binds names of its own: (its import table, the modules those
        imports make known, {name: the defs that bind it}, the names bound any other way, its global names, its
        nonlocal names). A parameter, ``=``, ``:=``, a class, a for or with target, an except name and a case capture
        are other ways; a bare annotation binds nothing (H3 (a)). A nested function's or class's own body, a lambda's
        and a comprehension's targets are not the scope's."""
        got = self._names.get(id(scope))
        if got is None:
            table: dict = {}
            modules: set = set()
            defs: dict = {}
            other: set = set()
            declared = {"global": set(), "nonlocal": set()}
            if isinstance(scope, _DEFS):
                a = scope.args
                other.update(p.arg for p in (*a.posonlyargs, *a.args, *a.kwonlyargs,
                                             *(v for v in (a.vararg, a.kwarg) if v is not None)))
            queue = collections.deque(scope.body)
            while queue:
                node = queue.popleft()
                if isinstance(node, _DEFS):
                    defs.setdefault(node.name, []).append(node)
                    queue.extend(_head(node))                     # rework 1, R7: its header runs here
                    continue
                if isinstance(node, ast.ClassDef):
                    other.add(node.name)
                    queue.extend(_head(node))                     # rework 1, R7
                    continue
                if isinstance(node, ast.Lambda) or (isinstance(node, ast.AnnAssign) and node.value is None):
                    continue
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    self._enter(node, table, modules)
                    continue
                if isinstance(node, (ast.Global, ast.Nonlocal)):
                    declared["global" if isinstance(node, ast.Global) else "nonlocal"].update(node.names)
                    continue
                if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
                    other.add(node.id)
                elif isinstance(node, ast.ExceptHandler) and node.name:
                    other.add(node.name)
                else:
                    other.update(_captures(node, deep=False))
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.comprehension):
                        queue.extend((child.iter, *child.ifs))
                    else:
                        queue.append(child)
            got = self._names[id(scope)] = (table, frozenset(modules), defs, frozenset(other),
                                            frozenset(declared["global"]), frozenset(declared["nonlocal"]))
        return got

    def _kind(self, scope, name: str):
        """How ``scope`` binds ``name``: ("import", target, modules), ("def", the def), ("bound",), ("global",),
        ("nonlocal",), or None."""
        table, modules, defs, other, globals_, nonlocals = self.names_of(scope)
        if name in globals_:
            return ("global",)
        if name in nonlocals:
            return ("nonlocal",)
        if name in other or (name in defs and (name in table or len(defs[name]) > 1)):
            return ("bound",)
        if name in defs:
            return ("def", defs[name][0])
        if name in table:
            return ("import", table[name], modules)
        return None

    def lookup(self, at, name: str):
        """L77, H5 and H6: how ``name`` is bound where ``at`` sits: through the class body it is read in, then the
        function and the functions around it, then the module's own imports. ("import", target, modules) through the
        import that binds it there; ("def", the def) for a name a function or class body binds by that one def only;
        ("bound",) for one bound any other way, never read through an import or as a builtin; None for a name none of
        them binds (the module's own other bindings are read as at 002c50e9, by ``bound``)."""
        _, where, parents, classes = self.scopes()
        cls = classes.get(id(at))
        fn = where[id(at)].node
        if cls is not None:                                       # rework 1, R6: nothing to read in no class body
            got = self._kind(cls, name)
            if got is not None and got[0] == "global":
                fn = None
            elif got is not None and got[0] != "nonlocal":
                return got
        while isinstance(fn, _DEFS):
            got = self._kind(fn, name)
            if got is not None and got[0] == "global":
                break
            if got is not None and got[0] != "nonlocal":
                return got
            fn = parents.get(id(fn))
        if name in self.table:
            return ("import", self.table[name], self.index()[4])
        return None

    def free(self, node) -> bool:
        """Is the root name of ``node`` bound by nothing around it, the module's own bindings included: a builtin, if
        Python has one by that name?"""
        root = _chain(node)[0]
        return self.lookup(node, root) is None and root not in self.bound

    def class_names(self, cls) -> frozenset:
        """L77, H7 (a): every name a class body binds (its imports and defs included); rework 1, R2: never one it
        declares ``global`` or ``nonlocal``, whose binding is the module's or the function's. Kept per class (R6)."""
        got = self._class_names.get(id(cls))
        if got is None:
            table, _, defs, other, globals_, nonlocals = self.names_of(cls)
            got = self._class_names[id(cls)] = (other | frozenset(table) | frozenset(defs)) - globals_ - nonlocals
        return got

    def class_of(self, node):
        """L77, H7 (a): the class whose body ``node`` is read or bound in, as that body's own code; None for any other
        code (a method's body, a lambda's, a comprehension's after its first iterable)."""
        return self.scopes()[3].get(id(node))

    def rebound_under(self, fn, kind) -> frozenset:
        """The names a function or a class body declares ``global`` or ``nonlocal`` (``kind``) and rebinds (rework 1,
        R2: a class body nested in it declares its own)."""
        key = (id(fn), kind)
        got = self._rebound.get(key)
        if got is None:
            declared = {n for s in _own(fn.body, classes=False) if isinstance(s, kind) for n in s.names}
            got = self._rebound[key] = frozenset(
                declared & set().union(*(self.rebinds(s) for s in fn.body))) if declared else frozenset()
        return got

    def global_rebinds(self) -> frozenset:
        """The module-level names some function or class body of the file rebinds under ``global`` (rework 1, R2)."""
        key = (id(self.tree), ast.Global)
        if key not in self._rebound:
            self._rebound[key] = frozenset().union(*(
                self.rebound_under(fn, ast.Global) for fn in ast.walk(self.tree) if isinstance(fn, (*_DEFS, ast.ClassDef))))
        return self._rebound[key]

    def nonlocal_rebinds(self, fn) -> frozenset:
        """L77, H3 (b) with rework 1's R2 and R3: the names of ``fn`` that a function or class body nested in it (at any
        depth) rebinds under ``nonlocal``, where no function between them binds the name by anything but
        ``nonlocal`` (a nonlocal name is the nearest function's that binds it; a class body is no such scope)."""
        key = (id(fn), ast.Nonlocal)
        got = self._rebound.get(key)
        if got is None:
            _, where, parents, _ = self.scopes()
            out: set = set()
            for inner in ast.walk(fn):
                if inner is fn or not isinstance(inner, (*_DEFS, ast.ClassDef)):
                    continue
                for name in self.rebound_under(inner, ast.Nonlocal):
                    mid = parents.get(id(inner)) if isinstance(inner, _DEFS) else where[id(inner)].node
                    while mid is not fn and isinstance(mid, _DEFS):
                        kind = self._kind(mid, name)
                        if kind is not None and kind[0] != "nonlocal":
                            break                                 # rework 1, R3: the middle function's own name
                        mid = parents.get(id(mid))
                    if mid is fn:
                        out.add(name)
            got = self._rebound[key] = frozenset(out)
        return got

    def is_module(self, node) -> bool:
        """Is ``node`` a module the file imports, read by the name it imported it as (Amendment 3, R1)? L77, H6: by
        the import that binds that name where ``node`` sits."""
        if not isinstance(node, (ast.Name, ast.Attribute)):
            return False
        chain = _chain(node)
        if chain[0] not in self._imported:
            return False                         # L81 · no import binds the name anywhere in the file
        got = self.lookup(node, chain[0])
        return got is not None and got[0] == "import" and ".".join(chain) in got[2]

    def rebinds(self, stmt) -> frozenset:
        """Every name a statement binds in this scope, its nested blocks included (Amendment 3, R6: from there a guard
        on the name no longer holds). A nested function's or class's own body, a lambda's and a comprehension's
        names are their own."""
        got = self._rebinds.get(id(stmt))
        if got is None:
            names: set = set()
            stack = [stmt]
            while stack:
                node = stack.pop()
                if isinstance(node, (*_DEFS, ast.ClassDef)):
                    names.add(node.name)
                    # L77 rework 1, R7: its header (decorators, defaults; a class's bases and keywords) runs here
                    stack.extend(_head(node))
                    continue
                if isinstance(node, ast.Lambda) or (isinstance(node, ast.AnnAssign) and node.value is None):
                    continue                                       # L77, H3 (a): a bare annotation binds nothing
                if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
                    names.add(node.id)
                elif isinstance(node, (ast.Import, ast.ImportFrom)):
                    names.update((a.asname or a.name).split(".")[0] for a in node.names)
                elif isinstance(node, ast.ExceptHandler) and node.name:
                    names.add(node.name)
                else:
                    names.update(_captures(node, deep=False))
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.comprehension):
                        stack.extend((child.iter, *child.ifs))
                    else:
                        stack.append(child)
            got = self._rebinds[id(stmt)] = frozenset(names)
        return got

    def fixed(self, name: str) -> bool:
        """Amendment 4, R13: is every binding of ``name`` at module level an import, or values written out (alone or
        inside frozenset, set, tuple or list), with no function setting it as a global?"""
        if self._fixed is None:
            good, bad = set(), set()
            values: dict = {}                      # L76 rework 1, R1: every module-level binding's value, by name
            stack = list(self.tree.body)
            while stack:
                node = stack.pop()
                if isinstance(node, (*_DEFS, ast.ClassDef)):
                    bad.add(node.name)             # its body binds its own names; L77 rework 1, R7: its header is here
                    stack.extend(_head(node))
                    continue
                if isinstance(node, ast.Lambda):
                    continue
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    good.update((a.asname or a.name).split(".")[0] for a in node.names)
                    continue
                if isinstance(node, ast.AnnAssign) and node.value is None:
                    continue                               # an annotation alone binds nothing
                if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for t in targets:
                        (good if isinstance(t, ast.Name) and _written_out(node.value, self) else bad).update(
                            n.id for n in ast.walk(t) if isinstance(n, ast.Name))
                        if isinstance(t, ast.Name):
                            values.setdefault(t.id, []).append(node.value)
                    stack.append(node.value)
                    continue
                if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
                    bad.add(node.id)
                elif isinstance(node, ast.ExceptHandler) and node.name:
                    bad.add(node.name)
                else:
                    bad.update(_captures(node, deep=False))
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.comprehension):
                        stack.extend((child.iter, *child.ifs))
                    else:
                        stack.append(child)
            bad.update(self.global_rebinds())             # a function's `global NAME` and its binding of NAME
            fixed = good - bad
            self._fixed = frozenset(fixed - self._changed({n for n in fixed if _CAPITALS.fullmatch(n)}, values))
        return name in self._fixed

    def _changed(self, names: set, values: dict) -> set:
        """L76, G4 with Amendment 6's Q3: the names in capitals bound to a list, set or dict, or imported, that the
        file uses in any way but reading them: on the right of ``in`` or ``not in``, as what a ``for`` goes over, as a
        part of text (an f-string part, ``%``, ``str.format`` on fixed text), as the one argument of fixed text's
        ``.join`` or of one of Python's own functions that only read (:data:`_READ_ONLY`, when the file does not bind
        that name itself). A tuple or a frozenset written out in the file may be used any way."""
        held = {n for n in names if n in self.table or any(self._is_list(v) for v in values.get(n, ()))}
        if not held:
            return set()
        bound = self._bound_anywhere()
        out: set = set()
        for parent in ast.walk(self.tree):
            for child in ast.iter_child_nodes(parent):
                if isinstance(child, ast.Name) and child.id in held and not _reads_only(parent, child, bound):
                    out.add(child.id)
        return out

    def _is_list(self, value) -> bool:
        """Is a module-level binding's value a list, set or dict written out, alone or in list() or set()? (L76 rework
        1, R1: the bindings are every one R13 reads, in a module-level if, try, with, for, while or match too.)"""
        if (isinstance(value, ast.Call) and len(value.args) == 1
                and self.qualname(value.func) in ("builtins.list", "builtins.set")):
            return True
        return isinstance(value, (ast.List, ast.Set, ast.Dict))

    def _bound_anywhere(self) -> frozenset:
        """Every name the file binds anywhere: assignments, functions, classes, parameters and imports (L77, H6: a
        function's or a class body's too; H3 (a): not a bare annotation)."""
        names: set = set(self.table)
        bare = _bare(ast.walk(self.tree))
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load) and id(node) not in bare:
                names.add(node.id)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                names.update((a.asname or a.name).split(".")[0] for a in node.names if a.name != "*")
            elif isinstance(node, (*_DEFS, ast.ClassDef)):
                names.add(node.name)
            elif isinstance(node, ast.arg):
                names.add(node.arg)
        return frozenset(names)

    def enclosing_binds(self, fn, name: str) -> bool:
        """L76, G3 (c): does a function around ``fn`` bind ``name`` or take it as a parameter? A name declared
        ``nonlocal`` is always bound by a function further out, so it is found there."""
        parents = self.scopes()[2]
        outer = parents.get(id(fn))
        while isinstance(outer, _DEFS):
            a = outer.args
            if name in {p.arg for p in (*a.posonlyargs, *a.args, *a.kwonlyargs, *(v for v in (a.vararg, a.kwarg) if v))}:
                return True
            if name in set().union(*(self.rebinds(s) for s in outer.body)):
                return True
            outer = parents.get(id(outer))
        return False

    def imported_only(self) -> frozenset:
        """L76 rework 2, R17: the names a module-level statement imports and the module never binds otherwise; an
        import inside a function binds that function's own name (rework 1, R9 reads these). L77: a class body's
        imports and names are its own (H7 (a)), and a bare annotation binds nothing (H3 (a))."""
        if self._imported_only is None:
            imported, other = set(), set()
            nodes = _own(self.tree.body, classes=False)
            changed = {id(n.target) for n in nodes if isinstance(n, ast.AugAssign)}   # += changes it in place (R7)
            changed |= _bare(nodes)
            for node in nodes:
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    imported.update((a.asname or a.name).split(".")[0] for a in node.names if a.name != "*")
                elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load) and id(node) not in changed:
                    other.add(node.id)
            self._imported_only = frozenset(imported - other)
        return self._imported_only

    def module_names(self) -> frozenset:
        """The names the module binds at its own level (L76, G5 (d): the module's own, when the module is followed)."""
        if self._module_names is None:
            self._module_names = frozenset().union(*(self.rebinds(s) for s in self.tree.body))
        return self._module_names

    def is_view(self, fn) -> bool:
        """L76, G6: is ``fn`` decorated with ``.route``, ``.get``, ``.post``, ``.put``, ``.patch`` or ``.delete`` on a
        name this file binds to ``flask.Flask(...)`` or ``flask.Blueprint(...)``?"""
        return isinstance(fn, _DEFS) and any(
            isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in _ROUTES
            and self.kind(d.func.value) == "flask" for d in fn.decorator_list)

    def read_free(self) -> frozenset:
        """Amendment 4, R20: the names some function or method of this file reads without binding them itself."""
        if self._read_free is None:
            free: set = set()
            for fn in ast.walk(self.tree):
                if not isinstance(fn, _DEFS):
                    continue
                a = fn.args
                bound = {p.arg for p in (*a.posonlyargs, *a.args, *a.kwonlyargs, *(v for v in (a.vararg, a.kwarg) if v))}
                read: set = set()
                stack = list(fn.body)
                while stack:
                    node = stack.pop()
                    if isinstance(node, (*_DEFS, ast.ClassDef)):
                        bound.add(node.name)
                        # L77 rework 1, R7: a nested definition's header runs in this function
                        stack.extend(_head(node))
                        continue
                    if isinstance(node, ast.AnnAssign) and node.value is None:
                        continue                                   # L77, H3 (a): binds nothing, and is not run
                    if isinstance(node, ast.Name):
                        (read if isinstance(node.ctx, ast.Load) else bound).add(node.id)
                    elif isinstance(node, (ast.Import, ast.ImportFrom)):   # L76 rework 2, R17: the function's own
                        bound.update((a.asname or a.name).split(".")[0] for a in node.names)
                    stack.extend(ast.iter_child_nodes(node))
                free |= read - bound
            self._read_free = frozenset(free)
        return self._read_free

    @property
    def table(self) -> dict:
        return self.index()[0]

    @property
    def defs(self) -> dict:
        return self.index()[1]

    @property
    def bound(self) -> set:
        return self.index()[2]

    @property
    def by_name(self) -> dict:
        return self.index()[3]

    def _absolute(self, node: ast.ImportFrom) -> str:
        if not node.level:
            return node.module or ""
        parts = self.full.split(".") if self.full else []
        keep = len(parts) - node.level + (1 if self.is_init else 0)
        base = parts[:max(keep, 0)]
        return ".".join([*base, *([node.module] if node.module else [])])

    def qualname(self, node) -> str | None:
        """The dotted name a call's function or receiver resolves to through this file's imports, or a builtin. L77,
        H5 and H6: through the import that binds its root name where ``node`` sits (:meth:`lookup`); a root name the
        class body, the function or a function around it binds any other way resolves to nothing."""
        if not isinstance(node, (ast.Name, ast.Attribute)):
            return None
        chain = _chain(node)
        root = chain[0]
        if root not in self._imported and root not in _BUILTINS:
            return None                          # L81 · no import binds it and no builtin is named so: not looked up
        got = self.lookup(node, root)
        if got is not None:
            return ".".join([got[1], *chain[1:]]) if got[0] == "import" else None
        if root in _BUILTINS and root not in self.bound and len(chain) == 1:
            return f"builtins.{root}"
        return None

    def scopes(self):
        """The module and each function, with the class a method sits in; which scope each node is in; the function
        or module around each function; and (L77, H7 (a)) the class whose body each node is that body's own code in."""
        if self._scopes is None:
            scopes, of = [_Scope(self.tree)], {}
            for node in ast.walk(self.tree):
                if isinstance(node, ast.ClassDef):
                    for child in node.body:
                        if isinstance(child, _DEFS):
                            of[id(child)] = node
            scopes += [_Scope(n, of.get(id(n))) for n in ast.walk(self.tree) if isinstance(n, _DEFS)]
            # Every node has a scope: a function's body is its own, its decorators, defaults and annotations are the
            # code's around it, and so is a lambda's body (a lambda is not followed). Without a stack of calls, so a
            # tree as deep as the parse allows is fine. A class body's own code sees the class's names; a method's
            # body, a lambda's body and a comprehension's parts but its first iterable do not (Python's own scopes).
            by_def = {id(s.node): s for s in scopes[1:]}
            where, parents, classes, first = {}, {}, {}, {}
            stack = [(child, scopes[0], None) for child in ast.iter_child_nodes(self.tree)]
            while stack:
                node, scope, cls = stack.pop()
                where[id(node)] = scope
                if cls is not None:
                    classes[id(node)] = cls
                if isinstance(node, _DEFS):
                    parents[id(node)] = scope.node            # L76, G3 (c): the function around it, or the module
                    inner, body = by_def[id(node)], {id(s) for s in node.body}
                    stack.extend((c, inner, None) if id(c) in body else (c, scope, cls)
                                 for c in ast.iter_child_nodes(node))
                elif isinstance(node, ast.ClassDef):
                    body = {id(s) for s in node.body}
                    stack.extend((c, scope, node if id(c) in body else cls) for c in ast.iter_child_nodes(node))
                elif isinstance(node, ast.Lambda):
                    stack.extend((c, scope, None if c is node.body else cls) for c in ast.iter_child_nodes(node))
                elif isinstance(node, _COMPS):
                    first[id(node.generators[0].iter)] = cls
                    stack.extend((c, scope, None) for c in ast.iter_child_nodes(node))
                else:
                    stack.extend((c, scope, first.pop(id(c), cls)) for c in ast.iter_child_nodes(node))
            self._scopes = (scopes, where, parents, classes)
        return self._scopes

    def scope_of(self, node) -> _Scope:
        return self.scopes()[1][id(node)]

    def scope_of_def(self, node):
        """The scope a function's own body is, or None (the module, or no node)."""
        if self._by_def is None:
            self._by_def = {id(s.node): s for s in self.scopes()[0][1:]}
        return self._by_def.get(id(node))

    def kinds(self) -> dict:
        """What each name (or ``self.x``) holds when a constructor of :data:`_KINDS` made it, file-wide."""
        if self._kinds is None:
            self._kinds = {}
            bindings = []
            for node in ast.walk(self.tree):
                if isinstance(node, ast.Assign):
                    bindings += [(t, node.value) for t in node.targets]
                elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
                    bindings.append((node.target, node.value))
                elif isinstance(node, (ast.With, ast.AsyncWith)):
                    bindings += [(i.optional_vars, i.context_expr) for i in node.items if i.optional_vars is not None]
            for _ in range(3):                    # a sheet is made from a book made earlier
                for target, value in bindings:
                    if isinstance(target, (ast.Name, ast.Attribute)):
                        try:
                            kind = self.kind(value)
                        except RecursionError:    # R16: a binding too deep to read holds nothing; the rest are read
                            continue
                        name = ".".join(_chain(target))
                        if kind and not name.startswith("?"):
                            self._kinds[name] = kind
        return self._kinds

    def kind(self, node) -> str | None:
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = ".".join(_chain(node))
            if self._kinds is not None and name in self._kinds:
                return self._kinds[name]
            if isinstance(node, ast.Attribute) and node.attr == "active" and self.kind(node.value) == "openpyxl.book":
                return "openpyxl.sheet"
            return None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):     # R9: a path built with /
            while isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                node = node.left                                              # R16: read without recursion
            return "path" if self.kind(node) == "path" else None
        if isinstance(node, ast.Subscript):                                   # R9: a sheet by its name
            return "openpyxl.sheet" if self.kind(node.value) == "openpyxl.book" else None
        if isinstance(node, ast.Call):
            made = _KINDS.get(self.qualname(node.func) or "")
            if made:
                return made
            if isinstance(node.func, ast.Attribute):
                owner = self.kind(node.func.value)
                if owner == "openpyxl.book" and node.func.attr == "create_sheet":
                    return "openpyxl.sheet"
                if owner == "xlsxwriter.book" and node.func.attr == "add_worksheet":
                    return "xlsxwriter.sheet"
                if owner == "path" and node.func.attr == "joinpath":         # L76, G7 (b): as / does
                    return "path"
        return None


class _Follower:
    def __init__(self, files, calls_by_file: dict, paths, above):
        self.calls_by_file = calls_by_file
        self.paths = dict(paths)
        self.modules: list = []
        self.by_module: dict = {}
        self.by_file: dict = {}
        for f in files:
            parts = [*above, *f.rel[:-3].split("/")]
            if parts and parts[-1] == "__init__":
                parts = parts[:-1]
            # L81 · one module per parsed file and name, kept on the file: the inputs follower reads the same tables,
            # which are the tree's own (its scopes, names and kinds), never a follower's
            made = f.__dict__.setdefault("_followed_as", {})
            key = ".".join(parts)
            m = made.get(key)
            if m is None:
                m = made[key] = _Module(f, above, key)
            self.modules.append(m)
            self.by_file[id(f)] = m
            for name in m.names:
                self.by_module.setdefault(name, m)
        self.places: dict = {}
        self.checked: set = set()
        self.marked: set = set()
        self.stopped: dict = {reason: set() for reason in STOPPED}
        self._marks: dict = {}
        self._dry: dict = {}
        self._into: set = set()
        self._back: set = set()
        self._named = None                       # L81 · the scanned folder's calls by the name they call, once

    # ── the project's own functions (D2) ──────────────────────────────────────────────────────────────────────
    def project(self, qual: str):
        """The project module a dotted name lies in, and the rest of the name; None outside the scanned folder."""
        parts = qual.split(".")
        for i in range(len(parts) - 1, 0, -1):
            m = self.by_module.get(".".join(parts[:i]))
            if m is not None:
                return m, parts[i:]
        return None

    def function(self, mod: _Module, call: ast.Call, scope: _Scope):
        """The project function a call names, found by one of D2's ways: (module, def, called on self) or None."""
        func = call.func
        if isinstance(func, ast.Name):
            got = mod.lookup(func, func.id)              # L77, H5 and H6: by where the call sits
            if got is not None and got[0] == "import":
                found = self.project(got[1])
                if found and len(found[1]) == 1 and found[1][0] in found[0].defs:
                    return found[0], found[0].defs[found[1][0]], False
                return None
            if got is not None:
                # a def the function, a function around it or the class body binds is what the name holds; any other
                # binding is no project function of that name (Amendment 11, Q4 (a))
                return (mod, got[1], False) if got[0] == "def" else None
            if func.id in mod.defs:
                return mod, mod.defs[func.id], False
            defs = mod.by_name.get(func.id, [])
            return (mod, defs[0], False) if len(defs) == 1 and func.id not in mod.bound else None
        if isinstance(func, ast.Attribute):
            if isinstance(func.value, ast.Name) and func.value.id == "self" and scope.cls is not None:
                for child in scope.cls.body:
                    if isinstance(child, _DEFS) and child.name == func.attr:
                        return mod, child, not _static(child)       # R19: a static method has no self
                return None
            qual = mod.qualname(func.value)
            target = self.by_module.get(qual) if qual else None
            if target is not None and func.attr in target.defs:
                return target, target.defs[func.attr], False
        return None

    def outside(self, mod: _Module, call: ast.Call) -> bool:
        """Is the call a function imported from outside the scanned folder?"""
        if not isinstance(call.func, (ast.Name, ast.Attribute)):
            return False
        got = mod.lookup(call.func, _chain(call.func)[0])     # L77, H6: the import that binds it where it sits
        if got is None or got[0] != "import":
            return False
        qual = mod.qualname(call.func)
        return qual is not None and self.project(qual) is None and qual not in self.by_module

    # ── the runs ──────────────────────────────────────────────────────────────────────────────────────────────
    def run(self, mod: _Module, scope: _Scope, sources: set, env: dict, level, call: tuple) -> "_Run":
        """A run of this follower's kind: L81's inputs follower makes its own on the same steps."""
        return _Run(self, mod, scope, sources, env, level, call)

    def origin(self, f, node) -> None:
        mod = self.module(f)
        self.run(mod, mod.scope_of(node), {id(node)}, {}, 0, (f.rel, node.lineno)).go(record=True)

    def module(self, f) -> _Module:
        return self.by_file[id(f)]

    def returned(self, mod: _Module, fn, states: dict, call: tuple):
        """What a function one step in returns, given what its parameters hold (followed, never recorded)."""
        key = (id(fn), tuple(sorted(states.items())), call)
        if key not in self._dry:
            self._dry[key] = _NONE                  # a function that calls itself returns nothing new
            scope = next(s for s in mod.scopes()[0] if s.node is fn)
            self._dry[key] = self.run(mod, scope, set(), states, 1, call).go(record=False)
        return self._dry[key]

    def into(self, mod: _Module, fn, states: dict, call: tuple) -> None:
        key = (id(fn), tuple(sorted(states.items())), call)
        if key not in self._into:
            self._into.add(key)
            scope = next(s for s in mod.scopes()[0] if s.node is fn)
            self.run(mod, scope, set(), states, 1, call).go(record=True)

    def back(self, mod: _Module, scope: _Scope, call: tuple) -> None:
        """One step back: each call of the function holding the AI call, in the scanned folder, is an answer there."""
        fn = scope.node
        if (id(fn), call) in self._back or not isinstance(fn, _DEFS):
            return
        self._back.add((id(fn), call))
        by_module: dict = {}
        for m, node in self.named().get(fn.name, ()):
            caller = m.scope_of(node)
            found = self.function(m, node, caller)
            if found is not None and found[1] is fn and caller.node is not fn:
                callers = by_module.setdefault(id(m), (m, {}))[1]
                callers.setdefault(id(caller.node), (caller, set()))[1].add(id(node))
        for m, callers in by_module.values():
            for caller, ids in callers.values():
                self.run(m, caller, ids, {}, "back", call).go(record=True)

    def named(self) -> dict:
        """L81 · each call of the folder by the name it calls, in file and call order, read once (L82: the inputs
        follower judges a file a caller names by the same index)."""
        if self._named is None:
            self._named = {}
            for m in self.modules:
                for node in self.calls_by_file.get(m.rel, ()):
                    func = node.func
                    named = (func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute)
                             else None)
                    if named is not None:
                        self._named.setdefault(named, []).append((m, node))
        return self._named

    # ── what is kept ──────────────────────────────────────────────────────────────────────────────────────────
    def is_marked(self, mod: _Module, line: int) -> bool:
        if mod.rel not in self._marks:
            lines = set()
            try:
                with tokenize.open(self.paths[mod.rel]) as fh:
                    for tok in tokenize.generate_tokens(fh.readline):
                        if tok.type == tokenize.COMMENT and tok.string.rstrip().endswith(MARK):
                            lines.add(tok.start[0])
            except (OSError, SyntaxError, UnicodeDecodeError, KeyError, tokenize.TokenError):
                pass
            self._marks[mod.rel] = lines
        return line in self._marks[mod.rel]

    def tools(self) -> None:
        """OUT-012: a tool that runs what the AI writes, from its import alone; no answer needed."""
        for mod in self.modules:
            if not (mod.f.imports & _TOOL_TOPS):
                continue
            for node in self.calls_by_file.get(mod.rel, ()):
                qual = mod.qualname(node.func) or ""
                parts = qual.split(".")
                if not any(parts[0] in tops and parts[-1] in names for tops, names in _TOOLS) or len(parts) < 2:
                    continue
                if self.is_marked(mod, node.lineno):
                    self.marked.add((mod.rel, node.lineno))
                    continue
                where = {"file": mod.rel, "line": node.lineno}
                scope = mod.scope_of(node)
                if scope.name is not None:
                    where["function"] = scope.name
                self.places[("OUT-012", *where.values())] = ("OUT-012", where)

    def result(self, calls: int) -> Answers:
        def order(item):
            fid, w = item
            return w["file"], w["line"], w.get("call_file", ""), w.get("call_line", 0), fid
        places = sorted(self.places.values(), key=order)
        reached = sum(fid != "OUT-012" for fid, _ in places)
        block = {"calls": calls, "reached": reached, "checked": len(self.checked), "marked": len(self.marked),
                 "stopped": {reason: len(self.stopped[reason]) for reason in STOPPED}}
        return Answers(places=places, block=block)


class _Run:
    """One scope followed for one AI call: at the call's own function (level 0), one step in (1), or one step back."""

    def __init__(self, follower: _Follower, mod: _Module, scope: _Scope, sources: set, env: dict, level, call: tuple):
        self.F, self.mod, self.scope = follower, mod, scope
        self.sources, self.level, self.call = sources, level, call
        self.env: dict = dict(env)
        own = _own(scope.body(), classes=False)
        self.globals = {n for node in own if isinstance(node, ast.Global) for n in node.names}
        self.nonlocals = {n for node in own if isinstance(node, ast.Nonlocal) for n in node.names}
        self.lambdas: dict = {}                   # L76, G7 (c): the lambdas bound to each name (or class name) here
        self._calling: dict = {}                  # rework 1, R3: the lambdas being read, so one calling itself stops;
        #                                           L77, H1 (b): each with the token of its reading
        self._token = 0
        self._deps: list = []                     # H1 (b): for each reading under way, the readings it rests on
        self._gen = 0                             # rework 2, R12: moves on whenever the scope's names change
        self._lambda_values: dict = {}            # (lambda, what its parameters hold) -> (generation, value, rests on)
        self._lambda_walks: dict = {}             # (lambda, what its parameters hold) -> (generation, rests on)
        self._lambda_only = None
        self._in_lambda = 0                       # rework 2, R16: a := inside a lambda binds the lambda's own name
        self.returns = _NONE
        self.record = False
        self._own_names = None
        self._own_locals = None
        self._assigned = None
        self._in_class = 0
        self.firsts = self._firsts()
        self._classes = mod.scopes()[3]           # rework 1, R6: the class each node's code is read in
        mod.kinds()

    def _firsts(self) -> frozenset:
        """L76, G5 (c): a method's first parameter (self, cls) is never filled; nor (rework 1, R11), in a function
        nested inside a method, that method's first parameter read as a free name."""
        out: set = set()
        scope = self.scope
        while scope is not None and isinstance(scope.node, _DEFS):
            fn = scope.node
            positional = [*fn.args.posonlyargs, *fn.args.args]
            if scope.cls is not None and positional and not _static(fn):
                if scope is self.scope or positional[0].arg not in self.own_names():
                    out.add(positional[0].arg)
            scope = self.mod.scope_of_def(self.mod.scopes()[2].get(id(fn)))
        return frozenset(out)

    def go(self, record: bool):
        own = _own(self.scope.body())
        bindings = [n for n in own if isinstance(n, _BINDS) or self.fills_a_name(n)]
        for _ in range(len(bindings) + 2):        # flow-insensitive: until nothing new is bound
            before = (dict(self.env), sum(map(len, self.lambdas.values())))
            for node in bindings:
                self.bind_node(node)
            if (self.env, sum(map(len, self.lambdas.values()))) == before:
                break
        self.record = record
        self.returns = _NONE
        self.block(self.scope.body(), frozenset())
        if record and isinstance(self.scope.node, ast.Module):
            # R20: an answer kept at module level that a function of this file reads is not followed there
            # (a class body's own names, keyed by their class, are never among them: L77, H7 (a))
            for name in sorted(n for n, s in self.env.items() if s and n in self.mod.read_free()):
                self.F.stopped[_STORED].add((self.mod.rel, "global", name))
        if record and self.level == 0 and self.returns:
            self.F.back(self.mod, self.scope, self.call)
        return self.returns

    def fills_a_name(self, node) -> bool:
        """R18: ``name.append(...)`` and its kin, on a name: a binding of that name; never a method's first parameter
        (L76, G5 (c)). On a parameter, a name of a function around it or a global, it is also counted as stored
        (:meth:`stores_outside`)."""
        return self.filled(node) is not None

    def filled(self, node):
        """The name a fill puts its arguments into, and those arguments: ``name.append(v)`` and its kin, or (rework 1,
        R6) ``list.append(name, v)`` and its kin; None for any other call, or a first parameter never filled."""
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _FILLS):
            return None
        on, args = node.func.value, self.args_of(node)
        if isinstance(on, ast.Name) and on.id in _TYPES and self.mod.free(on) and node.args:
            on, args = node.args[0], args[1:]
        if not isinstance(on, ast.Name) or self.mod.is_module(on) or on.id in self.firsts:
            return None
        return on, args

    def stores_outside(self, target) -> bool:
        """L76, G5 (d): a fill or an item assignment whose target is not a name the followed function binds itself: a
        parameter, a name of a function around it, a nonlocal or global name, a module-level name it does not bind,
        an attribute or an item. A list, tuple, set or dict written at the call holds nothing past it."""
        if isinstance(target, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
            return False
        return not isinstance(target, ast.Name) or target.id not in self.own_locals()

    def own_locals(self) -> frozenset:
        """The names the followed code binds itself: not its parameters, nor its nonlocal or global names; at module
        level, the module's own, not the names it imports (rework 1, R9: their objects belong to another module)."""
        if self._own_locals is None:
            fn = self.scope.node
            if isinstance(fn, ast.Module):
                self._own_locals = self.mod.module_names() - self.mod.imported_only()
            else:
                a = fn.args
                params = {p.arg for p in (*a.posonlyargs, *a.args, *a.kwonlyargs,
                                          *(v for v in (a.vararg, a.kwarg) if v is not None))}
                self._own_locals = frozenset(self.own_names() - params - self.globals - self.nonlocals)
        return self._own_locals

    # ── binding ───────────────────────────────────────────────────────────────────────────────────────────────
    def bind_node(self, node) -> None:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                self.bind(t, self.state(node.value), node.value)
            if isinstance(node.value, ast.Lambda):
                self.lambda_bound(node.targets, node.value)
        elif isinstance(node, ast.AugAssign):
            self.bind(node.target, self.state(node.value))
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
            if node.value is not None:
                self.bind(node.target, self.state(node.value), node.value)
                if isinstance(node.value, ast.Lambda):
                    self.lambda_bound([node.target], node.value)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            self.bind(node.target, _undone(self.state(node.iter)))     # G1: item by item undoes an escape
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    self.bind(item.optional_vars, self.state(item.context_expr))
        elif isinstance(node, ast.Call):            # R18: name.append(answer) puts the answer in the name
            on, args = self.filled(node)
            self.put(self.env, self._key(on), self.union(args, None, frozenset()))
        else:                                       # match: every name a case captures takes the subject's (R7)
            s = self.state(node.subject)
            if s:
                for case in node.cases:
                    for name in _captures(case.pattern):
                        self.put(self.env, self._key(case.pattern, name), s)

    def _key(self, node, name: str | None = None):
        """L77, H7 (a): where a name read or bound at ``node`` is kept: under its class, (the class, the name), when it
        sits in that class body's own code and the class body binds it; else under the name."""
        name = node.id if name is None else name
        cls = self._classes.get(id(node))
        if cls is None:                                           # rework 1, R6: no class reading out of one
            return name
        return (id(cls), name) if name in self.mod.class_names(cls) else name

    def put(self, env: dict, name: str, s: frozenset) -> None:
        """A name takes what ``s`` holds too. A change to the scope's own names ends every remembered lambda reading
        (rework 2, R12: the generation moves on)."""
        if s:
            old = env.get(name, _NONE)
            if not s <= old:
                env[name] = old | s
                if env is self.env:
                    self._gen += 1

    def lambda_bound(self, targets, node: ast.Lambda) -> None:
        """L76, G7 (c): a lambda bound to a name in this scope; a call of that name here is read in the lambda's body
        (:meth:`lambda_args`)."""
        for t in targets:
            if isinstance(t, ast.Name):
                known = self.lambdas.setdefault(self._key(t), [])
                if all(n is not node for n in known):
                    known.append(node)
                    self._gen += 1

    def lambda_only(self, key) -> bool:
        """Rework 2, R13: is the name (``key``: a name, or a class body's (class, name)) followed as a lambda: bound in
        this scope (or that class body), every binding of it a lambda, and not a parameter, nonlocal or global name?
        L77: a bare annotation is no binding (H3 (a)); a function nested here that rebinds the name under
        ``nonlocal``, or for a module-level name any function of the file that rebinds it under ``global``, is another
        binding (H3 (b)); a class body's names are its own (H7 (a))."""
        if self._lambda_only is None:
            fn = self.scope.node
            other = set(self.globals | self.nonlocals)
            if isinstance(fn, _DEFS):
                a = fn.args
                other.update(p.arg for p in (*a.posonlyargs, *a.args, *a.kwonlyargs,
                                             *(v for v in (a.vararg, a.kwarg) if v is not None)))
                other.update(self.mod.nonlocal_rebinds(fn))       # rework 1, R2 and R3
            else:
                other.update(self.mod.global_rebinds())
            only = set(_lambda_names(self.scope.body(), other))
            for cls in _own(self.scope.body()):
                if isinstance(cls, ast.ClassDef):
                    only.update((id(cls), name) for name in _lambda_names(cls.body, set()))
            self._lambda_only = frozenset(only)
        return key in self._lambda_only

    def lambda_args(self, node: ast.Lambda, call: ast.Call, overlay, guards) -> dict:
        """What each parameter of a lambda holds at a call: what its argument holds (rework 1, R3), else what its
        default holds (as R10 reads it), else nothing. The arguments only when they can be matched (no * or **)."""
        a = node.args
        positional = [*a.posonlyargs, *a.args]
        defaults = dict(zip([p.arg for p in positional[len(positional) - len(a.defaults):]], a.defaults))
        defaults.update({p.arg: d for p, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None})
        given = {} if _spread(call) else self.parameters(call, node, False, overlay, guards)
        return {p.arg: given[p.arg] if p.arg in given else self.state(defaults[p.arg]) if p.arg in defaults else _NONE
                for p in (*positional, *a.kwonlyargs, *(v for v in (a.vararg, a.kwarg) if v is not None))}

    def lambda_value(self, call: ast.Call, overlay, guards) -> frozenset:
        """L76, G7 (c) with rework 1's R3: a call of a lambda bound in this scope holds what its body holds; read once
        for each set of what its parameters hold while the scope's names stand (rework 2, R12). L77, H1: the lambda is
        marked as being read before its parameters are worked out (a), and a reading that skipped another lambda under
        way is kept only while that lambda's reading lasts (b)."""
        out = _NONE
        for node in self.lambdas[self._key(call.func)]:
            if self._skip(node):
                continue                          # a lambda that calls itself is read once
            token = self._begin(node)
            fresh = False
            try:
                args = self.lambda_args(node, call, overlay, guards)
                key = (id(node), tuple(sorted(args.items())))
                known = self._lambda_values.get(key)
                if known is not None and known[0] == self._gen and self._holds(known[2]):
                    s = known[1]
                    self._used(known[2])
                else:
                    s, fresh = self.state(node.body, args), True
            finally:
                rests = self._end(node, token)
            if fresh:
                self._lambda_values[key] = (self._gen, s, rests)
            out = out | s
        return out

    def lambda_walk(self, call: ast.Call, overlay, guards) -> None:
        """Rework 1, R3: a call of a lambda bound in this scope, with the answer, walks the lambda's body for its places,
        each parameter holding what its argument holds; once for each set of those while the scope's names stand
        (rework 2, R12). L77, H1: as :meth:`lambda_value` reads."""
        for node in self.lambdas[self._key(call.func)]:
            if self._skip(node):
                continue
            token = self._begin(node)
            walked = False
            try:
                args = self.lambda_args(node, call, overlay, guards)
                key = (id(node), tuple(sorted(args.items())))
                known = self._lambda_walks.get(key)
                if known is not None and known[0] == self._gen and self._holds(known[1]):
                    self._used(known[1])
                else:
                    walked = True
                    self._in_lambda += 1
                    try:
                        self.walk(node.body, frozenset(), args)
                    finally:
                        self._in_lambda -= 1
            finally:
                rests = self._end(node, token)
            if walked:
                self._lambda_walks[key] = (self._gen, rests)

    def _skip(self, node) -> bool:
        """Rework 1, R3: a lambda whose reading is under way is skipped. L77, H1 (b): every reading under way that skips
        it rests on that reading, and is kept only while it lasts."""
        token = self._calling.get(id(node))
        if token is None:
            return False
        if self._deps:
            self._deps[-1].add((id(node), token))
        return True

    def _begin(self, node) -> int:
        """L77, H1 (a): a lambda marked as being read, with a token of its own, before anything of it is worked out."""
        self._token += 1
        self._calling[id(node)] = self._token
        self._deps.append(set())
        return self._token

    def _end(self, node, token) -> frozenset:
        """H1 (b): the readings this one rests on, itself left out; the reading around it rests on them too."""
        del self._calling[id(node)]
        rests = frozenset(self._deps.pop() - {(id(node), token)})
        self._used(rests)
        return rests

    def _used(self, rests) -> None:
        if rests and self._deps:
            self._deps[-1] |= rests

    def _holds(self, rests) -> bool:
        """H1 (b): is every reading a remembered one rests on still under way?"""
        return all(self._calling.get(i) == token for i, token in rests)

    def bind(self, target, s: frozenset, value=None, into=None) -> None:
        env = self.env if into is None else into
        if isinstance(target, ast.Name):
            self.put(env, self._key(target) if into is None else target.id, s)
        elif isinstance(target, (ast.Tuple, ast.List)):
            pairs = (isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts)
                     and not any(isinstance(e, ast.Starred) for e in (*value.elts, *target.elts)))
            for i, t in enumerate(target.elts):
                self.bind(t, self.state(value.elts[i]) if pairs else s, None, into)
        elif isinstance(target, ast.Starred):
            self.bind(target.value, s, None, into)
        elif (isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name) and into is None
              and target.value.id not in self.firsts):
            self.bind(target.value, s)            # a container that holds the answer (never self, G5 (c))

    # ── what a value holds ────────────────────────────────────────────────────────────────────────────────────
    def state(self, node, overlay=None, guards=frozenset()) -> frozenset:
        if node is None:
            return _NONE
        if id(node) in self.sources:
            return _IS_RAW
        if isinstance(node, ast.Name):
            # L77, H8 (a): a guard holds a lambda's parameter and a comprehension's target too; an outer guard on the
            # same name never reaches them (walk and comprehension take their names out of the guards)
            if overlay and node.id in overlay:
                s = overlay[node.id]
            else:
                key = self._key(node)
                s = self.env.get(key, _NONE)
                if key is not node.id:
                    # rework 1, R1: a class body's read of a name it sets holds what the name holds around the class
                    # too (Python reads it there until the class body has set it)
                    s = s | self.env.get(node.id, _NONE)
            return _IS_CHECKED if s and node.id in guards else s
        if isinstance(node, ast.Attribute):
            if node.attr == "name" and self.is_path(node.value):
                return _narrow(self.state(node.value, overlay, guards), _FILE)
            return _undone(self.state(node.value, overlay, guards))          # G1: an attribute of it
        if isinstance(node, (ast.Subscript, ast.Starred)):
            return _undone(self.state(node.value, overlay, guards))          # G1: an index, a slice, its items
        if isinstance(node, (ast.Await, ast.NamedExpr)):
            return self.state(node.value, overlay, guards)
        if isinstance(node, ast.FormattedValue):                              # G1: !r, !s, !a or a format spec
            s = self.state(node.value, overlay, guards)
            return _undone(s) if node.conversion != -1 or node.format_spec is not None else s
        if isinstance(node, ast.JoinedStr) or (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)):
            return self.union(_parts(node, whole=True), overlay, guards)      # each part whole (G1)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            return self.formatted(node, overlay, guards)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div) and self.is_path(node):
            return self.union((node.left, node.right), overlay, guards)      # Amendment 6, Q1: a path's / keeps
        if isinstance(node, ast.BinOp):
            return _undone(self.union((node.left, node.right), overlay, guards))
        if isinstance(node, ast.BoolOp):
            return self.union(node.values, overlay, guards)
        if isinstance(node, ast.IfExp):                                       # L77, H8 (a)
            return self.state(node.body, overlay, self.if_guards(node, guards)) | self.state(node.orelse, overlay, guards)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return self.union(node.elts, overlay, guards)
        if isinstance(node, ast.Dict):
            return self.union([*(k for k in node.keys if k is not None), *node.values], overlay, guards)
        if isinstance(node, _COMPS):
            inner, inside = self.comprehension(node, overlay, guards)
            parts = (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)
            return self.union(parts, inner, inside)
        if isinstance(node, ast.Call):
            return self.call_state(node, overlay, guards)
        return _NONE

    def union(self, nodes, overlay, guards) -> frozenset:
        out = _NONE
        for n in nodes:
            out = out | self.state(n, overlay, guards)
        return out

    def formatted(self, node: ast.BinOp, overlay, guards) -> frozenset:
        """``"text %s" % value`` (G1): a value keeps its escape only through exactly ``%s``; another directive, a
        named field, a format this cannot read or one that is not fixed text undoes it."""
        values = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        plain = _percent_plain(node.left.value) if _text(node.left) else None
        left = self.state(node.left, overlay, guards)
        if plain is None or len(plain) != len(values) or any(isinstance(v, ast.Starred) for v in values):
            return left | _undone(self.union(values, overlay, guards))
        out = left
        for value, keep in zip(values, plain):
            s = self.state(value, overlay, guards)
            out = out | (s if keep else _undone(s))
        return out

    def comprehension(self, node, overlay, guards) -> tuple:
        """(what each name a comprehension's targets bind holds, the guards that still hold inside it: L77, H8 (a), a
        target is a name of its own)."""
        inner = dict(overlay or {})
        for gen in node.generators:
            s = _undone(self.state(gen.iter, inner, guards))                    # G1: item by item
            inner.update(dict.fromkeys(_names_in(gen.target), _NONE))           # L77, H5: its own, whatever they hold
            self.bind(gen.target, s, None, inner)
            guards = _without(guards, _names_in(gen.target))
        return inner, guards

    def if_guards(self, node: ast.IfExp, guards: frozenset) -> frozenset:
        """L77, H8 (a): the guards a one-line ``if``'s first part takes, as an ``if`` statement's body does: its test's
        fixed list or literal, unless the first part gives the name a new value (a test ``_guard`` reads binds none)."""
        name = _guard(node.test, self.fixed_list)
        if name is None or name in self.mod.rebinds(node.body):
            return guards
        return guards | {name}

    def args_of(self, call: ast.Call) -> list:
        return [*call.args, *(k.value for k in call.keywords)]

    def call_state(self, call: ast.Call, overlay, guards) -> frozenset:
        qual = self.qual(call.func, overlay) or ""
        args = self.args_of(call)
        if qual in _CHECKS:
            return _IS_CHECKED if self.union(args, overlay, guards) else _NONE
        if qual in _ESCAPES:
            return _narrow(self.union(args, overlay, guards), _ESCAPES[qual])
        if qual == _JOINS_PATHS:
            return self.union(args, overlay, guards)                   # Amendment 6, Q1: each part kept whole
        if qual in _MADE_BY:
            return _undone(self.union(args, overlay, guards))          # G1: any call that is not a check
        if qual == "builtins.getattr" and len(call.args) >= 2:
            # R18: getattr with a fixed name carries what it is called on; L76, G5 (e): its default, whatever the name
            s = self.state(call.args[0], overlay, guards) if _text(call.args[1]) else _NONE
            return _undone(s | self.union(call.args[2:3], overlay, guards))
        if (isinstance(call.func, ast.Name) and self._key(call.func) in self.lambdas
                and not (overlay and call.func.id in overlay)):
            # L76, G7 (c): read, not an unknown call; rework 2, R13: as a lambda only when the name is never anything
            # else; L77, H2: otherwise what the lambdas hold, every check undone (the name may hold what a caller gave)
            s = self.lambda_value(call, overlay, guards)
            return s if self.lambda_only(self._key(call.func)) else (_IS_RAW if s else _NONE)
        if self.level == 0 and not self.shadowed(call.func, overlay):  # L76, G5 (b): found before the names of (a)
            found = self.F.function(self.mod, call, self.scope)
            if found is not None:
                if found[1] is self.scope.node:
                    return _NONE
                states = self.parameters(call, found[1], found[2], overlay, guards)
                return self.F.returned(found[0], found[1], states, self.call) if states else _NONE
        receiver, rest, name = self.receiver(call, overlay)
        if receiver is not None and name == "joinpath" and self.is_path(receiver):
            return self.union((receiver, *rest), overlay, guards)    # L76, G7 (b): as / does, parts kept whole
        if receiver is not None and name in _CARRIERS:
            s = _undone(self.state(receiver, overlay, guards))         # G1: a method called on it
            carries = _CARRIERS[name]
            if carries == "all":
                more = self.union(rest, overlay, guards)
                # G1: what fixed text joins (Amendment 6, Q1) or formats with plain fields keeps each item whole
                whole = _text(receiver) and (name == "join" or (name == "format" and _plain_format(receiver.value)))
                s = s | (more if whole else _undone(more))
            elif carries == "rest":                                    # R18: a default, not the key
                s = s | _undone(self.union(rest[1:], overlay, guards))
            return s
        return _NONE

    def receiver(self, call: ast.Call, overlay=None) -> tuple:
        """(what a method is called on, its arguments, its name); (None, the arguments, None) for anything but a
        method, or a function of a module the file imports (Amendment 3, R1: ``shlex.split`` is no ``str.split``).
        L76, G5 (a): ``str.<method>(x)``, ``bytes.``, ``dict.`` and ``list.`` take ``x`` as what they are called on.
        L77, H5: each name read where the call sits, never the module or the type a name the code binds is named
        after."""
        func, args = call.func, self.args_of(call)
        if not isinstance(func, ast.Attribute) or (not self.shadowed(func.value, overlay)
                                                   and self.mod.is_module(func.value)):
            return None, args, None
        on = func.value
        if (isinstance(on, ast.Name) and on.id in _TYPES and self.free(on, overlay) and call.args
                and (func.attr in _CARRIERS or func.attr in _READS or func.attr in _FILLS)):
            return call.args[0], args[1:], func.attr
        return on, args, func.attr

    def shadowed(self, node, overlay) -> bool:
        """L77, H5 (Amendment 11, Q4 (b)): is the root name of ``node`` a lambda's parameter or a comprehension's
        target here, so no import, builtin or project function of that name?"""
        return bool(overlay) and isinstance(node, (ast.Name, ast.Attribute)) and _chain(node)[0] in overlay

    def qual(self, node, overlay) -> str | None:
        """L77, H5: the qualified name of ``node`` where it sits (:meth:`_Module.qualname`); none for a name a lambda
        or a comprehension around it binds."""
        return None if self.shadowed(node, overlay) else self.mod.qualname(node)

    def free(self, node, overlay=None) -> bool:
        """L77, H5: is the root name of ``node`` bound by nothing around it, so Python's own when it has one?"""
        return not self.shadowed(node, overlay) and self.mod.free(node)

    def written_out(self, node, overlay) -> bool:
        """L76, G5 (a): a list, tuple, set, dict or text written out, or a name every binding of which is one."""
        if _display(node):
            return True
        if not isinstance(node, ast.Name) or (overlay and node.id in overlay):
            return False
        if self._assigned is None:
            self._assigned = (_assigned(self.scope.body()), _assigned(self.mod.tree.body))
        own, module = self._assigned
        if node.id in self.own_locals():
            values = own.get(node.id)
        elif node.id not in self.own_names():
            values = module.get(node.id)          # a module-level name, read where the module binds it
        else:
            return False                          # a parameter, or a global this function sets: not seen here
        return bool(values) and all(v is not None and _display(v) for v in values)

    def fixed_list(self, node) -> bool:
        """A fixed list: written out in the test, or a name in capitals that the module only imports or sets to
        values written out (Amendment 4, R13) and the file only reads (L76, G4), that the scope followed here does not
        bind, nor a function around it (L76, G3 (c))."""
        if not isinstance(node, ast.Name):
            return _written_out(node, None)
        return (bool(_CAPITALS.fullmatch(node.id)) and self.mod.fixed(node.id) and node.id not in self.own_names()
                and not self.mod.enclosing_binds(self.scope.node, node.id))

    def own_names(self) -> frozenset:
        """The names the function followed here binds itself, its parameters included; none for the module, whose
        own bindings R13 reads through :meth:`_Module.fixed`."""
        if self._own_names is None:
            fn = self.scope.node
            if isinstance(fn, ast.Module):
                self._own_names = _NONE
            else:
                a = fn.args
                names = {p.arg for p in (*a.posonlyargs, *a.args, *a.kwonlyargs,
                                         *(v for v in (a.vararg, a.kwarg) if v is not None))}
                self._own_names = frozenset(names.union(*(self.mod.rebinds(s) for s in fn.body)))
        return self._own_names

    def is_path(self, node) -> bool:
        """A ``pathlib.Path``, a name holding one, or one built from one with ``/`` (R9)."""
        return self.mod.kind(node) == "path"

    def parameters(self, call: ast.Call, fn, on_self: bool, overlay, guards) -> dict:
        """What each parameter of ``fn`` holds when ``call`` hands it the answer: {name: state}."""
        a = fn.args
        positional = [*a.posonlyargs, *a.args][1 if on_self else 0:]
        named = {p.arg for p in (*positional, *a.kwonlyargs)}
        out: dict = {}

        def put(name, s):
            if s:
                out[name] = out.get(name, _NONE) | s
        for i, arg in enumerate(call.args):
            s = self.state(arg, overlay, guards)
            if isinstance(arg, ast.Starred):
                for p in positional[i:]:
                    put(p.arg, s)
                if a.vararg:
                    put(a.vararg.arg, s)
            elif i < len(positional):
                put(positional[i].arg, s)
            elif a.vararg:
                put(a.vararg.arg, s)
        for k in call.keywords:
            s = self.state(k.value, overlay, guards)
            if k.arg is None:
                for name in named:
                    put(name, s)
            elif k.arg in named:
                put(k.arg, s)
            elif a.kwarg:
                put(a.kwarg.arg, s)
        return {k: v for k, v in out.items() if v}

    # ── the code, statement by statement, with the guards that hold where each sits ──────────────────────────
    def block(self, stmts, guards: frozenset) -> None:
        held = set(guards)
        for stmt in stmts:
            self.statement(stmt, frozenset(held))
            if held:
                held -= self.mod.rebinds(stmt)    # R6: a guard holds the value, not the name
            name = _exit_guard(stmt, self.fixed_list)
            if name:
                held.add(name)

    def unbound(self, guards: frozenset, *headers) -> frozenset:
        """Amendment 4, R12: the guards that still hold in a body, once its statement's header has bound its names
        (``:=`` in an ``if`` test or a ``match`` subject, ``with ... as``)."""
        if not guards:
            return guards
        return guards - frozenset().union(*(self.mod.rebinds(h) for h in headers))

    def statement(self, stmt, guards: frozenset) -> None:
        if isinstance(stmt, _DEFS):
            # L77, H7 (b): its decorators and defaults run here, where it is defined; its body is its own scope's
            a = stmt.args
            for part in (*stmt.decorator_list, *a.defaults, *(d for d in a.kw_defaults if d is not None)):
                self.walk(part, guards)
            return
        if isinstance(stmt, ast.ClassDef):
            for part in (*stmt.decorator_list, *stmt.bases, *(k.value for k in stmt.keywords)):
                self.walk(part, guards)                       # L77, H7 (b): as a function's are
            self._in_class += 1                               # L76, G5 (d): a class body's names are its own
            try:
                self.block(stmt.body, guards)
            finally:
                self._in_class -= 1
        elif isinstance(stmt, ast.If):
            head = self.unbound(guards, stmt.test)            # R12; L76, G3 (b): a header binds in all of it
            self.walk(stmt.test, head)
            name = _guard(stmt.test, self.fixed_list)
            self.block(stmt.body, head | {name} if name else head)
            self.block(stmt.orelse, head)
        elif _MATCH is not None and isinstance(stmt, _MATCH):
            # L76, G3 (b): the subject and every case's pattern and guard are its header
            head = self.unbound(guards, stmt.subject, *(c.guard for c in stmt.cases if c.guard is not None))
            head = head - frozenset(n for c in stmt.cases for n in _captures(c.pattern)) if head else head
            self.walk(stmt.subject, head)
            subject = stmt.subject.id if isinstance(stmt.subject, ast.Name) else None
            if subject is not None and any(subject in self.mod.rebinds(c.guard) for c in stmt.cases if c.guard):
                subject = None                    # rework 1, R5: a case guard that binds the subject
            told = self.state(stmt.subject, None, guards)
            for case in stmt.cases:
                for p in ast.walk(case.pattern):  # rework 1, R8: a capture binding a nonlocal or global name
                    captured = getattr(p, "name", None) or getattr(p, "rest", None)
                    if told and captured in (self.globals | self.nonlocals):
                        self.stop(_STORED, p)
                if case.guard is not None:
                    self.walk(case.guard, head)
                fixed = _fixed_captures(case.pattern)         # L76, G7 (a): a capture of fixed values only
                inner = head | (fixed - self.mod.rebinds(case.guard) if case.guard is not None else fixed)
                literal = subject is not None and _literal_pattern(case.pattern)
                self.block(case.body, inner | {subject} if literal else inner)
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            self.walk(stmt.iter, self.unbound(guards, stmt.target, stmt.iter))
            self.stores(stmt.target, _undone(self.state(stmt.iter, None, guards)), None, guards)   # R8; rework 2, R15
            inner = guards - self.mod.rebinds(stmt) if guards else guards     # R6: the loop comes round again
            self.block(stmt.body, inner)
            self.block(stmt.orelse, inner)
        elif isinstance(stmt, ast.While):
            inner = guards - self.mod.rebinds(stmt) if guards else guards
            self.walk(stmt.test, inner)
            self.block(stmt.body, inner)
            self.block(stmt.orelse, inner)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            head = self.unbound(guards, *stmt.items)
            for item in stmt.items:
                self.walk(item.context_expr, head)
                if item.optional_vars is not None:                                     # rework 1, R8
                    self.stores(item.optional_vars, self.state(item.context_expr, None, guards), None, guards)
            self.block(stmt.body, head)
        elif isinstance(stmt, _TRY):
            # L76, G3 (a): what the body binds may have changed before a handler, the else or the finally runs; what
            # a handler or the else binds, before the finally
            self.block(stmt.body, guards)
            after = self.unbound(guards, *stmt.body)
            for handler in stmt.handlers:
                self.block(handler.body, after - {handler.name} if handler.name else after)
            self.block(stmt.orelse, after)
            self.block(stmt.finalbody, self.unbound(after, *stmt.handlers, *stmt.orelse))
        else:
            guards = self.unbound(guards, stmt)               # L76, G3 (b): a statement that binds the name
            if isinstance(stmt, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                self.assignment(stmt, guards)
            if isinstance(stmt, ast.Return) and stmt.value is not None:
                if not (self.view(stmt, guards) and self.record):
                    self.give_back(stmt.value, stmt, None, guards)
            for child in ast.iter_child_nodes(stmt):
                if isinstance(child, ast.expr):
                    self.walk(child, guards)

    def view(self, stmt: ast.Return, guards: frozenset) -> bool:
        """L76, G6 (#760): a flask view's ``return`` that holds the answer as the value itself, or as the first item
        of a returned tuple, is OUT-005; a dict or list is sent as JSON. True when a followed value reached it."""
        if not self.mod.is_view(self.scope.node):
            return False
        value = stmt.value
        if isinstance(value, ast.Tuple) and value.elts:
            value = value.elts[0]
        if isinstance(value, (ast.Dict, ast.List, ast.Tuple, ast.Set, ast.DictComp, ast.ListComp, ast.SetComp)):
            return False
        return self.place(_s("OUT-005"), stmt, [value], guards, None)

    def assignment(self, stmt, guards: frozenset) -> None:
        value = stmt.value
        if value is None:
            return
        s = self.state(value, None, guards)
        for target in (stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]):
            if isinstance(target, ast.Name) and s and isinstance(stmt, ast.AugAssign) and self.stores_outside(target):
                self.stop(_STORED, target)                # rework 1, R7: += on a parameter changes it in place
            else:
                self.stores(target, s, value, guards)

    def item(self, target, s: frozenset, guards: frozenset) -> bool:
        """``=`` to an item of ``os.environ`` (OUT-015, its key weighed too), of an email message (OUT-010) or of an
        openpyxl sheet (OUT-014, R9), the value holding ``s``: weighed at the item's line. L77, H4: alone, as one
        element of a tuple, list or starred target, or as a ``for`` or ``with`` target. True when it is one."""
        if not isinstance(target, ast.Subscript):
            return False
        if self.mod.qualname(target.value) == "os.environ":
            self.place(_any("OUT-015"), target, [target.slice], guards, None, given=s)
        elif self.mod.kind(target.value) == "email":
            self.place(_s("OUT-010"), target, [], guards, None, given=s)
        elif self.mod.kind(target.value) == "openpyxl.sheet":
            self.place(_s("OUT-014"), target, [], guards, None, given=s)
        else:
            return False
        return True

    def stores(self, target, s: frozenset, value, guards: frozenset) -> None:
        """What ``=`` to a target counts as stored (L76, G5 (d)): an attribute; an item of what the function was handed;
        a ``nonlocal``, ``global`` or class-body name. Rework 2, R15: each element of a tuple, list or starred target
        too, holding what :meth:`bind` gives it (paired item by item with a tuple or list of the same length); and
        rework 1's R8: a ``for`` or ``with`` target, as ``=`` to it. L77, H4: an item place is weighed, never stored."""
        if isinstance(target, (ast.Tuple, ast.List)):
            pairs = (isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts)
                     and not any(isinstance(e, ast.Starred) for e in (*value.elts, *target.elts)))
            for i, t in enumerate(target.elts):
                self.stores(t, self.state(value.elts[i], None, guards) if pairs else s, value.elts[i] if pairs else None,
                            guards)
        elif isinstance(target, ast.Starred):
            self.stores(target.value, s, None, guards)
        elif self.item(target, s, guards):
            return
        elif not s:
            return
        elif isinstance(target, ast.Subscript):
            if self.stores_outside(target.value):
                self.stop(_STORED, target)            # L76, G5 (c) and (d): into what the function was handed
        elif isinstance(target, ast.Attribute):
            self.stop(_STORED, target)
        elif isinstance(target, ast.Name) and (target.id in self.globals or target.id in self.nonlocals or self._in_class):
            self.stop(_STORED, target)                # L76, G5 (d): a nonlocal or global name, a class body's own name

    def stores_bound(self, target, s: frozenset) -> None:
        """Rework 1, R8: a ``:=`` binding the answer to a name declared ``nonlocal`` or ``global`` counts once as
        stored, as ``=`` does; never one inside a lambda's body, which binds the lambda's own name (rework 2, R16)."""
        if s and not self._in_lambda:
            for n in ast.walk(target):
                if isinstance(n, ast.Name) and (n.id in self.globals or n.id in self.nonlocals):
                    self.stop(_STORED, n)

    def give_back(self, value, node, overlay, guards) -> None:
        s = self.state(value, overlay, guards)
        if not s:
            return
        if self.level == "back":
            self.stop("beyond one step", node)
        self.returns = self.returns | s

    def walk(self, node, guards: frozenset, overlay=None) -> None:
        if isinstance(node, ast.NamedExpr):                                    # rework 1, R8
            self.stores_bound(node.target, self.state(node.value, overlay, guards))
        if isinstance(node, ast.Lambda):
            # R10: its defaults are the code's around it, and its body is read here, where a parameter holds what its
            # default holds, and nothing without one
            a = node.args
            positional = [*a.posonlyargs, *a.args]
            defaults = dict(zip([p.arg for p in positional[len(positional) - len(a.defaults):]], a.defaults))
            defaults.update({p.arg: d for p, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None})
            for default in defaults.values():
                self.walk(default, guards, overlay)
            inner = dict(overlay or {})
            params = (*positional, *a.kwonlyargs, *(v for v in (a.vararg, a.kwarg) if v is not None))
            for p in params:
                inner[p.arg] = self.state(defaults[p.arg], overlay, guards) if p.arg in defaults else _NONE
            self._in_lambda += 1
            try:
                self.walk(node.body, _without(guards, (p.arg for p in params)), inner)      # L77, H8 (a)
            finally:
                self._in_lambda -= 1
            return
        if isinstance(node, _COMPS):
            inner = dict(overlay or {})
            for gen in node.generators:
                self.walk(gen.iter, guards, inner)
                # rework 1, R4: item by item undoes an escape here too
                s = _undone(self.state(gen.iter, inner, guards))
                inner.update(dict.fromkeys(_names_in(gen.target), _NONE))   # L77, H5: its own, whatever they hold
                self.bind(gen.target, s, None, inner)
                guards = _without(guards, _names_in(gen.target))            # L77, H8 (a)
                for cond in gen.ifs:
                    self.walk(cond, guards, inner)
            for part in ((node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)):
                self.walk(part, guards, inner)
            return
        if isinstance(node, ast.IfExp):
            # L77, H8 (a): a one-line if's test guards its first part as an if statement's test guards its body; its
            # else part takes what an if statement's else takes (Amendment 11, Q1)
            self.walk(node.test, guards, overlay)
            self.walk(node.body, self.if_guards(node, guards), overlay)
            self.walk(node.orelse, guards, overlay)
            return
        if (isinstance(node, ast.Attribute) and node.attr == "name" and isinstance(node.value, ast.Call)
                and self.is_path(node.value)):
            for arg in self.args_of(node.value):        # Path(answer).name is the check, not a file place
                self.walk(arg, guards, overlay)
            return
        if isinstance(node, ast.Call):
            self.at_call(node, guards, overlay)
        elif isinstance(node, ast.Subscript):
            func = node.value.func if isinstance(node.value, ast.Call) else None
            if func is not None and self.qual(func, overlay) in ("builtins.globals", "builtins.locals", "builtins.vars"):
                self.place(_s("OUT-011"), node, [node.slice], guards, overlay)
        elif isinstance(node, (ast.Yield, ast.YieldFrom)) and node.value is not None:
            self.give_back(node.value, node, overlay, guards)
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.walk(child, guards, overlay)
            elif isinstance(child, ast.keyword):
                self.walk(child.value, guards, overlay)

    # ── a call: a place, a hand-off, or neither ───────────────────────────────────────────────────────────────
    def specs(self, call: ast.Call, overlay=None) -> list:
        """The places a call is, each with the expressions that must not hold the answer. L77, H8 (b): a place matched
        by its name alone (a method's name, a name that ends in ``Response``) gives way to a project function found in
        D2's ways, which is followed one step in; one found by its qualified name or its receiver's known kind stays."""
        mod, func = self.mod, call.func
        qual = self.qual(func, overlay) or ""
        out, named = [], []
        spec = _FUNCTIONS.get(qual)
        if qual == "yaml.load" and _safe_loader(call):
            spec = None
        if qual == "django.http.HttpResponse" and not _html_type(call, absent=True):
            spec = None
        if spec is not None:
            out.append(spec)
        if qual in _STREAMLIT_TEXT:
            unsafe = any(k.arg == "unsafe_allow_html" and isinstance(k.value, ast.Constant) and k.value.value is True
                         for k in call.keywords)
            every = qual == "streamlit.write"
            if unsafe or qual != "streamlit.caption":
                finding = "OUT-005" if unsafe else "OUT-006"
                out.append(_Spec(finding, () if every else (0,), () if every else ("body",), every=every))
        name = _chain(func)[-1] if isinstance(func, (ast.Name, ast.Attribute)) else ""
        if qual in _HTML_BY_DEFAULT:                                     # R9: flask's Response with no type
            if _html_type(call, absent=True):
                out.append(_s("OUT-005", 0, kw=("content", "response", "body")))
        elif name.endswith("Response") and _html_type(call, absent=False):
            named.append(_s("OUT-005", 0, kw=("content", "response", "body")))
        if isinstance(func, ast.Attribute):
            need, spec = _METHODS.get(func.attr, (False, None))
            if spec is not None and (need is None or mod.f.imports & need):
                named.append(spec)
            spec = _KIND_METHODS.get(mod.kind(func.value) or "", {}).get(func.attr)
            if spec is not None:
                out.append(spec)
        if named and (self.shadowed(func, overlay) or self.F.function(mod, call, self.scope) is None):
            out += named
        return out

    def at_call(self, call: ast.Call, guards: frozenset, overlay) -> None:
        consumed, specs = False, self.specs(call, overlay)
        for spec in specs:
            exprs = [call.func.value] if spec.receiver else []   # a frame's to_csv, a path's unlink: the receiver
            if spec.every:
                exprs += self.args_of(call)
            else:
                exprs += [call.args[i] for i in spec.positions if i < len(call.args)
                          and not isinstance(call.args[i], ast.Starred)]
                exprs += [k.value for k in call.keywords if k.arg in spec.keywords]
            consumed |= self.place(spec, call, exprs, guards, overlay)
        if consumed:
            return
        func = call.func
        receiver, rest, name = self.receiver(call, overlay)
        held = any(self.state(a, overlay, guards) for a in rest)              # the answer in its arguments
        on_held = receiver is not None and bool(self.state(receiver, overlay, guards))
        if not held and not on_held:
            return
        if isinstance(func, ast.Name) and self._key(func) in self.lambdas and not (overlay and func.id in overlay):
            # L76, G7 (c) with rework 1's R3: followed into the lambda's body, as one step in, before a project function
            # of the same name (rework 2, R14); a call whose arguments cannot be matched to its parameters (a * or **),
            # or of a name that is not only a lambda (rework 2, R13), is code it could not find
            if _spread(call) or not self.lambda_only(self._key(func)):
                self.stop(_NOT_FOUND, call)
            else:
                self.lambda_walk(call, overlay, guards)
            return
        # L76, G5 (b): found first; L77, H5: never for a lambda's parameter or a comprehension's target
        found = None if self.shadowed(func, overlay) else self.F.function(self.mod, call, self.scope)
        if found is not None:                                                  # rework 1, R2: whatever its name
            if found[1] is self.scope.node:
                return
            if self.level != 0:
                self.stop("beyond one step", call)
            elif self.record and held:
                self.F.into(found[0], found[1], self.parameters(call, found[1], found[2], overlay, guards), self.call)
            return
        if any(spec.finding == "OUT-004" for spec in specs):
            return     # L76, G5 (f): a database command whose command does not hold the answer is no place
        if receiver is not None and name in _FILLS:
            # R18; L76, G5 (c) and (d): on a name the function binds itself, a binding (go); on anything else it was
            # handed, a store. A fill never counts as code it could not find.
            if held and self.stores_outside(receiver):
                self.stop(_STORED, call)
            return
        qual = self.qual(func, overlay) or ""
        if qual == "builtins.setattr" and len(call.args) >= 3 and self.state(call.args[2], overlay, guards):
            self.stop(_STORED, call)                                           # L76, G5 (d)
            return
        if qual in _CHECKS or qual in _ESCAPES or qual in _MADE_BY:
            return
        if receiver is not None and name == "joinpath" and self.is_path(receiver):
            return                                                             # L76, G7 (b): a path, as / makes
        if receiver is not None and (name in _CARRIERS or name in _READS):
            # L76, G5 (a): a carrier or a reader only of what holds the answer; with the answer only in its
            # arguments, code it could not find, unless it is called on something written out or a fixed list
            if not on_held and not (self.written_out(receiver, overlay) or self.fixed_list(receiver)):
                self.stop(_NOT_FOUND, call)
            return
        if not self.shadowed(func, overlay) and self.F.outside(self.mod, call):
            self.stop("outside the scanned folder", call)
        elif not (isinstance(func, ast.Name) and func.id in _PY_BUILTINS and self.free(func, overlay)):
            self.stop(_NOT_FOUND, call)           # R17: none of the kinds of code it knows; L77, H5: a name it binds

    def place(self, spec: _Spec, node, exprs: list, guards, overlay, line=None, given: frozenset = _NONE) -> bool:
        """Weigh what reaches a place (``given``: what a value bound to it holds, L77's H4). True when a followed value
        reached it (raised, checked or marked)."""
        s = given
        for e in exprs:
            if spec.first and isinstance(e, ast.Tuple) and e.elts:
                e = e.elts[0]                      # rework 1, R10: a (body, status) tuple's first item
            if spec.itself and isinstance(e, (ast.Dict, ast.List, ast.Tuple, ast.Set)):
                continue
            if spec.finding in _ADDRESS_PLACES:
                s = s | self.address(e, overlay, guards)
            else:
                s = s | self.state(e, overlay, guards)
        if not s:
            return False
        if not self.record:
            return True
        line = line or node.lineno
        raw = any(_unchecked(t, spec) for t in s)
        if self.F.is_marked(self.mod, line):
            self.F.marked.add((self.mod.rel, line))
            return True
        where = {"file": self.mod.rel, "line": line}
        if self.scope.name is not None:
            where["function"] = self.scope.name
        where["call_file"], where["call_line"] = self.call
        if raw:
            self.F.places[(spec.finding, *where.values())] = (spec.finding, where)
        else:
            self.F.checked.add((spec.finding, *where.values()))
        return True

    def address(self, node, overlay, guards) -> frozenset:
        """A request or redirect address: checked when its fixed text starts by fixing it (:func:`_fixes`, R2); a
        quoted part is checked when the fixed text right before it fixes it (R3)."""
        s = self.state(node, overlay, guards)
        if not s:
            return s
        if _fixes(_fixed_prefix(node)):
            return _IS_CHECKED
        parts = _parts(node, whole=True)
        if _URL not in s or not parts or len(parts) < 2:
            return s
        out = _NONE
        for i, part in enumerate(parts):
            t = self.state(part, overlay, guards)
            if _URL in t and _fixes(_text_before(parts, i)):
                t = frozenset(_CHECKED if x == _URL else x for x in t)
            out = out | t
        return out

    def stop(self, reason: str, node) -> None:
        if self.record:
            self.F.stopped[reason].add((self.mod.rel, node.lineno, node.col_offset))


def _undone(s: frozenset) -> frozenset:
    """L76, G1: something done to an escaped value, other than passing it whole to its place, makes it raw again. A
    check of int, float, bool or decimal.Decimal stays."""
    if not s or s.isdisjoint(_ESCAPED):
        return s
    return frozenset(_RAW if t in _ESCAPED else t for t in s)


def _narrow(s: frozenset, tag: str) -> frozenset:
    """A check that holds for some places: the unchecked part of ``s`` becomes ``tag`` (the last escape it went
    through; an earlier one's places are not kept, so nothing is cleared that the last escape does not clear)."""
    if not s:
        return s
    return frozenset(_CHECKED if t == _CHECKED else tag for t in s)


def _unchecked(tag: str, spec: _Spec) -> bool:
    """Does a value with this mark reach this place unchecked (R4, R5)? A quoted part left marked ``url`` here is one
    :meth:`_Run.address` did not clear."""
    if tag == _CHECKED:
        return False
    if tag == _FILE:
        return not spec.opens
    clears = _CLEARS.get(tag)
    return clears is None or spec.finding not in clears


def _fixed_captures(pattern) -> frozenset:
    """L76, G7 (a): the names a case pattern captures under fixed values only (``case "ls" as c``, ``case "ls" |
    "pwd" as c``, ``case ["ls" as c]``); a name it also captures any other way is not one of them."""
    fixed, other = set(), set()
    for n in ast.walk(pattern):
        kind = type(n).__name__
        if kind == "MatchAs" and n.name:
            (fixed if n.pattern is not None and _literal_pattern(n.pattern) else other).add(n.name)
        elif kind == "MatchStar" and n.name:
            other.add(n.name)
        elif kind == "MatchMapping" and n.rest:
            other.add(n.rest)
    return frozenset(fixed - other)


def _display(node) -> bool:
    """A list, tuple, set or dict written out, or text."""
    return isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict, ast.JoinedStr)) or (
        isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)))


def _assigned(stmts) -> dict:
    """L76, G5 (a): each name a scope's own code binds, with the values it is assigned; None for a binding of another
    kind (a loop, a with, an import, a parameter's default, ``:=``, ``+=`` and the rest), so that name is not seen as
    written out. L77: a class body's names are its own (H7 (a)); a bare annotation binds nothing (H3 (a))."""
    out: dict = {}
    nodes = _own(stmts, classes=False)
    plain = {id(t) for node in nodes if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None
             for t in (node.targets if isinstance(node, ast.Assign) else [node.target]) if isinstance(t, ast.Name)}
    plain |= _bare(nodes)
    for node in nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            for t in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                if isinstance(t, ast.Name):
                    out.setdefault(t.id, []).append(node.value)
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            if id(node) not in plain:
                out.setdefault(node.id, []).append(None)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                out.setdefault((a.asname or a.name).split(".")[0], []).append(None)
        elif isinstance(node, (*_DEFS, ast.ClassDef)):
            out.setdefault(node.name, []).append(None)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            for n in node.names:
                out.setdefault(n, []).append(None)
    return out


def _reads_only(parent, node: ast.Name, bound: frozenset) -> bool:
    """L76, G4 with Amendment 6's Q3: does this use of a list in capitals only read it? Its binding is R13's, so a
    store reads, but ``+=`` changes it (``del NAME`` is R13's too, and ``del NAME[i]`` a use like any other)."""
    if isinstance(node.ctx, ast.Store):
        return not isinstance(parent, ast.AugAssign)
    if isinstance(parent, ast.Compare):
        return any(c is node and isinstance(op, (ast.In, ast.NotIn)) for op, c in zip(parent.ops, parent.comparators))
    if isinstance(parent, (ast.For, ast.AsyncFor, ast.comprehension)):
        return parent.iter is node
    if isinstance(parent, ast.FormattedValue):
        return True
    if isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Mod):
        return parent.right is node and _text(parent.left)
    if isinstance(parent, ast.Call) and node in parent.args:
        func = parent.func
        if isinstance(func, ast.Attribute) and _text(func.value) and func.attr == "format":
            return True
        if len(parent.args) != 1 or parent.keywords:
            return False
        if isinstance(func, ast.Attribute):
            return func.attr == "join" and _text(func.value)
        return isinstance(func, ast.Name) and func.id in _READ_ONLY and func.id not in bound
    return False


def _captures(node, deep: bool = True) -> list:
    """The names a ``match`` pattern captures: ``as`` and bare names, ``*rest`` and a mapping's ``**rest`` (R7)."""
    out = []
    for n in (ast.walk(node) if deep else (node,)):
        kind = type(n).__name__
        if kind in ("MatchAs", "MatchStar") and n.name:
            out.append(n.name)
        elif kind == "MatchMapping" and n.rest:
            out.append(n.rest)
    return out


def _written_out(node, mod: _Module | None) -> bool:
    """A list, tuple, set or dict written out with fixed values (a dict's keys); with ``mod``, also inside
    ``frozenset(...)``, ``set(...)``, ``tuple(...)`` or ``list(...)`` (Amendment 4, R13)."""
    if (mod is not None and isinstance(node, ast.Call) and len(node.args) == 1 and not node.keywords
            and mod.qualname(node.func) in _WRAPS):
        node = node.args[0]
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return bool(node.elts) and all(isinstance(e, ast.Constant) for e in node.elts)
    if isinstance(node, ast.Dict):
        return bool(node.keys) and all(isinstance(k, ast.Constant) for k in node.keys)
    return False


def _guard(test, fixed_list) -> str | None:
    """``name in X`` or ``name == <literal>``: the name the body may take as checked (``fixed_list``: the run's)."""
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.left, ast.Name):
        op, right = test.ops[0], test.comparators[0]
        if isinstance(op, ast.In) and fixed_list(right):
            return test.left.id
        if isinstance(op, ast.Eq) and isinstance(right, ast.Constant):
            return test.left.id
    return None


def _exit_guard(stmt, fixed_list) -> str | None:
    """``if name not in X:`` whose body ends by leaving: the rest of the block may take the name as checked."""
    if (isinstance(stmt, ast.If) and not stmt.orelse and stmt.body and isinstance(stmt.body[-1], _EXITS)
            and isinstance(stmt.test, ast.Compare) and len(stmt.test.ops) == 1
            and isinstance(stmt.test.ops[0], ast.NotIn) and isinstance(stmt.test.left, ast.Name)
            and fixed_list(stmt.test.comparators[0])):
        return stmt.test.left.id
    return None


def _spread(call: ast.Call) -> bool:
    """Rework 1, R3: does a call spread its arguments (``*`` or ``**``), so they cannot be matched to parameters?"""
    return any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords)


def _static(fn) -> bool:
    """Amendment 4, R19: is the method a ``@staticmethod``?"""
    return any(isinstance(d, (ast.Name, ast.Attribute)) and _chain(d)[-1] == "staticmethod" for d in fn.decorator_list)


def _percent_plain(fmt: str) -> list | None:
    """L76, G1: for each ``%`` directive of a format, whether it is exactly ``%s``; None for a format this does not
    read: a named field, a ``*`` width, an unknown conversion. No pattern, so no time but linear."""
    out, i, n = [], 0, len(fmt)
    while i < n:
        if fmt[i] != "%":
            i += 1
            continue
        if fmt[i + 1:i + 2] == "%":
            i += 2
            continue
        j = i + 1
        while j < n and fmt[j] in "#0- +.123456789hlL":
            j += 1
        if j >= n or fmt[j] not in "diouxXeEfFgGcrsa":
            return None
        out.append(j == i + 1 and fmt[j] == "s")
        i = j + 1
    return out


def _plain_format(fmt: str) -> bool:
    """L76, G1 with Amendment 6: are all of a ``str.format`` text's fields plain, ``{}``, ``{0}`` or ``{name}``, with
    no conversion, no format spec, no ``.attr`` and no ``[i]``?"""
    try:
        fields = [(name, spec, conv) for _, name, spec, conv in string.Formatter().parse(fmt) if name is not None]
    except ValueError:
        return False
    return all(not conv and not spec and "." not in name and "[" not in name for name, spec, conv in fields)


def _literal_pattern(pattern) -> bool:
    if type(pattern).__name__ == "MatchValue":
        return isinstance(pattern.value, ast.Constant)
    if type(pattern).__name__ == "MatchSingleton":
        return True
    if type(pattern).__name__ == "MatchOr":
        return all(_literal_pattern(p) for p in pattern.patterns)
    return False


def _safe_loader(call: ast.Call) -> bool:
    loader = next((k.value for k in call.keywords if k.arg == "Loader"), call.args[1] if len(call.args) > 1 else None)
    return isinstance(loader, (ast.Name, ast.Attribute)) and _chain(loader)[-1] in ("SafeLoader", "CSafeLoader")


def _html_type(call: ast.Call, absent: bool) -> bool:
    """Does the call name an HTML type (``mimetype``, ``media_type`` or ``content_type``)? ``absent``: no type
    named at all counts as HTML too (Django's HttpResponse)."""
    types = [k.value for k in call.keywords if k.arg in ("mimetype", "media_type", "content_type")]
    if not types:
        return absent
    return any(isinstance(t, ast.Constant) and isinstance(t.value, str) and t.value.startswith("text/html")
               for t in types)


def _fixes(text: str | None) -> bool:
    """Does fixed text fix an address: a scheme, a host and a slash; or a slash and then a character that is neither a
    slash nor a backslash, so the answer after it stays on this site (Amendment 3, R2: "/" + "/evil.com" is not)?"""
    if not text:
        return False
    return bool(_FIXED_HOST.match(text)) or (text[0] == "/" and len(text) > 1 and text[1] not in "/\\")


def _text(part) -> bool:
    return isinstance(part, ast.Constant) and isinstance(part.value, str)


def _fixed_prefix(node) -> str | None:
    """The fixed text an address starts with, read and dropped (never kept): the fixed parts it starts with, added
    together; None when it starts with a value."""
    parts = _parts(node)
    if parts is None:
        return _one_prefix(node)
    text = []
    for part in parts:
        if not _text(part):
            return "".join(text) if text else _one_prefix(part)
        text.append(part.value)
    return "".join(text)


def _text_before(parts: list, i: int) -> str | None:
    """The fixed text right before part ``i`` of an address, read and dropped (R3); None when a value is there."""
    text = []
    for part in reversed(parts[:i]):
        if not _text(part):
            break
        text.append(part.value)
    return "".join(reversed(text)) or None


def _one_prefix(node) -> str | None:
    """The fixed text one part of an address starts with: text, ``%`` on text, or ``format`` on text."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        text = _fixed_prefix(node.left)
        return text.split("%", 1)[0] if text is not None else None
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
            and isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)):
        return node.func.value.value.split("{", 1)[0]
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _parts(node, whole: bool = False) -> list | None:
    """A string built of parts, in order: an f-string's or a chain of ``+``. ``whole``: an f-string's parts as they
    stand, with their conversion and format spec (L76, G1); else the values inside them, for an address's text."""
    if isinstance(node, ast.JoinedStr):
        return [v if whole or not isinstance(v, ast.FormattedValue) else v.value for v in node.values]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return [*(_parts(node.left, whole) or [node.left]), *(_parts(node.right, whole) or [node.right])]
    return None


def follow(files, ai: list, calls_by_file: dict, paths, above) -> Answers:
    """Follow each AI call's answer (``ai``: (file, call node) in the scan's order) through the parsed ``files``."""
    follower = _Follower(files, calls_by_file, paths, above)
    for f, node in ai:
        try:
            follower.origin(f, node)
        except RecursionError:
            # An expression deeper than Python's own limit (measured: an answer added to 700 parts; the parse takes
            # 2,500): this call is followed no further, and the scan goes on. What it found before stays, and the
            # call is counted (Amendment 3, R11).
            follower.stopped[STOPPED[3]].add((f.rel, node.lineno, node.col_offset))
    follower.tools()
    return follower.result(len(ai))
