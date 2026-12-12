"""The coverage scan: which AI calls no audited function encloses, and what each audited function's decorator says.

L58 (foxy-extras plans/features-2027/f1-inspector.md, 5.1 and A1.7; the SRS's INS-7). Python files are parsed with
`ast` and never imported or run. A call counts when it has one of a fixed list of shapes:

  * always: ``.chat.completions.create|parse|stream`` (OpenAI and any OpenAI-compatible client),
    ``.models.generate_content|generate_content_stream`` (``google.genai``), ``openai.ChatCompletion.create|acreate``
    and ``openai.Completion.create``;
  * when the project imports the provider and the call's keywords fit it (or it passes ``**kwargs``):
    ``.messages.create|stream`` (Anthropic: ``max_tokens`` or ``system``), ``.responses.create|stream|parse`` (OpenAI:
    ``input`` or ``instructions``), ``.completions.create`` (``prompt`` or ``max_tokens_to_sample``);
  * when the same file imports ``google.generativeai``, ``google.genai``, ``vertexai`` or
    ``google.cloud.aiplatform``, in any spelling: ``.generate_content|generate_content_async`` and
    ``.send_message`` and its async and stream forms (chat sessions). Another ``google`` package (Pub/Sub,
    Firestore) is not enough (rework 1, R5); Vertex AI's Gemini is (rework 2, R17). The rule is per file;
  * LiteLLM's ``completion`` family, through the module or a from-import, under any name;
  * LangChain's ``invoke`` family on a chat model built in the same file, a ``|`` chain holding one, or the
    constructor itself, or on what a method outside that family returns on one (``with_structured_output``,
    ``bind_tools``: R16). A chat model is a class from a chat-model module (``_CHAT_MODEL_MODULES``), never from
    ``langchain_core``, whose ``Chat*`` classes are prompts, messages and histories (R4).

A call is covered when a function decorated with ``audit`` (any spelling the SDK supports: ``@foxy.audit(...)``,
``@audit(...)``, ``@client.audit(...)``, ``@ctx["client"].audit(...)``, or ``fn = client.audit(...)(fn)``) encloses
it in the source. A receiver bound by a plain ``import`` of another library, or by ``from`` one, or a name built
from a class outside the project, is that library's ``audit``, not Foxy's (R3). A module's names carry the packages
above the scan root (R15), so a client built in the scanned folder is traced however deep the scan starts; one
from a package outside it is not. That is the lexical rule, and its limits are stated in :data:`LIMIT`: a helper
called from an audited function is covered at run time and flagged here, and the shapes above are all it sees
(measured at Step 0 and again at reworks 1 and 2: 4 misses and 1 false hit on the seeded project, 0 false hits on
``demo/``).

Nothing here reads the value of ``api_key=``, ``commitment_key=`` or ``endpoint=``: they are recorded as given.
"""
from __future__ import annotations

import ast
import inspect
import os
import tokenize
import warnings
from dataclasses import dataclass, field

from .output import _is_link

MAX_BYTES = 1_000_000

#: Folders never entered, by name.
_SKIP_NAMES = {"site-packages": "installed packages", "node_modules": "installed packages"}

LIMIT = ("A static scan sees only the calls it can read. It does not see Bedrock or other providers outside its "
         "list, a call made through getattr or an alias of a bound method, raw HTTP to a provider, a LangChain "
         "model built in another file or passed in, or a Google model called in a file that imports none of "
         "google.generativeai, google.genai, vertexai and google.cloud.aiplatform. A client imported from a package "
         "outside the scanned folder is not traced: scan the folder that holds the module that builds the client. "
         "A helper called from an audited function is covered when it runs, and is flagged here anyway.")

_ALWAYS = (("chat", "completions", "create"), ("chat", "completions", "parse"), ("chat", "completions", "stream"),
           ("models", "generate_content"), ("models", "generate_content_stream"))
_OPENAI_LEGACY = (("openai", "ChatCompletion", "create"), ("openai", "ChatCompletion", "acreate"),
                  ("openai", "Completion", "create"))
#: (chain, providers the project must import, keywords one of which the call must pass; None: the file must import it)
_SHAPED = ((("messages", "create"), {"anthropic"}, {"max_tokens", "system"}),
           (("messages", "stream"), {"anthropic"}, {"max_tokens", "system"}),
           (("responses", "create"), {"openai"}, {"input", "instructions"}),
           (("responses", "stream"), {"openai"}, {"input", "instructions"}),
           (("responses", "parse"), {"openai"}, {"input", "instructions"}),
           (("completions", "create"), {"openai", "anthropic"}, {"prompt", "max_tokens_to_sample"}))
#: R5 · counted only in a file that imports one of these (or a module under one). R17 · Vertex AI's Gemini too.
_GOOGLE_AI = ("google.generativeai", "google.genai", "vertexai", "google.cloud.aiplatform")
_GOOGLE = {"generate_content", "generate_content_async", "send_message", "send_message_async",
           "send_message_stream"}
_LITELLM = {"completion", "acompletion", "text_completion", "atext_completion", "responses", "aresponses"}
_LANGCHAIN = {"invoke", "ainvoke", "stream", "astream", "batch", "abatch"}
#: R4 · where a LangChain chat model comes from (each, or a module under it). Derived from LangChain's own
#: `init_chat_model`: the packages its `_BUILTIN_PROVIDERS` imports each provider's chat model from
#: (langchain-ai/langchain, libs/langchain_v1/langchain/chat_models/base.py, blob 8be8923b, last changed in commit
#: 80b74090 on 2026-09-25), the `langchain_community.chat_models` it falls back to, and `init_chat_model`'s own
#: modules, which also carried the older `from langchain.chat_models import ChatOpenAI`. Never `langchain_core`.
_CHAT_MODEL_MODULES = (
    "langchain_anthropic", "langchain_aws", "langchain_azure_ai.chat_models", "langchain_baseten",
    "langchain_cohere", "langchain_deepseek", "langchain_fireworks", "langchain_google_genai",
    "langchain_google_vertexai", "langchain_groq", "langchain_huggingface", "langchain_ibm", "langchain_litellm",
    "langchain_meta", "langchain_mistralai", "langchain_nvidia_ai_endpoints", "langchain_ollama", "langchain_openai",
    "langchain_openrouter", "langchain_perplexity", "langchain_together", "langchain_upstage", "langchain_xai",
    "langchain_community.chat_models", "langchain.chat_models", "langchain_classic.chat_models")


def _under(module: str, roots) -> bool:
    return any(module == r or module.startswith(r + ".") for r in roots)


def _is_chat_model_name(module: str, name: str) -> bool:
    """R4 · a chat model's class (or `init_chat_model`) imported from a chat-model module."""
    return _under(module, _CHAT_MODEL_MODULES) and (name == "init_chat_model" or "Chat" in name)

#: FoxyClient arguments read by value when they are literals, and those recorded only as given.
CLIENT_SETTINGS = ("commitment_key_path", "spool_path", "system_id", "audit_required", "mode", "response_scan",
                   "injection_classifier")
CLIENT_GIVEN = ("api_key", "commitment_key", "endpoint")
#: `audit(policy, agent, mode, system_id)`: the positions of the arguments the report reads.
_AUDIT_ARGS = {"policy": 0, "mode": 2, "system_id": 3}


class _RunTime:
    """A value the code computes when it runs: reported as such, never guessed."""
    def __repr__(self) -> str:
        return "RUN_TIME"


RUN_TIME = _RunTime()


@dataclass
class Client:
    file: str
    line: int
    name: str | None
    settings: dict = field(default_factory=dict)
    run_time: set = field(default_factory=set)
    given: set = field(default_factory=set)


@dataclass
class Audited:
    file: str
    line: int
    function: str
    policy: object
    mode: object
    system_id: object
    #: "default" (foxy.audit, the environment's client), "code" (a FoxyClient the scan traced) or "unknown".
    client_kind: str
    client: Client | None = None


@dataclass
class Call:
    file: str
    line: int
    kind: str
    covered: bool


@dataclass
class Scan:
    root: str
    files: int = 0
    not_parsed: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    calls: list = field(default_factory=list)
    audited: list = field(default_factory=list)
    clients: list = field(default_factory=list)
    #: L73 · the files the walk selected, (relative, full) in its order: the code check reads exactly these.
    paths: list = field(default_factory=list)
    #: L73 · per parsed file, each function's (first line, last line, name), its decorators included.
    functions: dict = field(default_factory=dict)
    #: L75 · where the AI's answers go (`answers.Answers`): the follower's places and the report's block, made
    #: before the trees are dropped.
    answers: object = None
    #: L81 · what goes into the AI (`inputs.Inputs`): text from outside and secrets followed to the AI calls' prompts,
    #: made from the same trees.
    inputs: object = None


def _client_parameters() -> tuple:
    from ..client import FoxyClient
    return tuple(p for p in inspect.signature(FoxyClient.__init__).parameters if p != "self")


def _chain(node) -> list:
    out = []
    while isinstance(node, ast.Attribute):
        out.append(node.attr)
        node = node.value
    out.append(node.id if isinstance(node, ast.Name) else "?")
    return out[::-1]


def _literal(node):
    """A constant's value; RUN_TIME for anything else. Never evaluates an expression."""
    return node.value if isinstance(node, ast.Constant) else RUN_TIME


def _walk(root: str, scan: Scan):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        keep = []
        for d in sorted(dirnames):
            full = os.path.join(dirpath, d)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if _is_link(full):                  # R18 · a junction too: `os.walk` enters one
                scan.skipped.append((rel, "a link"))
            elif d == "__pycache__":
                continue
            elif d.startswith("."):
                scan.skipped.append((rel, "a hidden folder"))
            elif d in _SKIP_NAMES:
                scan.skipped.append((rel, _SKIP_NAMES[d]))
            elif os.path.exists(os.path.join(full, "pyvenv.cfg")):
                scan.skipped.append((rel, "a virtual environment"))
            else:
                keep.append(d)
        dirnames[:] = keep
        for f in sorted(filenames):
            if not f.endswith(".py"):
                continue
            full = os.path.join(dirpath, f)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if _is_link(full):
                scan.skipped.append((rel, "a link"))
                continue
            scan.files += 1
            if os.path.getsize(full) > MAX_BYTES:
                scan.skipped.append((rel, "larger than 1 MB"))
                continue
            scan.paths.append((rel, os.path.abspath(full)))
            yield rel, full


def _parse(full: str) -> ast.Module:
    with open(full, "rb") as fh:
        raw = fh.read()
    encoding, _ = tokenize.detect_encoding(iter(raw.splitlines(True)).__next__)
    # L73 rework 2 (f6-security-holes.md, Amendment 5, R13) · no warning while parsing: on Python 3.12 and later an
    # invalid escape in a string is a SyntaxWarning, printed on stderr with the project's own source line (measured:
    # the canary's line reached the terminal). The parse's answer is the same.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(raw.decode(encoding), filename=full)


def _packages_above(root: str) -> list:
    """R15 · the packages the scan root sits inside: from the root up, each folder that holds an `__init__.py`."""
    out: list = []
    here = os.path.abspath(root)
    while os.path.isfile(os.path.join(here, "__init__.py")) and os.path.dirname(here) != here:
        out.insert(0, os.path.basename(here))
        here = os.path.dirname(here)
    return out


def _module_names(rel: str, above: list = ()) -> set:
    """Every dotted name the file could be imported by: `src/app/x.py` is `src.app.x`, `app.x` and `x`. R15 · with
    the packages above the scan root first, so `foxy inspect src/myapp` still knows `audit.py` as `myapp.audit`."""
    parts = [*above, *rel[:-3].split("/")]
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return {".".join(parts[i:]) for i in range(len(parts))} if parts else set()


class _File:
    """One parsed file: what it imports, which FoxyClients it builds, and its AI calls."""

    def __init__(self, rel: str, tree: ast.Module, positions: tuple):
        self.rel, self.tree = rel, tree
        self.imports: set = set()                 # top-level packages imported
        self.foxy_modules: set = set()            # names bound to the foxy_audit package
        self.audit_names: set = set()             # names bound to foxy_audit.audit
        self.client_classes: set = set()          # names bound to FoxyClient
        self.origin: dict = {}                    # name -> (module, original name), for from-imports
        self.plain: dict = {}                     # name -> module, for a plain `import x` (R3)
        self.relative: set = set()                # names imported by a relative import
        self.google_ai = False                    # google.generativeai or google.genai imported here (R5)
        self.litellm_modules: set = set()
        self.litellm_names: set = set()
        self.chat_models: set = set()             # LangChain chat-model constructors imported here
        self.chat_vars: set = set()               # names and self.attrs bound to one, or to a chain holding one
        self.built: dict = {}                     # name -> the root name of the call that built it (R3)
        self.clients: dict = {}                   # name -> Client
        self.all_clients: list = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.imports.add(a.name.split(".")[0])
                    self.plain[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
                    self.google_ai |= _under(a.name, _GOOGLE_AI)
                    if a.name == "foxy_audit":
                        self.foxy_modules.add(a.asname or "foxy_audit")
                    if a.name == "litellm":
                        self.litellm_modules.add(a.asname or "litellm")
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                top = module.split(".")[0]
                if top:
                    self.imports.add(top)
                self.google_ai |= _under(module, _GOOGLE_AI)
                for a in node.names:
                    bound = a.asname or a.name
                    self.origin[bound] = (module, a.name)
                    if node.level:
                        self.relative.add(bound)
                    self.google_ai |= not node.level and _under(f"{module}.{a.name}", _GOOGLE_AI)
                    if module in ("foxy_audit", "foxy_audit.client") and a.name == "FoxyClient":
                        self.client_classes.add(bound)
                    if module == "foxy_audit" and a.name == "audit":
                        self.audit_names.add(bound)
                    if top == "litellm" and a.name in _LITELLM:
                        self.litellm_names.add(bound)
                    if not node.level and _is_chat_model_name(module, a.name):
                        self.chat_models.add(bound)
        while True:    # until nothing is new: `chain = prompt | llm`, `s = llm.with_retry()` after `llm = ...`
            known = len(self.chat_vars)
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign) and self._is_chat_model(node.value):
                    # R4 · a target with no name at its root (`models["gpt"] = ...`) adds nothing.
                    self.chat_vars.update(name for name in (".".join(_chain(t)) for t in node.targets)
                                          if not name.startswith("?"))
            if len(self.chat_vars) == known:
                break
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        self.built.setdefault(t.id, _chain(node.value.func)[0])
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and self._is_foxy_client(node.func):
                client = self._client(node, positions)
                self.all_clients.append(client)
        for node in ast.walk(tree):
            if (isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)
                    and self._is_foxy_client(node.value.func)):
                client = next(c for c in self.all_clients if c.line == node.value.lineno)
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        client.name = client.name or t.id
                        self.clients.setdefault(t.id, client)

    def _is_model(self, node) -> bool:
        """A chat model: a name bound to one, its constructor's call, or (R16) what a method outside the invoke
        family returns on one, such as `llm.with_structured_output(S)` or `llm.bind_tools(t)`."""
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = ".".join(_chain(node))
            return not name.startswith("?") and name in self.chat_vars
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            return node.func.id in self.chat_models
        return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr not in _LANGCHAIN and self._is_model(node.func.value))

    def _is_chat_model(self, value) -> bool:
        if isinstance(value, ast.BinOp) and isinstance(value.op, ast.BitOr):
            return bool({".".join(_chain(x)) for x in ast.walk(value)
                         if isinstance(x, (ast.Name, ast.Attribute))} & self.chat_vars)
        return isinstance(value, ast.Call) and self._is_model(value)

    def _is_foxy_client(self, func) -> bool:
        if isinstance(func, ast.Name):
            return func.id in self.client_classes
        c = _chain(func)
        return c[-1] == "FoxyClient" and c[0] in self.foxy_modules

    def _client(self, call: ast.Call, positions: tuple) -> Client:
        client = Client(self.rel, call.lineno, None)
        given = [(positions[i], a) for i, a in enumerate(call.args) if i < len(positions)]
        given += [(k.arg, k.value) for k in call.keywords if k.arg]
        for name, value in given:
            if name in CLIENT_GIVEN:
                client.given.add(name)          # recorded as given; its value is never read
            elif name in CLIENT_SETTINGS:
                literal = _literal(value)
                if literal is RUN_TIME:
                    client.run_time.add(name)
                else:
                    client.settings[name] = literal
        if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
            client.run_time.update(n for n in CLIENT_SETTINGS if n not in client.settings)
        return client

    def is_audit(self, decorator, project_modules: set) -> bool:
        if not isinstance(decorator, ast.Call):
            return False
        func = decorator.func
        if isinstance(func, ast.Name):
            return func.id in self.audit_names
        if not (isinstance(func, ast.Attribute) and func.attr == "audit"):
            return False
        root = _chain(func)[0]
        # R3 · a receiver imported from another library, or built here from a class one exports, is that library's
        # audit. foxy_audit's own names and a FoxyClient pass, as does a name the scan cannot place (a parameter,
        # `ctx["client"]`, a project's own factory).
        return not (self._outside(root, project_modules)
                    or (root in self.built and self._outside(self.built[root], project_modules)))

    def _outside(self, name: str, project_modules: set) -> bool:
        """Is ``name`` bound by an import of a module that is neither foxy_audit nor the project's own?"""
        if name in self.relative:
            return False
        module = self.origin[name][0] if name in self.origin else self.plain.get(name)
        return (module is not None and module.split(".")[0] != "foxy_audit"
                and not _under(module, project_modules))

    def ai_kind(self, call: ast.Call, project_imports: set):
        c = _chain(call.func)
        for shape in _ALWAYS:
            if len(c) > len(shape) and tuple(c[-len(shape):]) == shape:
                return ".".join(shape)
        if tuple(c) in _OPENAI_LEGACY and "openai" in self.imports:
            return ".".join(c)
        keywords = {k.arg for k in call.keywords}
        for shape, providers, words in _SHAPED:
            if (len(c) > len(shape) and tuple(c[-len(shape):]) == shape and project_imports & providers
                    and (None in keywords or keywords & words)):
                return ".".join(shape)
        if len(c) > 1 and c[-1] in _GOOGLE and self.google_ai:
            return c[-1]
        if len(c) == 2 and c[0] in self.litellm_modules and c[1] in _LITELLM:
            return "litellm." + c[1]
        if len(c) == 1 and c[0] in self.litellm_names:
            return "litellm." + self.origin[c[0]][1]
        if c[-1] in _LANGCHAIN and isinstance(call.func, ast.Attribute) and self._is_model(call.func.value):
            return "langchain." + c[-1]
        return None


def _decorator_values(call: ast.Call) -> dict:
    out = {name: None for name in _AUDIT_ARGS}
    for name, index in _AUDIT_ARGS.items():
        if index < len(call.args) and not any(isinstance(a, ast.Starred) for a in call.args[:index + 1]):
            out[name] = _literal(call.args[index])
    for k in call.keywords:
        if k.arg in out:
            out[k.arg] = _literal(k.value)
        elif k.arg is None:
            out = {n: (v if v is not None else RUN_TIME) for n, v in out.items()}
    if any(isinstance(a, ast.Starred) for a in call.args):
        out = {n: (v if v is not None else RUN_TIME) for n, v in out.items()}
    return out


def scan(root: str) -> Scan:
    """Scan every Python file under ``root``. Reads files; imports, runs and writes nothing."""
    result = Scan(root=os.path.abspath(root))
    positions = _client_parameters()
    files: list = []
    for rel, full in _walk(root, result):
        try:
            files.append(_File(rel, _parse(full), positions))
        except (SyntaxError, ValueError, UnicodeDecodeError, RecursionError, MemoryError, OSError) as exc:
            result.not_parsed.append((rel, type(exc).__name__))
            continue
        result.functions[rel] = [(min([n.lineno, *(d.lineno for d in n.decorator_list)]), n.end_lineno, n.name)
                                 for n in ast.walk(files[-1].tree)
                                 if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    above = _packages_above(root)
    project_modules = set().union(*(_module_names(f.rel, above) for f in files)) if files else set()
    project_imports = set().union(*(f.imports for f in files)) if files else set()
    clients_by_module = {}
    for f in files:
        for name in _module_names(f.rel, above):
            clients_by_module.setdefault(name, f.clients)
        result.clients.extend(f.all_clients)

    ai_nodes: list = []          # L75 · (file, node) of each AI call, in this order, for the follower
    calls_by_file: dict = {}     # L75 · each file's calls, gathered by the walk that already visits them
    for f in files:
        audited_nodes = []
        wrapped = {}
        for node in ast.walk(f.tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Call)
                    and f.is_audit(node.func, project_modules) and node.args and isinstance(node.args[0], ast.Name)):
                wrapped.setdefault(node.args[0].id, node.func)
        for node in ast.walk(f.tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            decorator = next((d for d in node.decorator_list if f.is_audit(d, project_modules)), None)
            decorator = decorator or wrapped.get(node.name)
            if decorator is None:
                continue
            audited_nodes.append(node)
            kind, client = _client_of(f, decorator, clients_by_module)
            values = _decorator_values(decorator)
            result.audited.append(Audited(f.rel, node.lineno, node.name, values["policy"], values["mode"],
                                          values["system_id"], kind, client))
        covered = {id(x) for n in audited_nodes for x in ast.walk(n)}
        file_calls = calls_by_file[f.rel] = []
        for node in ast.walk(f.tree):
            if isinstance(node, ast.Call):
                file_calls.append(node)
                kind = f.ai_kind(node, project_imports)
                if kind:
                    result.calls.append(Call(f.rel, node.lineno, kind, id(node) in covered))
                    ai_nodes.append((f, node))
    result.calls.sort(key=lambda c: (c.file, c.line))
    result.audited.sort(key=lambda a: (a.file, a.line))
    # L75 (f7-answer-safety.md, 4.2 A) · the follower reads the trees here, before they drop: no second parse.
    from . import answers
    result.answers = answers.follow(files, ai_nodes, calls_by_file, result.paths, above)
    # L81 (f7-answer-safety.md, section 10) · and what goes into the AI, from the same trees.
    from . import inputs
    result.inputs = inputs.follow(files, ai_nodes, calls_by_file, result.paths, above)
    for f in files:                       # F7 Amendment 34, R7: the module tables the followers shared go with them
        f.__dict__.pop("_followed_as", None)
    return result


def _client_of(f: _File, decorator: ast.Call, clients_by_module: dict):
    func = decorator.func
    if isinstance(func, ast.Name):
        return "default", None
    c = _chain(func)
    if len(c) != 2:
        return "unknown", None
    root = c[0]
    if root in f.foxy_modules:
        return "default", None
    if root in f.clients:
        return "code", f.clients[root]
    module, name = f.origin.get(root, (None, None))
    if module is not None:
        found = clients_by_module.get(module.lstrip("."), {}).get(name)
        if found is not None:
            return "code", found
    return "unknown", None
