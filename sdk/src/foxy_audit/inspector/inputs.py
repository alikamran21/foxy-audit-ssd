"""`foxy inspect`'s inputs: text from outside the app, and secrets from its settings, followed through the code to the
prompts of its AI calls, INP-001 to INP-003.

L81 (foxy-extras plans/features-2027/f7-answer-safety.md, section 10 with Amendment 33). ``scan`` hands this module the
trees it parsed and the AI calls it recognised, as it hands them to :mod:`.answers`: no second parse, no tree kept. It
reads trees only; it never imports or runs the project.

A SOURCE (N1, :func:`_Sources.kinds`) is one of eleven kinds, each found by its library's own names (read from each
library's source or documentation at Step 0, never installed): a web page or another system's answer the app fetched
(``web``), an email it read (``email``), an uploaded file or a document read with a document reader, even on a name the
code writes out (``file``, Q7), a search or document-store result (``search``), another AI's answer (``another AI``),
a tool's result sent back to the AI (``tool result``), text read from its database (``database``), a message read from
a Slack, Discord or Telegram history or search (``chat``; a bot's incoming message is the user's request, Q5), a file
from cloud storage or a message from a queue (``cloud or queue``), speech or a picture turned into text (``speech or
picture``), and a file opened by a name the code does not write out (``file named at run time``; pandas' ``read_csv``
and ``read_json`` are such readers, Q6). A SECRET (N2) is a setting read by a name the word rule (:func:`secret_name`)
reads as a secret's, a secrets store's read, a credential file named in the code, or text written in the code shaped
like a key, a connection string with a password, or a JWT. Not a source: the user's own request to the app, ``input()``,
``sys.argv``, a file whose name the code writes out, a setting whose name says no secret.

Each source is followed as :mod:`.answers` follows an AI's answer, on its steps (inside the function, one step into a
project function, one step back), with its stops counted by reason, and these differences:

* Q1 · a method called on a value that holds a source gives a value that holds it (``resp.json()``, ``f.read()``,
  ``loader.load()``), but the reading methods of ``answers._READS`` (``startswith``, ``count``, ``find`` and their kin),
  which give a number or a yes or no; another AI's answer keeps the answer follower's rules.
* A number made from it (``int``, ``float``, ``bool``, ``decimal.Decimal``) clears it; no escape does.
* THE PLACES are the AI calls' prompts only (N3, :func:`_prompt`): each shape's prompt arguments, its instructions
  (``system``, ``instructions``, ``system_instruction``, and a value inside a system or developer message, which takes
  the instructions' mark), and whether the call can run tools (``tools``, ``functions``, ``tool_choice``,
  ``function_call``, ``mcp_servers``, a ``config`` written at the call holding ``tools``, a LangChain model from
  ``bind_tools``). The chain a LangChain call is made on is part of its prompt; ``GenerativeModel(system_instruction=)``
  and the ``history`` of ``start_chat`` and ``chats.create`` are places of their own. ``config`` is read only when
  written out at the call. Tool schemas, ``previous_response_id`` and ``conversation`` are no prompt text.
* Q2 · in the source's own function, a source on a line after the prompt's last reaches it only when one loop
  (``for``, ``async for``, ``while``) holds both; one step in or back is unchanged.
* An AI call's own answer at its own prompt is no place; Q3 · another AI's answer counts only when it is written into
  text or into a user, system, developer or tool message: put back as the assistant's turn (a message whose role is
  ``assistant``, an ``AIMessage``, or the answer itself put into a list) it is not.

THE FINDINGS (N4): INP-003 for a secret anywhere in a prompt; INP-002 for outside text in the instructions or in a call
that can run tools (so a tool's result sent back to such a call, Q4); INP-001 for outside text in an ordinary message.
A place is the prompt's line, the function holding it, and the source's file, line and kind word. A line ending with
``# foxy: checked`` raises nothing and is counted.

L82 (F7 Amendment 37, #788 to #794): a word part right after a count (MAX, MIN, NUM, COUNT, TOTAL) says no secret, and
a webhook's URL is one (F1, as Amendment 38 narrows it); a file opened by a name that comes from the holding function's
parameters is judged at each call of it in the scanned folder, by what the call passes, and named there (F2); a tool
model's name counts only in the scope that binds it (F3); a credential file's name is read through the names it is bound
to (F4); an item assigned into a dict literal bound to a name takes its role (F5); a checked value put into a list stays
checked, and a settings read under its own ``get_secret_value()`` is one source (F6); an answer's id fields carry no
text (F7). Rework 1 (F7 Amendment 39, T1 to T6): F2 judges a function by its calls only when they are every use of its
name in the scanned folder; an id carries no text only when read from the answer itself, through attributes and items;
F4 reads no name the scope binds another way; a parameter's default carries its tools; every part after a count says
nothing, and a count as the last part cuts the name; WEBHOOKS lifts the URL cut as WEBHOOK does. Rework 2 (F7 Amendment
40, T7 to T9): a decorator other than one that caches hands the function on, and an import under another name or a
string ending in its name is a use of it too; an id carries no text only when traced to the answer itself. Rework 3
(F7 Amendment 42, T10 to T12): the names that are the answer are worked out once per run; a string counts only where
its last dotted part is a name; any AI call's answer is the answer.

L83 (F7 section 12 with Amendment 45, U1 to U7; #794, #801, #803, #804): a helper's answer is the answer where the
helper is called (U1); an id under a field the libraries fill with what the model wrote carries it (U2); a name the
scope writes into is not the answer, and a parameter the run entered through is only when the call gave it the answer
(U3); a name is read where Python binds it, a lambda's, a comprehension's, a class body's, a function's around it or the
module's (U4); a judgement a RecursionError stops is no judgement (U5); a builtin's name the project binds is not
Python's (U6); a comprehension's names are its own, a conditional or ``and``/``or`` of answers is one, and a tuple
target binds each of its names (U7).

CONTENT-BLIND: the result holds file paths, line numbers, function names, kind words and counts. A string of the project
is read only to see whether a file's name is written out or text has a secret's shape, and never kept; a setting's
name is read only to see whether it says a secret.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from . import answers as _a
from .scan import _GOOGLE, _chain
# L84 (F7 Amendment 51.6) · the secret rule and the part names the watch reads too live in names.py; each is
# imported back under its own name, so every reader of inputs.<name> keeps working.
from .names import (_ASSISTANT_ROLES, _CONNECTION, _COUNTS, _ENDINGS, _HOOKS, _NOT_FIRST,  # noqa: F401
                    _NOT_LAST, _PARTS, _TOOL_ROLES, _TOOL_TYPES, _WORDS, _says, secret_name)

WEB, EMAIL, FILE, SEARCH, AI, TOOL = "web", "email", "file", "search", "another AI", "tool result"
DATABASE, CHAT, CLOUD, SPEECH, NAMED = ("database", "chat", "cloud or queue", "speech or picture",
                                        "file named at run time")
#: The eleven kinds of outside text, the report's keys in this order (33.3).
KINDS = (WEB, EMAIL, FILE, SEARCH, AI, TOOL, DATABASE, CHAT, CLOUD, SPEECH, NAMED)
SETTING, STORE, CREDENTIAL, WRITTEN = "setting", "secrets store", "credential file", "written in the code"
#: The four kinds of secret, the report's keys in this order (33.3).
SECRETS = (SETTING, STORE, CREDENTIAL, WRITTEN)

#: The marks a value takes on its way (beside the answer follower's): inside a system or developer message, the
#: instructions'; for another AI's answer (Q3), written into text or a non-assistant message, or put back as the
#: assistant's turn. F7 Amendment 35, N1: text read from an answer (``_TEXT``), and that text put into a list or a fill
#: as it is (``_PUT``): the user's turn at a Gemini or LangChain call, the assistant's at any other.
_SYS, _WRAP, _ASST, _TEXT, _PUT = "instructions", "written", "assistant", "text", "put"
#: N1: the attributes that read an answer's text (a Gemini candidate's ``content`` is its turn, not its text).
_TEXT_ATTRS = frozenset({"text", "content", "output_text"})
#: L82, F7 (#794): an answer's id fields, read as attributes or items, which carry no text (rework 2, T9: traced to the
#: answer itself, :meth:`_Run.an_id`).
_IDS = frozenset({"call_id", "id", "tool_call_id", "response_id"})
#: Rework 2, T9: Python's own functions whose value, given the answer first, is the answer (``filter`` takes it second).
_AS_ANSWER = frozenset({"next", "iter", "list", "tuple", "sorted", "reversed"})
#: Rework 2, T7: the decorators from functools a function is still judged by its calls under.
_CACHES = frozenset({"cache", "lru_cache"})
#: L83, U2 (#804, 1): the fields the libraries fill with what the model wrote (tool-call arguments, structured output),
#: read from each library's response types (foxy-extras evidence/l83/step0): an id under one is the model's text.
_WROTE = frozenset({"arguments", "parsed_arguments", "parsed", "output_parsed", "parsed_output", "input", "custom",
                    "args", "partial_args", "action", "actions", "operation", "code"})
#: L83, U3 (a): the methods Python's own dict, list and set add content with.
_WRITES = frozenset({"append", "extend", "insert", "update", "setdefault", "add", "__setitem__"})
#: L83, U3 (b): where a call hands a run into a function the parameters it gave the answer (no name is spelled so).
_GIVEN = "(given the answer)"

# ── N1 and N2: the names, each read from its library at Step 0 (foxy-extras evidence/l81/step0) ─────────────────────
_HTTP = ("get", "post", "put", "patch", "delete", "head", "options", "request")
#: Functions and classes by their qualified name.
_BY_NAME = {
    **{f"{lib}.{m}": WEB for lib in ("requests", "httpx") for m in _HTTP},
    "httpx.stream": WEB, "urllib.request.urlopen": WEB, "trafilatura.fetch_url": WEB, "trafilatura.extract": WEB,
    "feedparser.parse": WEB, "newspaper.Article": WEB,
    **{f"email.{n}": EMAIL for n in ("message_from_bytes", "message_from_string", "message_from_binary_file",
                                     "message_from_file")},
    "email.parser.BytesParser": EMAIL, "email.parser.Parser": EMAIL, "mailbox.mbox": EMAIL, "mailbox.Maildir": EMAIL,
    "imap_tools.MailBox": EMAIL,
    **dict.fromkeys(("pypdf.PdfReader", "PyPDF2.PdfReader", "pdfplumber.open", "fitz.open", "pymupdf.open",
                     "pdfminer.high_level.extract_text", "docx.Document", "docx2txt.process", "pptx.Presentation",
                     "openpyxl.load_workbook", "pandas.read_excel", "unstructured.partition.auto.partition",
                     "unstructured.partition.pdf.partition_pdf", "markitdown.MarkItDown",
                     "docling.document_converter.DocumentConverter", "streamlit.file_uploader"), FILE),
    "wikipedia.summary": SEARCH, "wikipedia.page": SEARCH,
    "kafka.KafkaConsumer": CLOUD,
    "pytesseract.image_to_string": SPEECH, "pytesseract.image_to_data": SPEECH,
    "keyring.get_password": STORE, "keyring.get_credential": STORE, "netrc.netrc": STORE,
}
#: Classes by their last name, imported from a LangChain or LlamaIndex package.
_LOADERS = {
    **dict.fromkeys(("WebBaseLoader", "AsyncHtmlLoader", "RecursiveUrlLoader", "SitemapLoader", "UnstructuredURLLoader",
                     "PlaywrightURLLoader", "SeleniumURLLoader", "FireCrawlLoader", "SimpleWebPageReader",
                     "TrafilaturaWebReader", "BeautifulSoupWebReader"), WEB),
    **dict.fromkeys(("UnstructuredEmailLoader", "OutlookMessageLoader", "GMailLoader"), EMAIL),
    **dict.fromkeys(("PyPDFLoader", "PyMuPDFLoader", "PDFPlumberLoader", "UnstructuredPDFLoader", "Docx2txtLoader",
                     "UnstructuredWordDocumentLoader", "UnstructuredExcelLoader", "CSVLoader", "TextLoader",
                     "UnstructuredFileLoader", "DirectoryLoader", "UnstructuredMarkdownLoader", "JSONLoader",
                     "SimpleDirectoryReader", "PDFReader", "DocxReader", "LlamaParse"), FILE),
    **dict.fromkeys(("TavilySearchResults", "TavilySearch", "DuckDuckGoSearchRun", "DuckDuckGoSearchResults",
                     "GoogleSerperAPIWrapper", "WikipediaQueryRun", "WikipediaAPIWrapper", "ArxivQueryRun"), SEARCH),
    **dict.fromkeys(("SlackDirectoryLoader", "DiscordChatLoader", "TelegramChatFileLoader", "TelegramChatApiLoader"),
                    CHAT),
}
_LOADER_TOPS = ("langchain", "llama_index", "llama_parse", "llama_cloud_services")
#: Methods matched by their name in a file that imports one of the libraries named.
_METHODS = (
    ({"imaplib"}, {"fetch"}, EMAIL), ({"poplib"}, {"retr"}, EMAIL),
    ({"http"}, {"getresponse"}, WEB), ({"firecrawl"}, {"scrape_url"}, WEB),
    ({"playwright"}, {"content", "inner_text"}, WEB),
    ({"llama_index"}, {"retrieve", "aretrieve"}, SEARCH), ({"chromadb", "pinecone"}, {"query"}, SEARCH),
    ({"qdrant_client"}, {"query_points", "search"}, SEARCH), ({"weaviate"}, {"near_text", "hybrid", "bm25"}, SEARCH),
    ({"elasticsearch", "opensearchpy"}, {"search"}, SEARCH),
    ({"tavily"}, {"search", "get_search_context", "qna_search", "extract"}, SEARCH),
    ({"exa_py"}, {"search", "search_and_contents", "get_contents"}, SEARCH),
    ({"ddgs", "duckduckgo_search"}, {"text", "news"}, SEARCH), ({"serpapi"}, {"get_dict", "get_json", "search"}, SEARCH),
    ({"sqlite3", "psycopg", "psycopg2", "pymysql", "mysql", "sqlalchemy"}, {"fetchone", "fetchall", "fetchmany"},
     DATABASE),
    ({"sqlalchemy"}, {"scalars", "scalar", "scalar_one", "mappings"}, DATABASE),
    ({"pymongo", "motor"}, {"find", "find_one", "aggregate"}, DATABASE),
    ({"redis"}, {"hget", "hgetall", "lrange", "mget"}, DATABASE),
    ({"slack_sdk", "slack_bolt"}, {"conversations_history", "conversations_replies", "search_messages"}, CHAT),
    ({"discord"}, {"history"}, CHAT),
    ({"boto3", "aioboto3"}, {"get_object", "receive_message"}, CLOUD),
    ({"google"}, {"download_as_text", "download_as_bytes", "download_as_string"}, CLOUD),
    ({"azure"}, {"download_blob", "receive_messages", "receive_message"}, CLOUD),
    ({"kafka", "confluent_kafka"}, {"poll"}, CLOUD), ({"pika"}, {"basic_get"}, CLOUD),
    ({"whisper", "faster_whisper", "assemblyai"}, {"transcribe"}, SPEECH), ({"easyocr"}, {"readtext"}, SPEECH),
    ({"google"}, {"text_detection", "document_text_detection", "recognize"}, SPEECH),
    ({"boto3"}, {"detect_document_text", "analyze_document"}, SPEECH), ({"azure"}, {"recognize_once"}, SPEECH),
    ({"hvac"}, {"read_secret_version", "read_secret"}, STORE), ({"google"}, {"access_secret_version"}, STORE),
    ({"azure"}, {"get_secret"}, STORE),
)
#: F7 Amendment 35, N4: the names in ``_METHODS`` that Python's own library also uses (read from Python 3.13's standard
#: library and its built-in types, foxy-extras evidence/l81/rework2): such a method counts only on a receiver the
#: library's client made (:meth:`_Sources.comes_from`).
_SHARED = frozenset({"content", "extract", "fetch", "fetchall", "fetchmany", "fetchone", "find", "get_dict",
                     "getresponse", "history", "poll", "query", "retr", "retrieve", "search", "text"})
#: LangChain's vector store and retriever reads, in a file that imports a LangChain package.
_LANGCHAIN_SEARCH = frozenset({
    "similarity_search", "similarity_search_with_score", "similarity_search_with_relevance_scores",
    "similarity_search_by_vector", "max_marginal_relevance_search", "asimilarity_search",
    "asimilarity_search_with_score", "asimilarity_search_with_relevance_scores", "asimilarity_search_by_vector",
    "amax_marginal_relevance_search", "as_retriever", "get_relevant_documents", "aget_relevant_documents"})
#: What makes a receiver whose generic methods are sources: a client's HTTP methods, a redis client's get, a session's
#: get, a configparser's items, a vault client's read.
_HTTP_CLIENTS = frozenset({"requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient",
                           "aiohttp.ClientSession"})
_REDIS = frozenset({"redis.Redis", "redis.StrictRedis", "redis.from_url", "redis.Redis.from_url"})
_SQL_SESSIONS = frozenset({"sqlalchemy.orm.Session", "sqlalchemy.orm.session.Session"})
_CONFIG_PARSERS = frozenset({"configparser.ConfigParser", "configparser.RawConfigParser"})
_EXCHANGE_FOLDERS = frozenset({"inbox", "sent", "drafts", "junk", "trash", "outbox", "root", "msg_folder_root"})
_COLLECTIONS = frozenset({"get_collection", "create_collection", "get_or_create_collection"})
_OPENS = frozenset({"builtins.open", "io.open", "codecs.open"})
_FRAMES = {"pandas.read_csv": ("filepath_or_buffer",), "pandas.read_json": ("path_or_buf",)}
_SETTINGS_CALLS = frozenset({"os.environ.get", "os.getenv", "decouple.config"})
#: Every name a call's rule can match by (a function's, a class's or a method's last name): any other call is no
#: source, and is passed by before its name is resolved (L81's cost; ``recognize_*`` aside).
_CALL_NAMES = frozenset({
    *(q.rsplit(".", 1)[-1] for q in (*_BY_NAME, *_OPENS, *_FRAMES, *_SETTINGS_CALLS)), "get_key", *_LOADERS,
    "ToolMessage", "FunctionMessage", "from_function_response", "FunctionResponse", "create", "search",
    *(n for _, names, _ in _METHODS for n in names), *_LANGCHAIN_SEARCH, *_HTTP, "stream", "ws_connect", "get", "list",
    "all", "filter", "first", "one", "values", "values_list", "open", "get_secret_value", "get_parameter",
    "get_parameters", "get_parameters_by_path", "read", "read_text", "read_bytes"})
#: N2 (c): the end of a credential file's name written out in the code (rework 1, R4: also credentials.json,
#: client_secret*.json, token.json and .env).
_CREDENTIAL_FILE = re.compile(r"(\.pem|\.key|id_rsa|id_ed25519|id_ecdsa|id_dsa|credentials|credentials\.json"
                              r"|token\.json|\.env|\.netrc|service[_-]?account[^/\\]{0,200}\.json"
                              r"|client_secret[^/\\]{0,200}\.json)$", re.IGNORECASE)
#: R4: the home folder and the working folder are paths.
_HOMES = frozenset({"pathlib.Path.home", "pathlib.Path.cwd", "pathlib.PurePath.home", "pathlib.PurePath.cwd"})
#: N2 (d), with the SDK's own key patterns (policy._SECRET_RULES) and `names._CONNECTION`: a JWT's shape,
#: bounded, so it runs in linear time on any text.
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{5,4096}\.eyJ[A-Za-z0-9_-]{5,4096}\.[A-Za-z0-9_-]{5,4096}")

# ── N3: the places ─────────────────────────────────────────────────────────────────────────────────────────────
_TOOLS_KW = frozenset({"tools", "functions", "tool_choice", "function_call", "mcp_servers"})
#: The messages and contents a prompt is built of, which hold what they are made of: LangChain's message classes and
#: a prompt template's messages, and google-genai's contents and parts.
_MESSAGES = frozenset({"SystemMessage", "HumanMessage", "AIMessage", "ToolMessage", "FunctionMessage", "ChatMessage",
                       "format_messages", "format_prompt", "Content", "UserContent", "ModelContent", "Part",
                       "from_text"})


@dataclass(frozen=True)
class _Prompt:
    """A place: the expressions that are its messages, those that are its instructions, and whether it runs tools.
    ``user_items`` (rework 1, R1; N1): a Gemini or LangChain call, where text put into a list is the user's turn."""
    messages: tuple = ()
    instructions: tuple = ()
    tools: bool = False
    user_items: bool = False


def _kw(call: ast.Call, *names) -> list:
    return [k.value for k in call.keywords if k.arg in names]


def _at(call: ast.Call, *positions) -> list:
    return [call.args[i] for i in positions if i < len(call.args) and not isinstance(call.args[i], ast.Starred)]


def _some(value) -> bool:
    """A value that is not the constant ``None``: ``tools=None`` is no tools (rework 1, R6)."""
    return not (isinstance(value, ast.Constant) and value.value is None)


def _runs_tools(call: ast.Call) -> bool:
    return any(k.arg in _TOOLS_KW and _some(k.value) for k in call.keywords)


def _config(call: ast.Call) -> tuple:
    """A ``config`` written out at the call: (its system_instruction, whether it holds tools). One built elsewhere is
    not read."""
    instructions, tools = [], False
    for c in _kw(call, "config"):
        if isinstance(c, ast.Call):
            instructions += _kw(c, "system_instruction")
            tools = tools or any(_some(v) for v in _kw(c, "tools"))
        elif isinstance(c, ast.Dict):
            for k, v in zip(c.keys, c.values):
                if isinstance(k, ast.Constant) and k.value == "system_instruction":
                    instructions.append(v)
                elif isinstance(k, ast.Constant) and k.value == "tools":
                    tools = tools or _some(v)
    return instructions, tools


class _Tooled:
    """The names a file binds to a model that can run tools (LangChain's ``bind_tools``; N3, Google's model or chat
    built with tools), or to anything built from one. L82, F3 (#790): a name counts only where the scope that binds it
    reads it: the function's own, a function's around it, or the module's (for a module-level binding, or one a
    function declares ``global``), as Python reads a name. An attribute (``self.llm``) is still read by its dotted name,
    file-wide. Rework 1, T4: a parameter whose default holds such a model (read in the scope the default is written in)
    holds it in the function."""

    def __init__(self, f, mod):
        self.mod, self.google = mod, f.google_ai
        self.found: set = set()
        bindings = []
        for n in ast.walk(f.tree):
            if isinstance(n, ast.Assign):
                bindings += [(self.key(t), n.value) for t in n.targets if isinstance(t, (ast.Name, ast.Attribute))]
            elif isinstance(n, _a._DEFS):
                a = n.args
                given = [*a.posonlyargs, *a.args]
                bindings += [((id(n), p.arg), d) for p, d in zip(given[len(given) - len(a.defaults):], a.defaults)]
                bindings += [((id(n), p.arg), d) for p, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None]
        while True:
            before = len(self.found)
            for key, value in bindings:
                if key not in self.found and self.holds(value):
                    self.found.add(key)
            if len(self.found) == before:
                return

    def key(self, node):
        """Where a name read or bound at ``node`` lives: (the scope node's id, the name); an attribute, its dotted
        name."""
        if isinstance(node, ast.Attribute):
            return ".".join(_chain(node))
        mod = self.mod
        cls = mod.class_of(node)
        if cls is not None and node.id in mod.class_names(cls):
            return id(cls), node.id
        fn = mod.scope_of(node).node
        parents = mod.scopes()[2]
        while isinstance(fn, _a._DEFS):
            got = mod._kind(fn, node.id)
            if got is not None and got[0] == "global":
                break
            if got is not None and got[0] != "nonlocal":
                return id(fn), node.id
            fn = parents.get(id(fn))
        return id(mod.tree), node.id

    def holds(self, node) -> bool:
        """Is ``node`` a model that can run tools, or built from one?"""
        for n in ast.walk(node):
            if isinstance(n, ast.Call) and _makes_tools(n, self.google):
                return True
            if isinstance(n, (ast.Name, ast.Attribute)) and self.key(n) in self.found:
                return True
        return False


def _makes_tools(call: ast.Call, google: bool) -> bool:
    """A call that makes a model able to run tools: LangChain's ``bind_tools``; F7 Amendment 35, N3, in a file importing
    one of Google's AI packages, ``GenerativeModel(tools=...)`` or ``chats.create(config=...)`` holding tools."""
    if not isinstance(call.func, ast.Attribute) and not (google and isinstance(call.func, ast.Name)):
        return False
    chain = _chain(call.func)
    if chain[-1] == "bind_tools":
        return isinstance(call.func, ast.Attribute)
    if not google:
        return False
    if chain[-1] == "GenerativeModel":
        return any(_some(v) for v in _kw(call, "tools"))
    return chain[-2:] == ["chats", "create"] and _config(call)[1]


def _prompt(f, call: ast.Call, kind: str, tooled) -> _Prompt:
    """N3: an AI call's prompt, by the shape ``scan.ai_kind`` named; rework 1, R5: a ``**`` argument is one of its
    messages too, graded by the marks it carries."""
    shaped = _shaped(f, call, kind, tooled)
    stars = tuple(k.value for k in call.keywords if k.arg is None)
    if not stars:
        return shaped
    return _Prompt(shaped.messages + stars, shaped.instructions, shaped.tools, shaped.user_items)


def _shaped(f, call: ast.Call, kind: str, tooled) -> _Prompt:
    tools = _runs_tools(call)
    if kind.startswith(("chat.completions.", "openai.ChatCompletion.")):
        return _Prompt(tuple(_kw(call, "messages", "prediction")), (), tools)
    if kind in ("openai.Completion.create", "completions.create"):
        return _Prompt(tuple(_kw(call, "prompt", "suffix")), (), tools)
    if kind.startswith("messages."):
        return _Prompt(tuple(_kw(call, "messages")), tuple(_kw(call, "system")), tools)
    if kind.startswith("responses."):
        return _Prompt(tuple(_kw(call, "input", "prompt")), tuple(_kw(call, "instructions")), tools)
    if kind.startswith("models.generate_content"):
        instructions, config_tools = _config(call)
        return _Prompt(tuple(_kw(call, "contents")), tuple(instructions), tools or config_tools, True)
    if kind in _GOOGLE:
        instructions, config_tools = _config(call)
        made = (isinstance(call.func, ast.Attribute)                # N3: made on a model or chat built with tools
                and tooled(f).holds(call.func.value))
        return _Prompt(tuple(_at(call, 0) + _kw(call, "contents", "content", "message")), tuple(instructions),
                       tools or config_tools or made, True)
    if kind in ("litellm.completion", "litellm.acompletion"):
        return _Prompt(tuple(_at(call, 1) + _kw(call, "messages", "prediction")), (), tools)
    if kind == "litellm.text_completion":
        return _Prompt(tuple(_at(call, 0) + _kw(call, "prompt")), (), tools)
    if kind == "litellm.atext_completion":                  # its first positional is the model
        return _Prompt(tuple(_kw(call, "prompt")), (), tools)
    if kind in ("litellm.responses", "litellm.aresponses"):
        return _Prompt(tuple(_at(call, 0) + _kw(call, "input", "prompt")), tuple(_kw(call, "instructions")), tools)
    if kind.startswith("langchain."):
        receiver = call.func.value
        return _Prompt(tuple(_at(call, 0) + _kw(call, "input", "inputs") + [receiver]), (),
                       tools or tooled(f).holds(receiver), True)      # N1: text is the user's
    return _Prompt((), (), tools)


def _google_place(f, mod, call: ast.Call):
    """Google's places that are no AI call of their own: ``GenerativeModel(system_instruction=)``, and the ``history``
    of ``start_chat`` and of google-genai's ``chats.create``; in a file importing one of Google's AI packages."""
    if not f.google_ai or not isinstance(call.func, (ast.Name, ast.Attribute)):
        return None
    chain = _chain(call.func)
    if chain[-1] == "GenerativeModel" and (mod.qualname(call.func) or "").startswith(("google.", "vertexai.")):
        return _Prompt((), tuple(_kw(call, "system_instruction")), any(_some(v) for v in _kw(call, "tools")))
    if chain[-1] == "start_chat" and isinstance(call.func, ast.Attribute):
        return _Prompt(tuple(_kw(call, "history")), (), False)
    if chain[-2:] == ["chats", "create"]:
        instructions, tools = _config(call)
        return _Prompt(tuple(_kw(call, "history")), tuple(instructions), tools)
    return None


# ── N1 and N2: finding the sources in a file ───────────────────────────────────────────────────────────────────
def _params(fn) -> frozenset:
    return frozenset(p.arg for p in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs,
                                     *(v for v in (fn.args.vararg, fn.args.kwarg) if v is not None)))


# ── L83, U4 (#804, 3): a name read where Python reads it ─────────────────────────────────────────────────────────
def _around(mod, node, regions: dict) -> tuple:
    """The lambdas and comprehensions around ``node`` in its function's (or the module's) own code, outermost first:
    ("lambda", the lambda, 0), or ("comp", the comprehension, the number of its generators whose targets are bound
    where ``node`` is read: the ones before a generator's iterable or target, up to and with it for its ``if``, every
    one for the element; the first iterable runs outside it). Read once per function, into ``regions`` (rework 1, V4:
    only once the walk is done, so an error part way stores nothing)."""
    scope = mod.scope_of(node).node
    got = regions.get(id(scope))
    if got is None:
        got = {}
        stack = [(c, ()) for c in scope.body]
        while stack:
            n, around = stack.pop()
            if around:
                got[id(n)] = around
            if isinstance(n, _a._DEFS):
                stack += [(c, around) for c in _a._head(n)]          # its body is a scope of its own
            elif isinstance(n, ast.Lambda):
                a = n.args
                stack += [(d, around) for d in (*a.defaults, *(d for d in a.kw_defaults if d is not None))]
                stack.append((n.body, (*around, ("lambda", n, 0))))
            elif isinstance(n, _a._COMPS):
                gens = n.generators
                stack.append((gens[0].iter, around))
                for k, g in enumerate(gens):
                    stack += [(c, (*around, ("comp", n, k))) for c in ((g.iter,) if k else ()) + (g.target,)]
                    stack += [(c, (*around, ("comp", n, k + 1))) for c in g.ifs]
                elts = (n.key, n.value) if isinstance(n, ast.DictComp) else (n.elt,)
                stack += [(c, (*around, ("comp", n, len(gens)))) for c in elts]
            else:
                stack += [(c, around) for c in ast.iter_child_nodes(n)]
        regions[id(scope)] = got
    return got.get(id(node), ())


def _inner(mod, node: ast.Name, regions: dict):
    """U4's first part: ("lambda", the lambda) whose parameter the name read at ``node`` is, or ("comp", the generator)
    whose target it is (the latest bound where it is read); None for any other."""
    for kind, where, bound in reversed(_around(mod, node, regions)):
        if kind == "lambda":
            if node.id in _params(where):
                return kind, where
            continue
        for g in reversed(where.generators[:bound]):
            if node.id in _a._names_in(g.target):
                return kind, g
    return None


def _binder(mod, node: ast.Name, regions: dict):
    """Where Python binds the name read at ``node``: a lambda's or a comprehension's (:func:`_inner`); ("class", the
    class) for a name the class body it is read in binds; ("def", the function) for one the innermost function binding
    it binds (past a nonlocal one; a global one is the module's; a class body is skipped for the functions in it);
    ("module", the module) for one the module binds; None for a name no scope binds. Rework 1, V2 (finding 5): a class
    body's global name is the module's."""
    got = _inner(mod, node, regions)
    if got is not None:
        return got
    cls = mod.class_of(node)
    fn, parents = mod.scope_of(node).node, mod.scopes()[2]
    if cls is not None:
        kind = mod._kind(cls, node.id)
        if kind is not None and kind[0] == "global":
            fn = None
        elif node.id in mod.class_names(cls):
            return "class", cls
    while isinstance(fn, _a._DEFS):
        kind = mod._kind(fn, node.id)
        if kind is not None and kind[0] == "global":
            break
        if kind is not None and kind[0] != "nonlocal":
            return "def", fn
        fn = parents.get(id(fn))
    return ("module", mod.tree) if mod._kind(mod.tree, node.id) is not None else None


def _python(mod, node: ast.Name, regions: dict) -> bool:
    """L83, U6 (#801, 1): is the name read at ``node`` Python's own, bound by no scope U4 reads?"""
    return _binder(mod, node, regions) is None


def _root(node):
    """The name an item or attribute is read from, at any depth; None for any other root."""
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _stored(target) -> list:
    """The names a target binds (each name of it stored to, not one an item or attribute of it is read from)."""
    return [x for x in ast.walk(target) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)]


def _pairs(target, value) -> list:
    """L83, U7 (c): each name a target of ``=`` binds and the value it takes: a tuple, list or starred target over a
    display of the same length, element by element (a starred name takes each of the rest); over anything else, each
    of its names the whole value. An item or attribute target binds no name."""
    if isinstance(target, ast.Name):
        return [(target, value)]
    if not isinstance(target, (ast.Tuple, ast.List)):
        return []
    elts = target.elts
    stars = [i for i, t in enumerate(elts) if isinstance(t, ast.Starred)]
    values = value.elts if isinstance(value, (ast.Tuple, ast.List)) else None
    if (values is None or any(isinstance(v, ast.Starred) for v in values) or len(stars) > 1
            or (len(values) < len(elts) - 1 if stars else len(values) != len(elts))):
        return [(n, value) for n in _stored(target)]
    cut = stars[0] if stars else len(elts)
    after = len(elts) - cut - 1 if stars else 0
    out = [p for t, v in zip(elts[:cut], values[:cut]) for p in _pairs(t, v)]
    if stars:
        out += [(n, v) for n in _stored(elts[cut]) for v in values[cut:len(values) - after]]
        out += [p for t, v in zip(elts[cut + 1:], values[len(values) - after:]) for p in _pairs(t, v)]
    return out


def _constant(node) -> bool:
    """L83 rework 2, X2 and X3: a constant, or a conditional or ``and``/``or`` of constants only: no model text."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.IfExp):
        return _constant(node.body) and _constant(node.orelse)
    return isinstance(node, ast.BoolOp) and all(map(_constant, node.values))


class _Sources:
    """The sources of one file (N1, N2): each (kind, the nodes whose value is it, the scope it is followed in, the
    line it is named at), and (L82, F2) for a file a caller names, the run's ``call``: (the caller's file, the line of
    its call, the kind, (that call's id, this file, the open's line)). Rework 1, T1: ``loads`` counts, for the whole
    scanned folder, each name's loads (a bare name, or an attribute of that name), as :meth:`kinds` reads each file;
    rework 2, T8: and each import binding it under another name, and each string whose last dotted part it is (rework
    3, T11: a part that is a name; no other text is kept)."""

    def __init__(self, f, mod, settings: dict, project, callers=None, others=None, loads=None, regions=None):
        self.f, self.mod, self.imports = f, mod, f.imports
        self.settings, self.project = settings, project
        self.callers, self.others = callers, others          # F2: a function's calls; another file's sources
        self.loads = loads                                    # T1: {name: its loads in the folder}, shared
        self.regions = {} if regions is None else regions     # L83, U4: each function's lambdas and comprehensions
        self.secret_fields = frozenset().union(*settings.values()) if settings else frozenset()
        self.imported = frozenset(f.origin) | frozenset(f.plain)
        self._bound = None              # a name (or self.x) -> the values bound to it, file-wide, read when needed
        self._otherwise: dict = {}      # N8: a scope's body (by id) -> the names it binds by for, with, := or import
        self._assigned: dict = {}       # a scope's body (by id) -> {name: the values its own = binds the name to}
        self._given = None              # F2: (a function, the parameters read as written out) while one is judged
        self.judged: list = []          # F2, T1: (the function, the open's own source, the sources its calls name)

    @property
    def bound(self) -> dict:
        if self._bound is None:
            self._bound = {}
            for n in ast.walk(self.f.tree):
                if isinstance(n, ast.Assign):
                    pairs = [(t, n.value) for t in n.targets]
                elif isinstance(n, (ast.AnnAssign, ast.NamedExpr)) and n.value is not None:
                    pairs = [(n.target, n.value)]
                elif isinstance(n, (ast.With, ast.AsyncWith)):
                    pairs = [(i.optional_vars, i.context_expr) for i in n.items if i.optional_vars is not None]
                else:
                    continue
                for target, value in pairs:
                    if isinstance(target, (ast.Name, ast.Attribute)):
                        self._bound.setdefault(".".join(_chain(target)), []).append(value)
        return self._bound

    # ── what a receiver is ────────────────────────────────────────────────────────────────────────────────────
    def qual(self, node) -> str:
        """The qualified name ``mod.qualname`` gives, looked up only when the root name is imported somewhere in the
        file, or is a builtin's bare name: nothing else has one (L81's cost)."""
        if not isinstance(node, (ast.Name, ast.Attribute)):
            return ""
        root = _chain(node)[0]
        if root not in self.imported and not (isinstance(node, ast.Name) and root in _a._BUILTINS):
            return ""
        return self.mod.qualname(node) or ""

    def made(self, node, test, depth: int = 0) -> bool:
        """Is ``node`` a call ``test`` accepts, or a name the file binds only to such calls?"""
        if isinstance(node, ast.Call):
            return test(node)
        if isinstance(node, (ast.Name, ast.Attribute)) and depth < 4:
            values = self.bound.get(".".join(_chain(node)), [])
            return bool(values) and all(self.made(v, test, depth + 1) for v in values)
        return False

    def by_name(self, names):
        return lambda call: self.qual(call.func) in names

    @staticmethod
    def by_method(names):
        return lambda call: isinstance(call.func, ast.Attribute) and call.func.attr in names

    def written(self, node, depth: int = 0) -> bool:
        """A name the code writes out: text, an f-string of written-out parts, ``__file__``, ``os.path`` or
        ``pathlib.Path`` over written-out parts and ``/`` or ``.parent`` on them, or a name bound only to those in the
        function or at module level (never a parameter, nor a name bound another way too, N8)."""
        if depth > 8:
            return False
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            return True
        if isinstance(node, ast.JoinedStr):
            return all(isinstance(v, ast.Constant) or (isinstance(v, ast.FormattedValue)
                                                       and self.written(v.value, depth + 1)) for v in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
            return self.written(node.left, depth + 1) and self.written(node.right, depth + 1)
        if isinstance(node, ast.Attribute) and node.attr in ("parent", "parents"):
            return self.written(node.value, depth + 1)
        if isinstance(node, ast.Call):
            q = self.qual(node.func)
            if q in ("os.path.join", "os.path.dirname", "os.path.abspath", "os.path.realpath", "os.path.expanduser",
                     "pathlib.Path", "pathlib.PurePath"):
                return all(self.written(a, depth + 1) for a in node.args)
            if isinstance(node.func, ast.Attribute) and node.func.attr in ("resolve", "absolute", "joinpath",
                                                                           "expanduser"):
                return (self.written(node.func.value, depth + 1)
                        and all(self.written(a, depth + 1) for a in node.args))
            return False
        if isinstance(node, ast.Name):
            return node.id == "__file__" or self.name_written(node, depth)
        return False

    def name_written(self, node: ast.Name, depth: int) -> bool:
        """L83, U4 (#804, 3): a name read as Python reads it (:func:`_binder`): a lambda's parameter, a comprehension's
        target and a name no scope binds are not written out; a function's parameter only as F2 gives it; any other
        by the values the scope that binds it gives it, N8 applied there (rework 1, V2: :meth:`binder`)."""
        where = self.binder(node)
        if where is None or where[0] in ("lambda", "comp"):
            return False
        scope = where[1]
        if where[0] == "def" and node.id in _params(scope):
            given = self._given                               # L82, F2: one a call writes out, while it is judged
            return given is not None and given[0] is scope and node.id in given[1]
        if node.id in self.bound_otherwise(scope.body):
            return False                                      # F7 Amendment 35, N8
        values = self.assigned(scope.body).get(node.id)
        return bool(values) and all(self.written(v, depth + 1) for v in values)

    def binder(self, node: ast.Name):
        """L83 rework 1, V2 (finding 2): where the values of the name read at ``node`` are read. A name the function
        or class body it is read in declares ``global`` or ``nonlocal`` takes that scope's own values where the scope
        binds it (by ``=``, or by ``for``, ``with``, ``:=`` or an import, N8, as b81d8ead read a scope's own names);
        any other is read where Python binds it (:func:`_binder`)."""
        where = _binder(self.mod, node, self.regions)
        if where is not None and where[0] in ("lambda", "comp"):
            return where
        scope = self.mod.class_of(node)
        if scope is None:
            scope = self.mod.scope_of(node).node
        if isinstance(scope, (*_a._DEFS, ast.ClassDef)):
            kind = self.mod._kind(scope, node.id)
            if kind is not None and kind[0] in ("global", "nonlocal") and (
                    node.id in self.bound_otherwise(scope.body) or node.id in self.assigned(scope.body)):
                return ("class" if isinstance(scope, ast.ClassDef) else "def"), scope
        return where

    def assigned(self, body) -> dict:
        """The values a scope's own ``=`` (or an annotated one) binds each name to, read once per scope; L83, U4: a
        class body's are the class's; rework 1, V4: stored only once the walk is done."""
        got = self._assigned.get(id(body))
        if got is None:
            got = {}
            for n in _a._own(body, classes=False):
                if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                    for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                        if isinstance(t, ast.Name):
                            got.setdefault(t.id, []).append(n.value)
            self._assigned[id(body)] = got
        return got

    def values_of(self, node: ast.Name) -> list:
        """L82, F4: the values the scope that binds the name read at ``node`` gives it (L83, U4: as Python reads it,
        :func:`_binder`), as :meth:`name_written` reads them; none for a parameter, a lambda's or a comprehension's
        name, nor (rework 1, T3) for a name the scope binds by ``for``, ``with``, ``:=`` or an import (N8). L83 rework 1,
        V2: a global or nonlocal name by :meth:`binder`."""
        where = self.binder(node)
        if where is None or where[0] in ("lambda", "comp") or (where[0] == "def" and node.id in _params(where[1])):
            return []
        body = where[1].body
        return [] if node.id in self.bound_otherwise(body) else self.assigned(body).get(node.id, [])

    def name_text(self, node, depth: int = 0, args=None) -> str | None:
        """The text a file's name ends with, read to match a credential file's name; never kept. L82, F4 (#791): a name
        is read through the values it is bound to (:meth:`values_of`), and so is one at the end of an f-string; F2: a
        parameter through what a call passes it (``args``: the function, {parameter: (sources, expression)})."""
        if depth > 8:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.JoinedStr):
            if node.values and isinstance(node.values[-1], ast.FormattedValue):
                return self.name_text(node.values[-1].value, depth + 1, args)
            return "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
            return self.name_text(node.right, depth + 1, args)
        if isinstance(node, ast.Call) and node.args:
            return self.name_text(node.args[-1], depth + 1, args)
        if not isinstance(node, ast.Name):
            return None
        if args is not None and node.id in args[1] and self.mod.scope_of(node).node is args[0]:
            sources, expression = args[1][node.id]
            return sources.name_text(expression, depth + 1)
        for value in self.values_of(node):
            text = self.name_text(value, depth + 1, args)
            if text and _CREDENTIAL_FILE.search(text):
                return text
        return None

    def bound_otherwise(self, body) -> frozenset:
        """N8: the names a scope's own code binds by ``for``, ``with``, ``:=`` or an import, read once per scope; L83,
        U4: a class body's are the class's."""
        got = self._otherwise.get(id(body))
        if got is None:
            out = set()
            for n in _a._own(body, classes=False):
                if isinstance(n, (ast.Import, ast.ImportFrom)):
                    out.update((a.asname or a.name).split(".")[0] for a in n.names)
                    continue
                if isinstance(n, (ast.For, ast.AsyncFor)):
                    targets = [n.target]
                elif isinstance(n, (ast.With, ast.AsyncWith)):
                    targets = [i.optional_vars for i in n.items if i.optional_vars is not None]
                elif isinstance(n, ast.NamedExpr):
                    targets = [n.target]
                else:
                    continue
                out.update(x.id for t in targets for x in ast.walk(t) if isinstance(x, ast.Name))
            got = self._otherwise[id(body)] = frozenset(out)
        return got

    # ── each node ─────────────────────────────────────────────────────────────────────────────────────────────
    def kinds(self, prompts: dict, shapes) -> list:
        """The file's sources but those a function's calls judge (:attr:`judged`, settled by :func:`follow` once every
        file is read)."""
        out, under = [], set()
        self.judged = []
        loads = self.loads if self.loads is not None else {}
        for node in ast.walk(self.f.tree):
            if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load):
                name = node.id if isinstance(node, ast.Name) else node.attr
                loads[name] = loads.get(name, 0) + 1          # T1: each use of a name, counted as the walk passes
            elif isinstance(node, ast.ImportFrom):            # T8: an import binding a name under another
                for a in node.names:
                    if a.asname and a.asname != a.name:
                        loads[a.name] = loads.get(a.name, 0) + 1
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                name = node.value.rsplit(".", 1)[-1]           # T8: a string whose last dotted part is a name
                if name.isidentifier():                        # T11 (#800): and only then, so no text is kept
                    loads[name] = loads.get(name, 0) + 1
            try:
                kind = self.kind(node, prompts, shapes)
            except RecursionError:               # a binding too deep to read is no source; the rest are read
                continue
            if kind:
                out.append((kind, {id(node)}, self.mod.scope_of(node), node.lineno))
                if (kind == SETTING and isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr == "get_secret_value"):
                    under.add(id(node.func.value))      # L82, F6: the read under its own get_secret_value()
        out = [seed for seed in out if not seed[1] & under]
        return out + self.uploads()

    def kind(self, node, prompts: dict, shapes):
        if isinstance(node, ast.Call):
            return None if id(node) in prompts else self.call(node)
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            return self.attribute(node)
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
            return self.item(node)
        if isinstance(node, ast.Dict):
            return self.tool_message(node)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and shapes(node.value):
            return WRITTEN
        return None

    def attribute(self, node: ast.Attribute):
        attr = node.attr
        if attr == "files":
            return FILE if self.qual(node) == "flask.request.files" else None
        if attr == "FILES":
            return FILE if "django" in self.imports else None
        if attr == "page_source":
            return WEB if "selenium" in self.imports else None
        if attr in self.secret_fields and self.settings_object(node.value, attr):
            return SETTING                                  # a pydantic settings field the word rule names (R8)
        if isinstance(node.value, ast.Name) and "django" in self.imports and secret_name(attr):
            q = self.qual(node)
            return SETTING if q.startswith("django.conf.settings.") and q.count(".") == 3 else None
        return None

    def settings_object(self, node, attr: str) -> bool:
        """F7 Amendment 34, R8: is ``node`` an object of a settings class with the field ``attr``: made at the read,
        bound in this file only to one, or imported from a project module that binds it at its own level only to
        one? F7 Amendment 35, N5: a call of a project function whose every return is a call of the class is one too."""
        def of_class(call) -> bool:
            return (isinstance(call, ast.Call) and isinstance(call.func, (ast.Name, ast.Attribute))
                    and attr in self.settings.get(_chain(call.func)[-1], ()))

        def made(call, mod) -> bool:
            if of_class(call):
                return True
            fn = self.factory(call.func, mod)
            returns = [n.value for n in _a._own(fn.body) if isinstance(n, ast.Return)] if fn is not None else []
            return bool(returns) and all(of_class(v) for v in returns)
        if self.made(node, lambda call: made(call, self.mod)):
            return True
        q = self.qual(node)
        found = self.project(q) if q else None
        if not found or len(found[1]) != 1:
            return False
        name = found[1][0]
        values = [n.value for n in found[0].tree.body
                  if (isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets))
                  or (isinstance(n, ast.AnnAssign) and n.value is not None and isinstance(n.target, ast.Name)
                      and n.target.id == name)]
        return bool(values) and all(isinstance(v, ast.Call) and made(v, found[0]) for v in values)

    def factory(self, func, mod):
        """N5: the project function a call in ``mod`` names: a def at that module's own level, or one a project module
        defines that the name is imported from; None for any other."""
        if isinstance(func, ast.Name) and func.id in mod.defs:
            return mod.defs[func.id]
        q = mod.qualname(func) if isinstance(func, (ast.Name, ast.Attribute)) else None
        found = self.project(q) if q else None
        return found[0].defs.get(found[1][0]) if found and len(found[1]) == 1 else None

    def item(self, node: ast.Subscript):
        key = node.slice
        if not (isinstance(key, ast.Constant) and isinstance(key.value, str) and secret_name(key.value)):
            return None                                     # every item rule reads a setting the word rule names
        value = node.value
        if self.qual(value) == "os.environ" or self.made(value, self.by_name({"dotenv.dotenv_values"})):
            return SETTING
        if isinstance(value, ast.Subscript) and self.made(value.value, self.by_name(_CONFIG_PARSERS)):
            return SETTING
        return None

    def tool_message(self, node: ast.Dict):
        """A tool's result written into a message (Q4's sources): its content not written out."""
        keys = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)}
        role, kind = keys.get("role"), keys.get("type")
        if not ((isinstance(role, ast.Constant) and role.value in _TOOL_ROLES)
                or (isinstance(kind, ast.Constant) and kind.value in _TOOL_TYPES)):
            return None
        body = [v for k, v in keys.items() if k in ("content", "output")]
        return TOOL if body and not all(isinstance(b, ast.Constant) for b in body) else None

    def call(self, call: ast.Call):
        func = call.func
        if not isinstance(func, (ast.Name, ast.Attribute)):
            return None
        chain = _chain(func)
        last = chain[-1]
        if last not in _CALL_NAMES and not last.startswith("recognize_"):
            return None
        q = self.qual(func)
        if q in _BY_NAME:
            return _BY_NAME[q]
        if q in _OPENS:
            return self.opened([*_at(call, 0), *_kw(call, "file", "filename")][:1], call, _at(call, 1)
                               + _kw(call, "mode"))
        if q in _FRAMES:                                     # Q6: a reader of a file named at run time
            target = [*_at(call, 0), *_kw(call, *_FRAMES[q])][:1]
            if not target or self.written(target[0]):
                return None
            return None if self.by_caller(target[0], call, credential=False) else NAMED
        if q in _SETTINGS_CALLS:
            name = _at(call, 0)
            return SETTING if name and isinstance(name[0], ast.Constant) and secret_name(str(name[0].value)) else None
        if q == "dotenv.get_key":
            name = _at(call, 1)
            return SETTING if name and isinstance(name[0], ast.Constant) and secret_name(str(name[0].value)) else None
        if q.split(".")[0].startswith(_LOADER_TOPS) and last in _LOADERS:
            return _LOADERS[last]
        if last in ("ToolMessage", "FunctionMessage") and q.split(".")[0].startswith("langchain"):
            return self.tool_call(call, ("content",))
        if last in ("from_function_response", "FunctionResponse") and "google" in self.imports:
            return self.tool_call(call, ("response",))
        if chain[-3:] in (["audio", "transcriptions", "create"], ["audio", "translations", "create"]):
            return SPEECH
        if chain[-2:] == ["vector_stores", "search"]:
            return SEARCH
        if not isinstance(func, ast.Attribute) or (chain[0] in self.imported and self.mod.is_module(func.value)):
            return None
        return self.method(call, func.value, func.attr)

    def tool_call(self, call: ast.Call, names) -> str | None:
        body = _at(call, 0) + _kw(call, *names)
        return TOOL if body and not all(isinstance(b, ast.Constant) for b in body) else None

    def opened(self, target: list, call, mode: list):
        """``open`` and its kin for reading: a credential file (N2 (c); R4 and N7: by the end of its name, whatever its
        folder, written out or not; L82, F4: read through the names it is bound to), or a file named at run time (F2:
        judged at each call when its name comes from the parameters of the function holding it); a file the code names
        otherwise is no source."""
        if not target or any(isinstance(m, ast.Constant) and isinstance(m.value, str) and set(m.value) & set("wax")
                             for m in mode):
            return None
        text = self.name_text(target[0])
        if text and _CREDENTIAL_FILE.search(text):
            return CREDENTIAL
        if self.written(target[0]):
            return None
        return None if self.by_caller(target[0], call, credential=True) else NAMED

    def by_caller(self, target, at: ast.Call, credential: bool) -> bool:
        """L82, F2 (#789): a file whose name comes from the parameters of the function holding ``at`` (with parts
        written out) is judged at each call of that function in the scanned folder, by what the call passes: a name
        written out gives no source; a credential file's name (``credential``) a credential file; any other a file
        named at run time, in the caller at that call, followed from ``at`` (:attr:`judged`). True when the calls
        judged it. False, and nothing judged, for a name that comes from elsewhere too, a parameter the function binds
        again, a function the folder never calls, or one that calls itself: the file is then named at run time where
        it is opened, as before. Rework 1, T1: so it is too when the calls are not every use of the function's name
        (a callback, an alias, an attribute of that name; rework 2, T8: an import under another name, a string ending
        in it), which :func:`follow` reads once every file is read; and (T7) for a function a decorator hands on. L83,
        U5: so it is too when a RecursionError stops the judging part way: nothing it judged is kept (rework 2, X4:
        the first written check and the callers' walk among it)."""
        scope = self.mod.scope_of(at)
        fn = scope.node
        if not isinstance(fn, _a._DEFS) or self.callers is None or not all(map(self.caching, fn.decorator_list)):
            return False
        params = self.parameters(fn)
        found: list = []
        try:
            if not params or not self.written_given(target, fn, params):
                return False
            calls = self.callers(fn)
            if not calls or any(caller.node is fn for _, _, caller, _ in calls):
                return False
            for m, node, _, on_self in calls:
                args = self.passed(node, fn, on_self, params, self.others(m))
                text = self.name_text(target, args=(fn, args)) if credential else None
                if text and _CREDENTIAL_FILE.search(text):
                    kind = CREDENTIAL
                elif self.written_given(target, fn, frozenset(p for p, (s, e) in args.items() if s.written(e))):
                    continue
                else:
                    kind = NAMED
                found.append((kind, {id(at)}, scope, at.lineno,
                              (m.rel, node.lineno, kind, (id(node), self.mod.rel, at.lineno))))
        except RecursionError:          # L83, U5 (#804, 4): a judgement half made is no judgement; named at the open
            return False
        self.judged.append((fn, (NAMED, {id(at)}, scope, at.lineno), found))
        return True

    def caching(self, d) -> bool:
        """Rework 2, T7: is ``d`` a decorator a function is still judged by its calls under: ``staticmethod``,
        ``classmethod``, ``functools.cache`` or ``functools.lru_cache``, bare or called, written as ``functools.x`` or
        imported from functools under its own name? Any other hands the function on. L83, U6 (#801, 1): staticmethod,
        classmethod and the name functools are Python's only where no scope binds them (functools also where it is
        bound by importing functools)."""
        d = d.func if isinstance(d, ast.Call) else d
        if isinstance(d, ast.Name):
            if d.id in ("staticmethod", "classmethod"):
                return _python(self.mod, d, self.regions)
            return d.id in _CACHES and self.qual(d) == "functools." + d.id
        return (isinstance(d, ast.Attribute) and isinstance(d.value, ast.Name) and d.value.id == "functools"
                and d.attr in _CACHES
                and (self.qual(d) == "functools." + d.attr or _python(self.mod, d.value, self.regions)))

    def parameters(self, fn) -> frozenset:
        """F2: the parameters a call can name a file by: not ``*`` or ``**`` ones, nor one the function binds again
        (``=``, ``+=``, ``for``, ``with``, ``:=``)."""
        a = fn.args
        again = {n.id for n in _a._own(fn.body) if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)}
        return frozenset(p.arg for p in (*a.posonlyargs, *a.args, *a.kwonlyargs)) - again

    def written_given(self, target, fn, params) -> bool:
        """F2: is ``target`` written out, with ``fn``'s ``params`` read as written out?"""
        self._given = (fn, params)
        try:
            return self.written(target)
        finally:
            self._given = None

    def passed(self, call: ast.Call, fn, on_self: bool, params, caller) -> dict:
        """F2: what ``call`` gives each of ``params``, {parameter: (the sources to read it with, the expression)}: the
        argument, read in the caller's file, else the parameter's default, read in this one. A call with ``*`` or
        ``**`` gives none that is known; a parameter no argument gives and with no default is left out."""
        if any(isinstance(x, ast.Starred) for x in call.args) or any(k.arg is None for k in call.keywords):
            return {}
        a = fn.args
        every = [*a.posonlyargs, *a.args]
        positional = [p.arg for p in every][1 if on_self else 0:]
        defaults = dict(zip([p.arg for p in every[len(every) - len(a.defaults):]], a.defaults))
        defaults.update({p.arg: d for p, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None})
        given = {k.arg: k.value for k in call.keywords}
        out = {}
        for p in params:
            i = positional.index(p) if p in positional else len(call.args)
            if i < len(call.args):
                out[p] = (caller, call.args[i])
            elif p in given:
                out[p] = (caller, given[p])
            elif p in defaults:
                out[p] = (self, defaults[p])
        return out

    def method(self, call: ast.Call, receiver, name: str):
        imports, chain = self.imports, _chain(call.func)
        for libs, names, kind in _METHODS:
            if name in names and imports & libs and (name not in _SHARED or self.comes_from(receiver, libs)):
                return kind                                  # N4: a name Python's library uses, on the client's
        if any(i.startswith("langchain") for i in imports) and name in _LANGCHAIN_SEARCH:
            return SEARCH
        if name in (*_HTTP, "stream", "ws_connect") and self.made(receiver, self.by_name(_HTTP_CLIENTS)):
            return WEB
        if name in ("get", "list") and "googleapiclient" in imports and self.made(receiver, self.by_method({"messages"})):
            return EMAIL                                     # the Gmail API's users().messages().get/list
        if (name in ("all", "filter") and "exchangelib" in imports and isinstance(receiver, ast.Attribute)
                and receiver.attr in _EXCHANGE_FOLDERS):
            return EMAIL
        if name == "get" and "chromadb" in imports and self.made(receiver, self.by_method(_COLLECTIONS)):
            return SEARCH
        if "sqlalchemy" in imports:
            if name in ("all", "first", "one") and self.made(receiver, self.by_method({"query", "execute"})):
                return DATABASE
            if name == "get" and self.made(receiver, self.by_name(_SQL_SESSIONS)):
                return DATABASE
        if ("django" in imports and "objects" in chain
                and name in ("get", "filter", "all", "first", "values", "values_list")):
            return DATABASE
        if name == "get" and "redis" in imports and self.made(receiver, self.by_name(_REDIS)):
            return DATABASE
        if name == "get" and not call.args and imports & {"boto3", "aioboto3"} and self.made(
                receiver, self.by_method({"Object"})):
            return CLOUD                                     # S3's Object(...).get()
        if name == "open" and "google" in imports and self.made(receiver, self.by_method({"blob", "get_blob"})):
            return CLOUD
        if name.startswith("recognize_") and "speech_recognition" in imports:
            return SPEECH
        if name == "get_secret_value":                       # SecretStr's, or (with arguments) AWS's store
            return STORE if call.args or call.keywords else SETTING
        if name in ("get_parameter", "get_parameters", "get_parameters_by_path") and imports & {"boto3", "aioboto3"}:
            decrypted = any(k.arg == "WithDecryption" and isinstance(k.value, ast.Constant) and k.value.value is True
                            for k in call.keywords)
            return STORE if decrypted else None
        if name == "read" and "hvac" in imports and self.made(receiver, self.by_name({"hvac.Client"})):
            return STORE
        if name == "get" and self.made(receiver, self.by_name(_CONFIG_PARSERS)):
            key = _at(call, 1)
            return SETTING if key and isinstance(key[0], ast.Constant) and secret_name(str(key[0].value)) else None
        if (name == "get" and isinstance(receiver, ast.Subscript)
                and self.made(receiver.value, self.by_name(_CONFIG_PARSERS))):
            key = _at(call, 0)
            return SETTING if key and isinstance(key[0], ast.Constant) and secret_name(str(key[0].value)) else None
        if name in ("read_text", "read_bytes", "open") and self.is_path(receiver):
            if name == "open" and any(isinstance(m, ast.Constant) and isinstance(m.value, str)
                                      and set(m.value) & set("wax") for m in _at(call, 0) + _kw(call, "mode")):
                return None
            return self.opened([receiver], call, [])
        return None

    def comes_from(self, node, libs, depth: int = 0) -> bool:
        """F7 Amendment 35, N4: is ``node`` made by one of ``libs``: a name imported from it, a call, attribute or item
        of one, awaited or not, or a name (or ``self.x``) the file binds only to such values? ``depth`` counts the
        names followed (each other step reads a smaller part of the same expression)."""
        while isinstance(node, (ast.Await, ast.Call)):
            node = node.value if isinstance(node, ast.Await) else node.func
        if isinstance(node, (ast.Name, ast.Attribute)):
            q = self.qual(node)
            if q:
                return q.split(".")[0] in libs
            values = self.bound.get(".".join(_chain(node)), [])
            if values:
                return depth < 8 and all(self.comes_from(v, libs, depth + 1) for v in values)
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            return self.comes_from(node.value, libs, depth)
        return False

    def is_path(self, node, depth: int = 0) -> bool:
        """A path: ``pathlib.Path`` (or its home or working folder) made here, ``/`` or ``.parent`` on one (R4), or a
        name a constructor made one."""
        if depth > 8:
            return False
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return self.is_path(node.left, depth + 1)
        if isinstance(node, ast.Attribute) and node.attr == "parent":
            return self.is_path(node.value, depth + 1)
        if isinstance(node, ast.Call):
            return self.qual(node.func) in ("pathlib.Path", "pathlib.PurePath", *_HOMES)
        self.mod.kinds()                # what each name holds when a constructor made it, read only when needed
        return self.mod.kind(node) == "path"

    def uploads(self) -> list:
        """FastAPI's or Starlette's ``UploadFile`` parameters: each read of one in its function."""
        out = []
        if not self.imports & {"fastapi", "starlette"}:
            return out
        for fn in ast.walk(self.f.tree):
            if not isinstance(fn, _a._DEFS):
                continue
            for p in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs):
                if p.annotation is None or not any(isinstance(n, (ast.Name, ast.Attribute)) and _chain(n)[-1] ==
                                                   "UploadFile" for n in ast.walk(p.annotation)):
                    continue
                ids = {id(n) for n in ast.walk(fn) if isinstance(n, ast.Name) and n.id == p.arg
                       and isinstance(n.ctx, ast.Load)}
                if ids:
                    out.append((FILE, ids, next(s for s in self.mod.scopes()[0] if s.node is fn), p.lineno))
        return out


def _settings(files) -> dict:
    """The project's pydantic settings classes, defined at module level: each class name, and its fields whose names
    say a secret (N2 (a)); read on that class's objects only (R8)."""
    out: dict = {}
    for f in files:
        for cls in f.tree.body:
            if isinstance(cls, ast.ClassDef) and any(_chain(b)[-1] == "BaseSettings" for b in cls.bases
                                                     if isinstance(b, (ast.Name, ast.Attribute))):
                fields = {s.target.id for s in cls.body if isinstance(s, ast.AnnAssign)
                          and isinstance(s.target, ast.Name) and secret_name(s.target.id)}
                if fields:
                    out.setdefault(cls.name, set()).update(fields)
    return out


# ── the runs ───────────────────────────────────────────────────────────────────────────────────────────────────
#: R1: the message classes whose role is their name; ``Content`` and ``ChatMessage`` take the role written.
_ROLE_OF = {"SystemMessage": "system", "HumanMessage": "user", "ToolMessage": "tool", "AIMessage": "assistant",
            "UserContent": "user", "ModelContent": "model"}


def _mark(node, conversation: bool) -> frozenset:
    """The marks a value takes at ``node``: the instructions' inside a system or developer message; for another AI's
    answer (``conversation``), written into text or a non-assistant message, and the assistant's turn in an assistant
    message (R1). Put into a list as it is, or by a fill, it takes the assistant's turn too, or (N1) as text, the mark
    :meth:`_Run.told` reads by the call (:func:`_put`)."""
    out = set()
    role = None
    if isinstance(node, ast.Dict):
        keys = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)}
        r, t = keys.get("role"), keys.get("type")
        role = r.value if isinstance(r, ast.Constant) else None
        if conversation and isinstance(t, ast.Constant) and t.value in _TOOL_TYPES:
            out.add(_WRAP)          # R3: a text block takes its message's role, not this mark
    elif isinstance(node, ast.Tuple) and node.elts and isinstance(node.elts[0], ast.Constant):
        role = node.elts[0].value
    elif isinstance(node, ast.Call) and isinstance(node.func, (ast.Name, ast.Attribute)):
        name = _chain(node.func)[-1]
        if name in ("Content", "ChatMessage"):
            r = _kw(node, "role")
            role = r[0].value if r and isinstance(r[0], ast.Constant) else None
        else:
            role = _ROLE_OF.get(name)
    if role in ("system", "developer"):
        out.add(_SYS)
    if conversation:
        if role in ("system", "developer", "user", "human", "tool", "function"):
            out.add(_WRAP)
        elif role in _ASSISTANT_ROLES:
            out.add(_ASST)
        elif (isinstance(node, ast.JoinedStr) or (isinstance(node, ast.BinOp) and (
                isinstance(node.op, ast.Mod) or (isinstance(node.op, ast.Add) and any(
                    isinstance(x, ast.Constant) and isinstance(x.value, str) for x in (node.left, node.right)))))
              or (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                  and node.func.attr in ("format", "join"))):
            out.add(_WRAP)
    return frozenset(out)


def _put(t: frozenset) -> frozenset:
    """Q3: another AI's answer put into a list or a fill as it is, not written into anything: the assistant's turn;
    F7 Amendment 35, N1: when it is text read from the answer, the mark the call reads (:meth:`_Run.told`). L82, F6
    (#793): a value holding only the checked mark stays as it is, so it counts as checked."""
    if not t or _WRAP in t or _ASST in t or t <= _a._IS_CHECKED:
        return t
    return t | ({_PUT} if _TEXT in t else {_ASST})


def _candidate(node: ast.Attribute) -> bool:
    """N1: a Gemini candidate's ``content`` (``x.candidates[i].content``), its turn, not text."""
    v = node.value
    return (node.attr == "content" and isinstance(v, ast.Subscript) and isinstance(v.value, ast.Attribute)
            and v.value.attr == "candidates")


class _Run(_a._Run):
    """One scope followed for one source, on the answer follower's steps. ``call`` is (file, line, kind)."""

    def __init__(self, follower, mod, scope, sources, env, level, call):
        super().__init__(follower, mod, scope, sources, env, level, call)
        self.kind = call[2]
        self._loops = None
        self._roles = None
        self._bindings = None
        self._written = frozenset()
        self._answers = None
        # L83, U3 (b): the parameters the call gave the answer (decided in the caller's run, :meth:`parameters`), and
        # those it gave anything followed (the run entered through them)
        self.given = self.env.pop(_GIVEN, frozenset())
        self.entered = frozenset(self.env)
        # L83 rework 1, V1 (#803): for a run one step back, whether every value the helper returns is the answer,
        # decided in the helper's run (:meth:`_Follower.back`); its own source the answer then only. Rework 2, X1:
        # the verdict made for this run's own AI call, never another's
        self.helper_answer = follower.verdicts.get(call, False) if level == "back" else True
        self._returns_answer = None

    # ── what a value holds ────────────────────────────────────────────────────────────────────────────────────
    def state(self, node, overlay=None, guards=frozenset()) -> frozenset:
        conversation = self.kind == AI
        if conversation and id(node) not in self.sources and self.an_id(node):
            return _a._NONE                                   # L82, F7 (#794): an answer's id carries no text
        if (conversation and isinstance(node, (ast.List, ast.Tuple)) and id(node) not in self.sources
                and not (isinstance(node, ast.Tuple) and node.elts and isinstance(node.elts[0], ast.Constant))):
            # Q3: the answer put into a list as it is, not written into anything, is the assistant's turn, or (N1) as
            # text, the mark the call reads; a tuple whose first item is written out is a role and its text (R1)
            s = _a._NONE
            for e in node.elts:
                s = s | _put(self.state(e, overlay, guards))
            return s
        s = super().state(node, overlay, guards)
        if not s or s <= _a._IS_CHECKED or id(node) in self.sources:
            return s
        if (conversation and isinstance(node, ast.Attribute) and node.attr in _TEXT_ATTRS
                and not _candidate(node)):
            s = s | {_TEXT}                                   # N1: text read from the answer
        marks = _mark(node, conversation)
        if not marks:
            return s
        return (s - {_PUT} if _ASST in marks else s) | marks   # N1: a written assistant role takes the text within

    def an_id(self, node) -> bool:
        """L82, F7: is ``node`` an id field (:data:`_IDS`) of an answer? Rework 2, T9 (T2's reading replaced): only
        when what it is read from is traced to the answer (:meth:`answer`); any other carries what was stored there."""
        if isinstance(node, ast.Attribute):
            if node.attr not in _IDS:
                return False
        elif not (isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant)
                  and node.slice.value in _IDS):
            return False
        return self.answer(node.value, self.answers(), set())

    def answer(self, node, held, read: set) -> bool:
        """T9: is ``node``, read down attributes, items and ``await`` to its root, the answer: (a) an AI call's (rework
        3, T12: any the scan found, not only the followed one; L83, U1: or the followed run's own source, a helper's
        call one step back, rework 1, V1: where every value the helper returns is the answer); (b) a parameter of
        the scope (L83, U3 (b): one the run did not enter through, or one the call gave the answer, :meth:`answers`);
        (c) a name the scope binds only to the answer (:meth:`answers`; L83, U7 (a): a comprehension's target read
        inside it, by its own iterable, and a lambda's parameter never); a
        comprehension or a generator whose element is a name its own target binds from the answer; ``next``, ``iter``,
        ``list``, ``tuple``, ``sorted`` or ``reversed`` of the answer (``next`` with a default written out), or
        ``filter`` with the answer second (L83, U6: each Python's only where no scope binds it); (L83, U7 (b)) a
        conditional whose two values, or ``and`` or ``or`` whose every operand, is the answer or a constant? A display,
        any other call, a module's name and anything else are not; (L83, U2) nor anything read through a field the
        libraries fill with what the model wrote (:data:`_WROTE`). ``held``: the names that are the answer; each name
        read is put in ``read`` (T10)."""
        while isinstance(node, (ast.Attribute, ast.Subscript, ast.Await)):
            if (isinstance(node, ast.Attribute) and node.attr in _WROTE) or (
                    isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant)
                    and node.slice.value in _WROTE):
                return False                                  # L83, U2 (#804, 1): what the model wrote
            node = node.value
        if isinstance(node, ast.Name):
            read.add(node.id)
            inner = _inner(self.mod, node, self.F.regions)    # L83, U7 (a): a lambda's or a comprehension's own
            if inner is not None:
                return inner[0] == "comp" and self.over_answer(inner[1].iter, held, read)
            return node.id in held
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return isinstance(node.elt, ast.Name) and any(
                node.elt.id in _a._names_in(g.target) and self.over_answer(g.iter, held, read)
                for g in node.generators)
        if isinstance(node, (ast.IfExp, ast.BoolOp)):          # L83, U7 (b); rework 2, X2: one part the answer
            parts = [p for p in ((node.body, node.orelse) if isinstance(node, ast.IfExp) else node.values)
                     if not _constant(p)]
            return bool(parts) and all(self.answer(p, held, read) for p in parts)
        if not isinstance(node, ast.Call):
            return False
        if id(node) in self.F.prompts or (id(node) in self.sources and self.helper_answer):
            return True                     # T12 (#794): any AI call's answer; L83, U1 (#803): the run's own source,
            #                                 a helper's call one step back where it returns the answer only (V1)
        func, args = node.func, node.args
        if not (isinstance(func, ast.Name) and (func.id in _AS_ANSWER or func.id == "filter")
                and _python(self.mod, func, self.F.regions)):
            return False
        if func.id in _AS_ANSWER and (len(args) == 1 or (func.id == "next" and len(args) == 2
                                                         and isinstance(args[1], ast.Constant))):
            return self.answer(args[0], held, read)
        return func.id == "filter" and len(args) == 2 and self.answer(args[1], held, read)

    def over_answer(self, iterable, held, read: set) -> bool:
        """T9: for a ``for`` or comprehension target, each name of it: is ``iterable`` the answer, or ``enumerate`` of
        it (L83, U6: Python's)?"""
        if (isinstance(iterable, ast.Call) and isinstance(iterable.func, ast.Name) and iterable.func.id == "enumerate"
                and iterable.args and _python(self.mod, iterable.func, self.F.regions)):
            iterable = iterable.args[0]
        return self.answer(iterable, held, read)

    def returns_answer(self) -> bool:
        """L83 rework 1, V1 (#803, finding 1): is every value the followed function returns or yields (its own
        ``return`` and ``yield``) the answer by T9's own test, decided here, in the helper's run? Rework 2: (X1) a
        parameter of the function, or a name held only through one, is not, for it comes from the caller
        (:meth:`fixpoint`); (X2) a constant (:func:`_constant`), a bare ``return`` or ``yield`` and the end of the
        function neither make nor unmake the answer, so every other value must be the answer, and one at least."""
        if self._returns_answer is None:
            held = self.fixpoint(False)
            values = [n.value for n in _a._own(self.scope.body())
                      if isinstance(n, (ast.Return, ast.Yield, ast.YieldFrom)) and n.value is not None
                      and not _constant(n.value)]
            self._returns_answer = bool(values) and all(self.answer(v, held, set()) for v in values)
        return self._returns_answer

    def go(self, record: bool):
        if self.level == 0:
            self.F.going = self                               # V1: the run one step back is made from this one
        return super().go(record)

    def answers(self) -> frozenset:
        """T9, (b) and (c): the names every binding of which, in the followed scope, is a parameter or the answer.
        Rework 3, T10 (#799): worked out once per run, a fixpoint: every bound name starts as the answer; a name one of
        whose bindings is not, under the names still held, drops, and each name whose bindings read it is judged again,
        until nothing drops. So a name read while it is judged counts as the answer (a loop's own rebinding), and each
        name's bindings are read once, and once more for each name they read that drops. L83, U3: (a) a name the scope
        writes into is not the answer (:meth:`bindings`); (b) a parameter is the answer when the run did not enter
        through it (it holds nothing the run follows), or when the call gave it the answer by this test, decided in the
        caller's run (:meth:`parameters`). Rework 2, X3: a binding to a constant (:func:`_constant`) neither makes nor
        unmakes the answer, so a name is the answer when every other binding of it is, and one at least."""
        if self._answers is None:
            self._answers = self.fixpoint(True)
        return self._answers

    def fixpoint(self, params: bool) -> frozenset:
        """:meth:`answers`' fixpoint; with ``params`` False (L83 rework 2, X1, for V1's verdict) no parameter is the
        answer, so neither is a name held only through one."""
        bound = self.bindings()
        held, readers, todo = set(bound) - self._written, {}, list(bound)
        while todo:
            name = todo.pop()
            if name not in held:
                continue
            read: set = set()
            ways = [b for b in bound[name] if b is None or b[0] != "=" or not _constant(b[1])]
            kept = bool(ways) and all(b is not None and (
                (params and (name not in self.entered or name in self.given)) if b[0] == "param"
                else self.answer(b[1], held, read) if b[0] == "="
                else self.over_answer(b[1], held, read)) for b in ways)
            for r in read:
                readers.setdefault(r, set()).add(name)
            if not kept:
                held.discard(name)
                todo += readers.get(name, ())
        return frozenset(held)

    def bindings(self) -> dict:
        """T9: each name the followed scope binds, and to what: ("param", None) for a parameter; ("=", the value) by
        ``=``, an annotated ``=`` or ``:=``; ("in", the iterable) for each name of a ``for`` target; None for any other
        way (``with``, ``+=``, an import, a def or class, ``except``, a match, ``global``). L83, U7: (a) a class body's
        names are the class's and a comprehension's targets its own (a ``:=`` in one binds here); (c) a tuple, list or
        starred target of ``=`` binds each of its names (:func:`_pairs`). And (U3 (a)) the names the scope writes into:
        an item, slice or attribute of it stored to or deleted, at any depth, ``setattr`` on it, or a method of
        :data:`_WRITES` called on it or on an item or attribute of it."""
        if self._bindings is None:
            fn = self.scope.node
            out = {p: [("param", None)] for p in (_params(fn) if isinstance(fn, _a._DEFS) else ())}
            named: set = set()
            written: set = set()
            own = _a._own(self.scope.body(), classes=False)
            for n in own:
                if isinstance(n, ast.Assign):
                    pairs = [(t, ("=", v)) for target in n.targets for t, v in _pairs(target, n.value)]
                elif (isinstance(n, (ast.AnnAssign, ast.NamedExpr)) and n.value is not None
                      and isinstance(n.target, ast.Name)):
                    pairs = [(n.target, ("=", n.value))]
                elif isinstance(n, (ast.For, ast.AsyncFor)):
                    pairs = [(x, ("in", n.iter)) for x in ast.walk(n.target) if isinstance(x, ast.Name)]
                elif isinstance(n, ast.comprehension):
                    named.update(id(x) for x in ast.walk(n.target) if isinstance(x, ast.Name))
                    continue
                elif isinstance(n, (ast.Attribute, ast.Subscript)) and isinstance(n.ctx, (ast.Store, ast.Del)):
                    written.add(_root(n.value))
                    continue
                elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _WRITES:
                    written.add(_root(n.func.value))
                    continue
                elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "setattr" and n.args:
                    written.add(_root(n.args[0]))
                    continue
                else:
                    continue
                for t, b in pairs:
                    named.add(id(t))
                    out.setdefault(t.id, []).append(b)
            self._written = frozenset(written - {None})
            skip = named | _a._bare(own)
            for n in own:
                if isinstance(n, ast.Name):
                    names = [n.id] if isinstance(n.ctx, ast.Store) and id(n) not in skip else []
                elif isinstance(n, ast.alias):
                    names = [(n.asname or n.name).split(".")[0]]
                elif isinstance(n, (ast.Global, ast.Nonlocal)):
                    names = n.names
                else:              # except ... as, a match capture, a class: by their own fields (3.9 has no ast.Match*)
                    names = [x for x in (getattr(n, "name", None), getattr(n, "rest", None)) if isinstance(x, str)]
                for name in names:
                    out.setdefault(name, []).append(None)
            for d in _a._own_defs(self.scope.body(), classes=False):
                out.setdefault(d.name, []).append(None)
            self._bindings = out
        return self._bindings

    def parameters(self, call: ast.Call, fn, on_self: bool, overlay, guards) -> dict:
        """L83, U3 (b): beside what each parameter of ``fn`` holds, the parameters ``call`` gives the answer by T9's own
        test (:meth:`answer`), decided here in the caller's run, handed on under :data:`_GIVEN`; an argument after a
        ``*`` one, or given by ``**``, is none. Rework 1, V3 (finding 3): the ``*`` parameter is given the answer when
        every positional argument past the named ones is, and the ``**`` parameter when every keyword no named
        parameter takes is; a starred argument, or ``**`` at the call, gives either none."""
        states = super().parameters(call, fn, on_self, overlay, guards)
        if self.kind != AI or not states or not isinstance(fn, _a._DEFS):
            return states
        a = fn.args
        positional = [p.arg for p in (*a.posonlyargs, *a.args)][1 if on_self else 0:]
        named = {*positional, *(p.arg for p in a.kwonlyargs)}
        args, rest = [], []
        for i, arg in enumerate(call.args):
            if isinstance(arg, ast.Starred):
                rest = None
                break
            if i < len(positional):
                args.append((positional[i], arg))
            else:
                rest.append(arg)
        args += [(k.arg, k.value) for k in call.keywords if k.arg in named]
        held = self.answers()
        given = {p for p, arg in args if p in states and self.answer(arg, held, set())}
        others = None if any(k.arg is None for k in call.keywords) else [
            k.value for k in call.keywords if k.arg not in named]
        for p, values in ((a.vararg, rest), (a.kwarg, others)):
            if p is not None and p.arg in states and values is not None and all(
                    self.answer(v, held, set()) for v in values):
                given.add(p.arg)
        return {**states, _GIVEN: frozenset(given)} if given else states

    def call_state(self, call: ast.Call, overlay, guards) -> frozenset:
        s = super().call_state(call, overlay, guards)
        if s or not isinstance(call.func, (ast.Name, ast.Attribute)):
            return s
        if _chain(call.func)[-1] in _MESSAGES and not self.shadowed(call.func, overlay):
            return self.union(self.args_of(call), overlay, guards)     # a message holds what it is made of (N3)
        if self.kind == AI or not isinstance(call.func, ast.Attribute) or call.func.attr in _a._READS:
            return s
        on = call.func.value
        if self.shadowed(on, overlay) or self.mod.is_module(on):
            return s
        held = self.state(on, overlay, guards)               # Q1: a method on a source holds it
        return _a._undone(held) if held else s

    def bind_node(self, node) -> None:
        if self.kind == AI and isinstance(node, ast.Call):   # Q3: the answer put into a list by a fill, unwritten
            on, args = self.filled(node)
            self.put(self.env, self._key(on), _put(self.union(args, None, frozenset())))
            return
        if (self.kind == AI and isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Add)
                and isinstance(node.target, ast.Name) and self.listed(node.target.id)):
            self.bind(node.target, _put(self.state(node.value)))   # N2: += on a list carries as .extend does
            return
        super().bind_node(node)

    def bind(self, target, s: frozenset, value=None, into=None) -> None:
        """L82, F5 (#792): an item assigned into a name the followed scope binds to a dict literal takes that dict's
        role, as an item written in it does; a value holding only the checked mark stays as it is."""
        if (s and into is None and not s <= _a._IS_CHECKED and isinstance(target, ast.Subscript)
                and isinstance(target.value, ast.Name)):
            marks = self.role_of(target.value.id)
            if marks:
                s = (s - {_PUT} if _ASST in marks else s) | marks
        super().bind(target, s, value, into)

    def role_of(self, name: str) -> frozenset:
        """F5: the marks of the dict literals the followed scope's own code binds ``name`` to (:func:`_mark`)."""
        if self._roles is None:
            self._roles = {}
            for n in _a._own(self.scope.body()):
                if isinstance(n, (ast.Assign, ast.AnnAssign)) and isinstance(n.value, ast.Dict):
                    for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                        if isinstance(t, ast.Name):
                            self._roles[t.id] = self._roles.get(t.id, _a._NONE) | _mark(n.value, self.kind == AI)
        return self._roles.get(name, _a._NONE)

    def listed(self, name: str) -> bool:
        """F7 Amendment 35, N2: does the followed scope bind ``name`` to a list: a list display, ``list(...)``, or a
        fill's target?"""
        for n in _a._own(self.scope.body()):
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                if any(isinstance(t, ast.Name) and t.id == name for t in targets) and (
                        isinstance(n.value, (ast.List, ast.ListComp))
                        or (isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Name)
                            and n.value.func.id == "list")):
                    return True
            elif (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                  and n.func.attr in ("append", "extend", "insert") and isinstance(n.func.value, ast.Name)
                  and n.func.value.id == name):
                return True
        return False

    # ── the places ────────────────────────────────────────────────────────────────────────────────────────────
    def specs(self, call: ast.Call, overlay=None) -> list:
        return []                                             # the answer follower's places are not these

    def place(self, spec, node, exprs: list, guards, overlay, line=None, given=_a._NONE) -> bool:
        return False                                          # the answer follower's places weigh nothing here

    def at_call(self, call: ast.Call, guards: frozenset, overlay) -> None:
        prompt = self.F.prompts.get(id(call))
        if prompt is not None:
            if id(call) in self.sources:                      # an AI call's own answer at its own prompt
                return
            if self.weigh(call, prompt, guards, overlay):
                return
        if self.kind != AI and self.read_on(call, guards, overlay):
            return                                            # Q1: followed, not handed on
        if (isinstance(call.func, (ast.Name, ast.Attribute)) and _chain(call.func)[-1] in _MESSAGES
                and not self.shadowed(call.func, overlay)):
            return                                            # a message holds what it is made of (call_state)
        super().at_call(call, guards, overlay)

    def read_on(self, call: ast.Call, guards, overlay) -> bool:
        """A method on a value that holds the source, with no argument holding it: followed by Q1."""
        func = call.func
        if (not isinstance(func, ast.Attribute) or self.shadowed(func.value, overlay)
                or self.mod.is_module(func.value) or func.attr in _a._FILLS):
            return False
        if any(self.state(a, overlay, guards) for a in self.args_of(call)):
            return False
        return bool(self.state(func.value, overlay, guards))

    def weigh(self, call: ast.Call, prompt: _Prompt, guards, overlay) -> bool:
        """What reaches a prompt. True when a followed value is in it (raised, checked, marked, or not counted by Q2 or
        Q3), so the call hands nothing on."""
        given = _a._NONE
        for e in prompt.instructions:
            given = given | self.state(e, overlay, guards)
        told = _a._NONE
        for e in prompt.messages:
            told = told | self.told(e, prompt, overlay, guards)
        s = given | told
        if not s:
            return False
        if self.kind == AI and _ASST in told and _WRAP not in told and not any(t != _a._CHECKED for t in given):
            return True                                       # Q3: the assistant's turn (R2: in the messages only)
        if not self.record:
            return True
        rel, line = self.mod.rel, call.lineno
        own = self.call[3][1:] if len(self.call) > 3 else self.call[:2]       # L82, F2: the open's, not the caller's
        if (self.level == 0 and own[0] == rel and own[1] > (call.end_lineno or line)
                and not self.in_one_loop(own[1], line)):
            return True                                       # Q2: after the prompt, no loop around both
        if self.F.is_marked(self.mod, line):
            self.F.marked.add((rel, line))
            return True
        if not any(t != _a._CHECKED for t in s):
            self.F.checked.add((rel, line))
            return True
        if self.kind in SECRETS:
            finding = "INP-003"
        elif any(t != _a._CHECKED for t in given) or _SYS in told or prompt.tools:
            finding = "INP-002"
        else:
            finding = "INP-001"
        where = {"file": rel, "line": line}
        if self.scope.name is not None:
            where["function"] = self.scope.name
        where.update(source_file=self.call[0], source_line=self.call[1], source=self.kind)
        self.F.places[(finding, *where.values())] = (finding, where)
        self.F.reached.add((rel, line))
        return True

    def told(self, e, prompt: _Prompt, overlay, guards) -> frozenset:
        """What one message expression holds. R1 and N1: text put into a list or a fill as it is, the user's turn at a
        Gemini or LangChain call, the assistant's at any other."""
        s = self.state(e, overlay, guards)
        if _PUT not in s:
            return s
        return (s - {_PUT}) | ({_WRAP} if prompt.user_items else {_ASST})

    def in_one_loop(self, a: int, b: int) -> bool:
        if self._loops is None:
            self._loops = [(n.lineno, n.end_lineno or n.lineno) for n in _a._own(self.scope.body())
                           if isinstance(n, (ast.For, ast.AsyncFor, ast.While))]
        low, high = min(a, b), max(a, b)
        return any(start <= low and high <= end for start, end in self._loops)


class _Follower(_a._Follower):
    def __init__(self, files, calls_by_file: dict, paths, above):
        super().__init__(files, calls_by_file, paths, above)
        self.prompts: dict = {}
        self.reached: set = set()
        self._callers: dict = {}
        self.regions: dict = {}             # L83, U4: each function's lambdas and comprehensions, read once
        self.going = None                   # L83 rework 1, V1: the run at level 0 now followed
        self.verdicts: dict = {}            # V1, rework 2 X1: each AI call's verdict for the runs one step back from it

    def run(self, mod, scope, sources, env, level, call):
        return _Run(self, mod, scope, sources, env, level, call)

    def callers(self, fn) -> list:
        """L82, F2: each call of ``fn`` in the scanned folder, found as one step back finds them: (its module, the
        call, the scope it sits in, whether it is called on self), in file and call order; a call inside ``fn`` too.
        L83 rework 2, X4: stored only once the walk is done, so an error part way stores nothing."""
        got = self._callers.get(id(fn))
        if got is None:
            got = []
            for m, node in self.named().get(fn.name, ()):
                caller = m.scope_of(node)
                found = self.function(m, node, caller)
                if found is not None and found[1] is fn:
                    got.append((m, node, caller, found[2]))
            self._callers[id(fn)] = got
        return got

    def back(self, mod, scope, call) -> None:
        """One step back; L82, F2: for a file a caller names at run time, to that call only. L83 rework 1, V1 (#803):
        each run one step back from the answer is handed whether every value the function returns is the answer,
        decided in the run it is made from (:meth:`_Run.returns_answer`)."""
        if len(call) < 4:
            # only an AI call's answer is read for ids (:meth:`_Run.an_id`): no other run is judged (the cost)
            self.verdicts[call] = self.going.kind == AI and self.going.returns_answer()
            super().back(mod, scope, call)
            return
        fn = scope.node
        if (id(fn), call) in self._back:
            return
        self._back.add((id(fn), call))
        for m, node, caller, _ in self.callers(fn):
            if id(node) == call[3][0]:
                self.run(m, caller, {id(node)}, {}, "back", call).go(record=True)


@dataclass
class Inputs:
    """What the inputs follower found: the places (finding id, where), and the report's ``inputs`` block."""
    places: list = field(default_factory=list)
    block: dict = field(default_factory=dict)


def follow(files, ai: list, calls_by_file: dict, paths, above) -> Inputs:
    """Follow every source and secret of the parsed ``files`` to the prompts of the AI calls (``ai``: (file, call node)
    in the scan's order). With no AI call, nothing is followed."""
    from .. import policy                                     # its key patterns, N2 (d)
    rules = [rx for _, _, rx in policy._SECRET_RULES] + [_CONNECTION, _JWT]

    def shaped(text: str) -> bool:
        return any(rx.search(text) for rx in rules)

    follower = _Follower(files, calls_by_file, paths, above)
    project_imports = set().union(*(f.imports for f in files)) if files else set()
    tooled_cache: dict = {}

    def tooled(f):
        if id(f) not in tooled_cache:
            tooled_cache[id(f)] = _Tooled(f, follower.module(f))
        return tooled_cache[id(f)]

    for f in files:
        mod = follower.module(f)
        for node in calls_by_file.get(f.rel, ()):
            kind = f.ai_kind(node, project_imports)
            place = _prompt(f, node, kind, tooled) if kind else _google_place(f, mod, node)
            if place is not None:
                follower.prompts[id(node)] = place
    counts = {kind: 0 for kind in (*KINDS, *SECRETS)}
    if ai:
        seeds = []
        settings = _settings(files)
        sources_of: dict = {}
        loads: dict = {}

        def others(mod):                     # L82, F2: each file's sources, also read for the calls it makes
            if id(mod) not in sources_of:
                sources_of[id(mod)] = _Sources(mod.f, mod, settings, follower.project, follower.callers, others,
                                               loads, follower.regions)
            return sources_of[id(mod)]
        for f in files:
            mod = follower.module(f)
            seeds += [(mod, seed) for seed in others(mod).kinds(follower.prompts, shaped)]
        for f in files:                      # F2, rework 1, T1: its calls judge a function only when they are every
            mod = follower.module(f)         # use of its name in the folder; else the open names its file at run time
            for fn, own, judged in others(mod).judged:
                every = loads.get(fn.name, 0) == len(follower.callers(fn))
                seeds += [(mod, seed) for seed in (judged if every else [own])]
        sources_of.clear()
        seeds += [(follower.module(f), (AI, {id(node)}, follower.module(f).scope_of(node), node.lineno))
                  for f, node in ai]
        for mod, (kind, ids, scope, line, *given) in seeds:
            counts[kind] += 1
            call = given[0] if given else (mod.rel, line, kind)
            try:
                follower.run(mod, scope, ids, {}, 0, call).go(record=True)
            except RecursionError:
                # An expression deeper than Python's own limit stops the following of this one source; what it
                # found before stays, and it is counted (as the answer follower counts an AI call, R11).
                follower.stopped[_a.STOPPED[3]].add(call[:3])

    def order(item):
        fid, w = item
        return w["file"], w["line"], w["source_file"], w["source_line"], w["source"], fid
    places = sorted(follower.places.values(), key=order)
    block = {"calls": len(ai), "sources": {k: counts[k] for k in KINDS},
             "secrets": {k: counts[k] for k in SECRETS}, "reached": len(follower.reached),
             "checked": len(follower.checked), "marked": len(follower.marked),
             "stopped": {reason: len(follower.stopped[reason]) for reason in _a.STOPPED}}
    return Inputs(places=places, block=block)
