"""L58 · the Inspector's coverage scan (`foxy inspect`, INS-7), on a seeded project with a known answer.

foxy-extras plans/features-2027/f1-inspector.md, section 5 and Amendment 1 (A1.7): the scan parses Python with `ast`,
never imports or runs it, finds calls of a fixed list of AI client shapes, and reports each one that no function
decorated with `audit` encloses. Every AI-looking line of the fixture carries its answer:

  # EXPECT: COV            an AI call no audited function covers: the scan flags it
  # EXPECT: COV MISS       the same, but outside what a static scan of the fixed list sees (a stated limit)
  # EXPECT: OK             an AI call an audited function covers: not flagged
  # EXPECT: OK FALSE-HIT   covered at run time, flagged anyway (the lexical rule's stated limit)
  # EXPECT: NONE           not an AI call: not flagged

Step 0 measured 4 misses and 1 false hit on this project, and they are pinned here, so a change to the list or the
rules shows up as a changed count rather than as silence.
"""
from __future__ import annotations

import os
import pathlib
import re
import sys

import pytest

from foxy_audit.inspector import scan as sc

REPO = pathlib.Path(__file__).resolve().parents[2]
needs_checkout = pytest.mark.skipif(not (REPO / "demo" / "run_demo.py").exists(),
                                    reason="demo/ is not in the sdist")

FIXTURE = {
    "app/__init__.py": "",
    "app/observability.py": '''
from foxy_audit import FoxyClient
foxy_client = FoxyClient()
''',
    "app/openai_plain.py": '''
import foxy_audit as foxy
from openai import OpenAI, AsyncOpenAI
client = OpenAI()
aclient = AsyncOpenAI()

def ask(p):
    return client.chat.completions.create(model="m", messages=[{"role": "user", "content": p}])  # EXPECT: COV

@foxy.audit(policy="hipaa", mode="block")
def ask_audited(p):
    return client.chat.completions.create(model="m", messages=p)  # EXPECT: OK

@foxy.audit("gdpr")
async def ask_async(p):
    return await aclient.chat.completions.create(model="m", messages=p)  # EXPECT: OK

async def ask_async_bare(p):
    return await aclient.chat.completions.create(model="m", messages=p)  # EXPECT: COV

def responses(p):
    return client.responses.create(model="m", input=p)  # EXPECT: COV

def legacy_completions(p):
    return client.completions.create(model="m", prompt=p)  # EXPECT: COV

def parsed(p):
    return client.beta.chat.completions.parse(model="m", messages=p)  # EXPECT: COV

summarise = lambda p: client.chat.completions.create(model="m", messages=p)  # EXPECT: COV

@foxy.audit(policy="default")
def outer(p):
    def inner():
        return client.chat.completions.create(model="m", messages=p)  # EXPECT: OK
    return inner()

def outer_plain(p):
    def inner():
        return client.chat.completions.create(model="m", messages=p)  # EXPECT: COV
    return inner()
''',
    "app/legacy_openai.py": '''
import openai
def old(p):
    return openai.ChatCompletion.create(model="m", messages=p)  # EXPECT: COV
''',
    "app/spellings.py": '''
import foxy_audit
from foxy_audit import audit as fa, FoxyClient
from openai import OpenAI
client = OpenAI()
fx = FoxyClient()
ctx = {"client": fx}

@fa("gdpr")
def a1(p):
    return client.chat.completions.create(model="m", messages=p)  # EXPECT: OK

@foxy_audit.audit(policy="soc2")
def a2(p):
    return client.chat.completions.create(model="m", messages=p)  # EXPECT: OK

@fx.audit(policy="hipaa_basic", mode="redact")
def a3(p):
    return client.chat.completions.create(model="m", messages=p)  # EXPECT: OK

@ctx["client"].audit(policy="hipaa")
def a4(p):
    return client.chat.completions.create(model="m", messages=p)  # EXPECT: OK

class Bot:
    @fx.audit(policy="gdpr")
    def ask(self, p):
        return client.chat.completions.create(model="m", messages=p)  # EXPECT: OK

    def ask_plain(self, p):
        return client.chat.completions.create(model="m", messages=p)  # EXPECT: COV

def raw_ask(p):
    return client.chat.completions.create(model="m", messages=p)  # EXPECT: OK
ask = fx.audit(policy="hipaa")(raw_ask)
''',
    "app/imported_client.py": '''
from app.observability import foxy_client
from openai import OpenAI
client = OpenAI()

@foxy_client.audit(policy="hipaa")
def ask(p):
    return client.chat.completions.create(model="m", messages=p)  # EXPECT: OK
''',
    "app/helpers.py": '''
import foxy_audit as foxy
from openai import OpenAI
client = OpenAI()

def _call_model(p):
    return client.chat.completions.create(model="m", messages=p)  # EXPECT: OK FALSE-HIT

@foxy.audit(policy="hipaa")
def ask(p):
    return _call_model(p)

def _shared(p):
    return client.chat.completions.create(model="m", messages=p)  # EXPECT: COV

@foxy.audit(policy="hipaa")
def audited_path(p):
    return _shared(p)

def unaudited_path(p):
    return _shared(p)
''',
    "app/anthropic_calls.py": '''
import anthropic
client = anthropic.Anthropic()

def ask(p):
    return client.messages.create(model="m", max_tokens=10, messages=p)  # EXPECT: COV

def beta(p):
    return client.beta.messages.create(model="m", max_tokens=10, messages=p)  # EXPECT: COV

async def streamed(p):
    async with client.messages.stream(model="m", max_tokens=10, messages=p) as s:  # EXPECT: COV
        return s
''',
    "app/sms.py": '''
from twilio.rest import Client
sms = Client("sid", "token")
def notify(n):
    return sms.messages.create(to=n, from_="+1", body="hello")  # EXPECT: NONE
''',
    "app/sms_and_claude.py": '''
import anthropic
from twilio.rest import Client
sms = Client("sid", "token")
def notify(n):
    return sms.messages.create(to=n, from_="+1", body="hello")  # EXPECT: NONE
''',
    "app/injected.py": '''
class Service:
    def __init__(self, llm_client):
        self.client = llm_client
    def ask(self, p):
        return self.client.messages.create(model="m", max_tokens=10, messages=p)  # EXPECT: COV
''',
    "app/gemini_new.py": '''
from google import genai
client = genai.Client()
def ask(p):
    return client.models.generate_content(model="gemini", contents=p)  # EXPECT: COV
async def ask_async(p):
    return await client.aio.models.generate_content(model="gemini", contents=p)  # EXPECT: COV
def stream(p):
    return client.models.generate_content_stream(model="gemini", contents=p)  # EXPECT: COV
def chat(p):
    session = client.chats.create(model="gemini")
    return session.send_message(p)  # EXPECT: COV
''',
    "app/gemini_old.py": '''
import google.generativeai as genai
model = genai.GenerativeModel("gemini-pro")
def ask(p):
    return model.generate_content(p)  # EXPECT: COV
async def ask_async(p):
    return await model.generate_content_async(p)  # EXPECT: COV
''',
    "app/chat_window.py": '''
class Window:
    def send_message(self, text):
        return text
def press(w):
    return w.send_message("hi")  # EXPECT: NONE
''',
    "app/litellm_calls.py": '''
import litellm
from litellm import acompletion
def ask(p):
    return litellm.completion(model="m", messages=p)  # EXPECT: COV
async def ask_async(p):
    return await acompletion(model="m", messages=p)  # EXPECT: COV
''',
    "app/langchain_calls.py": '''
from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate
llm = ChatOpenAI(model="m")
prompt = ChatPromptTemplate.from_template("{q}")
chain = prompt | llm
def ask(p):
    return llm.invoke(p)  # EXPECT: COV
async def ask_async(p):
    return await llm.ainvoke(p)  # EXPECT: COV
def via_chain(p):
    return chain.invoke({"q": p})  # EXPECT: COV
def retrieve(retriever, q):
    return retriever.invoke(q)  # EXPECT: NONE
class Agent:
    def __init__(self):
        self.llm = ChatOpenAI(model="m")
    def run(self, p):
        return self.llm.invoke(p)  # EXPECT: COV
''',
    "app/dynamic.py": '''
from openai import OpenAI
client = OpenAI()
def dyn(p):
    return getattr(client.chat.completions, "create")(model="m", messages=p)  # EXPECT: COV MISS
def aliased(p):
    create = client.chat.completions.create
    return create(model="m", messages=p)  # EXPECT: COV MISS
''',
    "app/other_audit.py": '''
from security_lib import auditor
from openai import OpenAI
client = OpenAI()
@auditor.audit("pci")
def ask(p):
    return client.chat.completions.create(model="m", messages=p)  # EXPECT: COV
''',
    "app/raw_http.py": '''
import requests
def ask(p):
    return requests.post("https://api.openai.com/v1/responses", json={"input": p})  # EXPECT: COV MISS
''',
    "app/bedrock.py": '''
import boto3
rt = boto3.client("bedrock-runtime")
def ask(p):
    return rt.converse(modelId="m", messages=p)  # EXPECT: COV MISS
''',
    "app/side_effects.py": '''
import pathlib
pathlib.Path("SCAN_IMPORTED_ME.marker").write_text("imported")
raise SystemExit("the scan imported this file")
''',
    "app/broken.py": '''
def broken(:
    pass
''',
    ".venv/lib/python3.12/site-packages/openai_user.py": '''
from openai import OpenAI
OpenAI().chat.completions.create(model="m", messages=[])
''',
    "venv2/pyvenv.cfg": "home = /usr/bin\n",
    "venv2/lib/thing.py": '''
from openai import OpenAI
OpenAI().chat.completions.create(model="m", messages=[])
''',
    "node_modules/pkg/x.py": '''
from openai import OpenAI
OpenAI().chat.completions.create(model="m", messages=[])
''',
    "build/__pycache__/cached.py": '''
from openai import OpenAI
OpenAI().chat.completions.create(model="m", messages=[])
''',
}

#: Python files the scan must count: everything above that is .py and not under a skipped folder.
SCANNED = sorted(p for p in FIXTURE if p.endswith(".py") and not p.startswith((".venv/", "venv2/", "node_modules/"))
                 and "__pycache__" not in p)


def _write(root: pathlib.Path, files: dict) -> pathlib.Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text.lstrip("\n"), encoding="utf-8", newline="\n")
    return root


def _expected(root: pathlib.Path) -> dict[tuple[str, int], str]:
    out = {}
    for rel in FIXTURE:
        if not rel.endswith(".py"):
            continue
        for n, line in enumerate((root / rel).read_text(encoding="utf-8").splitlines(), 1):
            m = re.search(r"# EXPECT: (COV MISS|COV|OK FALSE-HIT|OK|NONE)$", line)
            if m:
                out[(rel, n)] = m.group(1)
    return out


@pytest.fixture
def project(tmp_path, monkeypatch):
    root = _write(tmp_path / "project", FIXTURE)
    monkeypatch.chdir(root)       # the side-effect file writes its marker relative to the working folder
    return root


def test_the_scan_flags_exactly_the_unaudited_calls_it_can_see(project):
    result = sc.scan(str(project))
    expected = _expected(project)
    flagged = {(c.file, c.line) for c in result.calls if not c.covered}
    want = {k for k, v in expected.items() if v in ("COV", "OK FALSE-HIT")}
    assert flagged == want, (f"flagged but not expected: {sorted(flagged - want)}\n"
                             f"expected but not flagged: {sorted(want - flagged)}")


def test_the_measured_limits_are_four_misses_and_one_false_hit(project):
    """Step 0's measurement, pinned: a better list moves these numbers on purpose, never by accident."""
    expected = _expected(project)
    assert sum(v == "COV MISS" for v in expected.values()) == 4
    assert sum(v == "OK FALSE-HIT" for v in expected.values()) == 1
    found = {(c.file, c.line) for c in sc.scan(str(project)).calls}
    assert not found & {k for k, v in expected.items() if v == "COV MISS"}, "a stated miss is now found: move the pin"


def test_every_covered_call_is_found_and_marked_covered(project):
    result = sc.scan(str(project))
    covered = {(c.file, c.line) for c in result.calls if c.covered}
    want = {k for k, v in _expected(project).items() if v == "OK"}
    assert covered == want, sorted(covered ^ want)


def test_every_decorator_spelling_is_an_audited_function(project):
    audited = {(a.file, a.function) for a in sc.scan(str(project)).audited}
    assert audited == {
        ("app/openai_plain.py", "ask_audited"), ("app/openai_plain.py", "ask_async"),
        ("app/openai_plain.py", "outer"), ("app/spellings.py", "a1"), ("app/spellings.py", "a2"),
        ("app/spellings.py", "a3"), ("app/spellings.py", "a4"), ("app/spellings.py", "ask"),
        ("app/spellings.py", "raw_ask"), ("app/imported_client.py", "ask"), ("app/helpers.py", "ask"),
        ("app/helpers.py", "audited_path")}, sorted(audited)


def test_the_decorators_literals_are_read_and_nothing_else_is_guessed(tmp_path):
    root = _write(tmp_path / "p", {"a.py": '''
import foxy_audit as foxy
from foxy_audit import FoxyClient
POLICY = "hipaa"
fx = FoxyClient(mode="block", response_scan="off", system_id="sys-1")
@foxy.audit(policy="gdpr", mode="redact")
def one(p): return p
@foxy.audit(POLICY, mode=pick())
def two(p): return p
@fx.audit("hipaa", None, "observe", "sys-2")
def three(p): return p
@foxy.audit()
def four(p): return p
'''})
    by_name = {a.function: a for a in sc.scan(str(root)).audited}
    assert (by_name["one"].policy, by_name["one"].mode) == ("gdpr", "redact")
    assert by_name["two"].policy is sc.RUN_TIME and by_name["two"].mode is sc.RUN_TIME
    assert (by_name["three"].policy, by_name["three"].mode, by_name["three"].system_id) == ("hipaa", "observe", "sys-2")
    assert (by_name["four"].policy, by_name["four"].mode, by_name["four"].system_id) == (None, None, None)
    assert by_name["one"].client is None and by_name["one"].client_kind == "default"
    client = by_name["three"].client
    assert by_name["three"].client_kind == "code" and client.line == 4
    assert client.settings == {"mode": "block", "response_scan": "off", "system_id": "sys-1"}


def test_a_client_built_in_another_module_is_traced(project):
    by = {(a.file, a.function): a for a in sc.scan(str(project)).audited}
    traced = by[("app/imported_client.py", "ask")]
    assert traced.client_kind == "code" and traced.client.file == "app/observability.py"
    assert by[("app/spellings.py", "a4")].client_kind == "unknown"     # ctx["client"]: not traced, said so


def test_a_keys_value_is_never_read(tmp_path):
    """A1.8 · `api_key=` and `commitment_key=` are recorded as given, never by value."""
    marker = "CANARY-KEY-6f1d"
    root = _write(tmp_path / "p", {"a.py": f'''
from foxy_audit import FoxyClient
fx = FoxyClient("{marker}", commitment_key="{marker}", mode=pick())
@fx.audit("hipaa")
def one(p): return p
'''})
    client = sc.scan(str(root)).audited[0].client
    assert client.given == {"api_key", "commitment_key"}, "the positional first argument is api_key"
    assert client.settings == {} and client.run_time == {"mode"}
    assert marker not in repr(vars(client))


def test_the_scan_never_imports_or_runs_what_it_reads(project):
    before = set(sys.modules)
    sc.scan(str(project))
    assert not (project / "SCAN_IMPORTED_ME.marker").exists()
    assert not [m for m in set(sys.modules) - before if m.startswith(("app", "side_effects"))]


def test_skipped_folders_unparsed_files_and_the_count(project):
    (project / "app" / "nul.py").write_bytes(b"x = 1\x00\n")
    (project / "app" / "big.py").write_text("x = 1\n" * 200_000, encoding="utf-8")
    result = sc.scan(str(project))
    assert result.files == len(SCANNED) + 2
    not_parsed = dict(result.not_parsed)
    assert not_parsed["app/broken.py"] == "SyntaxError"
    assert not_parsed["app/nul.py"] in ("SyntaxError", "ValueError"), "ValueError before Python 3.12"
    assert dict(result.skipped)["app/big.py"] == "larger than 1 MB"
    assert not [c for c in result.calls if c.file.startswith((".venv/", "venv2/", "node_modules/", "build/"))]


@pytest.mark.skipif(sys.platform == "win32" and not os.environ.get("FOXY_TEST_SYMLINKS"),
                    reason="Windows needs developer mode for symlinks")
def test_symlinks_are_not_followed(tmp_path):
    outside = _write(tmp_path / "outside", {"x.py": "from openai import OpenAI\nOpenAI().chat.completions.create()\n"})
    root = _write(tmp_path / "p", {"a.py": "x = 1\n"})
    os.symlink(outside, root / "linked_dir", target_is_directory=True)
    os.symlink(outside / "x.py", root / "linked.py")
    result = sc.scan(str(root))
    assert result.calls == [] and result.files == 1
    assert {f for f, _ in result.skipped} == {"linked_dir", "linked.py"}


def _answers(root: pathlib.Path, files: dict) -> tuple[dict, dict]:
    """(what the scan says, what each marked line expects) for a small project: (file, line) -> COV, OK or NONE."""
    _write(root, files)
    want = {}
    for rel in files:
        for n, line in enumerate((root / rel).read_text(encoding="utf-8").splitlines(), 1):
            m = re.search(r"# EXPECT: (COV|OK|NONE)$", line)
            if m:
                want[(rel, n)] = m.group(1)
    got = {(c.file, c.line): ("OK" if c.covered else "COV") for c in sc.scan(str(root)).calls}
    return {k: got.get(k, "NONE") for k in want}, want


# ── rework 1 (5.7): R3, R4 and R5, a project for each case ───────────────────────────────────────────────────

def test_an_audit_from_another_library_does_not_cover_a_call(tmp_path):
    """R3 · a receiver bound by a plain `import`, or a local built from a class outside the project, is some other
    library's `audit`: the function is not audited, and its AI call is flagged."""
    files = {"svc.py": '''
import auditlog
import metrics
from tracking import Tracker
from openai import OpenAI
client = OpenAI()
tracker = Tracker()
meter = metrics.Meter()

@auditlog.audit("pci")
def a(p):
    return client.chat.completions.create(model="m", messages=p)  # EXPECT: COV

@tracker.audit("pci")
def b(p):
    return client.chat.completions.create(model="m", messages=p)  # EXPECT: COV

@meter.audit("pci")
def c(p):
    return client.chat.completions.create(model="m", messages=p)  # EXPECT: COV
'''}
    got, want = _answers(tmp_path / "p", files)
    assert got == want
    assert sc.scan(str(tmp_path / "p")).audited == []


def test_the_receivers_that_are_foxys_stay_counted(tmp_path):
    """R3 · `foxy = FoxyClient(...)`, `ctx["client"]`, and a client imported from the project."""
    files = {
        "app/__init__.py": "",
        "app/obs.py": "from foxy_audit import FoxyClient\nshared = FoxyClient()\n",
        "app/svc.py": '''
from foxy_audit import FoxyClient
from app.obs import shared
from openai import OpenAI
client = OpenAI()
foxy = FoxyClient(mode="block")
ctx = {"client": foxy}

@foxy.audit("hipaa")
def a(p):
    return client.chat.completions.create(model="m", messages=p)  # EXPECT: OK

@ctx["client"].audit("hipaa")
def b(p):
    return client.chat.completions.create(model="m", messages=p)  # EXPECT: OK

@shared.audit("hipaa")
def c(p):
    return client.chat.completions.create(model="m", messages=p)  # EXPECT: OK
'''}
    got, want = _answers(tmp_path / "p", files)
    assert got == want
    assert {a.function for a in sc.scan(str(tmp_path / "p")).audited} == {"a", "b", "c"}


def test_langchain_prompts_and_histories_are_not_chat_models(tmp_path):
    """R4 · a chat model comes from a chat-model module, never from `langchain_core`: formatting a prompt is not
    an AI call. Real chat models, from a provider's package or `init_chat_model`, still count."""
    files = {"chain.py": '''
from langchain_core.prompts import ChatPromptTemplate
from langchain.prompts import ChatPromptTemplate as LegacyTemplate
from langchain_community.chat_message_histories import ChatMessageHistory
from langchain_anthropic import ChatAnthropic
from langchain.chat_models import init_chat_model, ChatOpenAI
prompt = ChatPromptTemplate([("user", "{q}")])
legacy = LegacyTemplate([("user", "{q}")])
history = ChatMessageHistory()
claude = ChatAnthropic(model="m")
any_model = init_chat_model("openai:m")
old = ChatOpenAI(model="m")

def fmt(q):
    return prompt.invoke({"q": q})  # EXPECT: NONE

def fmt_legacy(q):
    return legacy.invoke({"q": q})  # EXPECT: NONE

def remembered(q):
    return history.stream(q)  # EXPECT: NONE

def ask(q):
    return claude.invoke(q)  # EXPECT: COV

def ask_any(q):
    return any_model.invoke(q)  # EXPECT: COV

def ask_old(q):
    return old.invoke(q)  # EXPECT: COV
'''}
    got, want = _answers(tmp_path / "p", files)
    assert got == want


def test_a_target_with_no_name_root_adds_no_chat_model(tmp_path):
    """R4 · `models["gpt"] = ChatOpenAI()` used to make every `<call>().stream()` in the file a chat model's."""
    files = {"registry.py": '''
import requests
from langchain_openai import ChatOpenAI
models = {}
models["gpt"] = ChatOpenAI(model="m")
session = requests.Session()

def fetch(url):
    return session.get(url).stream()  # EXPECT: NONE
'''}
    got, want = _answers(tmp_path / "p", files)
    assert got == want


def test_the_google_shapes_need_a_google_ai_import(tmp_path):
    """R5 · `generate_content*` and `send_message*` count only with google.generativeai or google.genai imported,
    in any spelling; another google package (Pub/Sub, Firestore) does not make a chat bot's send_message an AI
    call."""
    files = {
        "bot.py": '''
import google.cloud.pubsub_v1
from google.cloud import firestore
from telegram import Bot
bot = Bot("token")
def say(text):
    return bot.send_message(chat_id=1, text=text)  # EXPECT: NONE
def draft(doc):
    return doc.generate_content()  # EXPECT: NONE
''',
        "g1.py": "import google.genai\ndef a(chat, p):\n    return chat.send_message(p)  # EXPECT: COV\n",
        "g2.py": "import google.generativeai as genai\ndef a(model, p):\n    return model.generate_content(p)  # EXPECT: COV\n",
        "g3.py": "from google import genai\ndef a(chat, p):\n    return chat.send_message_stream(p)  # EXPECT: COV\n",
        "g4.py": "from google.generativeai import GenerativeModel\ndef a(p):\n"
                 "    return GenerativeModel('m').generate_content_async(p)  # EXPECT: COV\n",
        "g5.py": "from google.genai import types\ndef a(chat, p):\n    return chat.send_message_async(p)  # EXPECT: COV\n",
        "g6.py": "from google import generativeai as gai\ndef a(model, p):\n"
                 "    return model.generate_content(p)  # EXPECT: COV\n",
    }
    got, want = _answers(tmp_path / "p", files)
    assert got == want


# ── rework 2 (5.8): R15 to R18 ───────────────────────────────────────────────────────────────────────────────

PACKAGE = {
    "src/myapp/__init__.py": "",
    "src/myapp/audit.py": "from foxy_audit import FoxyClient\nfoxy = FoxyClient()\n",
    "src/myapp/svc.py": '''
from myapp.audit import foxy
from openai import OpenAI
client = OpenAI()
@foxy.audit("hipaa")
def ask(p):
    return client.chat.completions.create(model="m", messages=p)
''',
    "src/myapp/api/__init__.py": "",
    "src/myapp/api/routes.py": '''
from myapp.audit import foxy
from openai import OpenAI
client = OpenAI()
@foxy.audit("hipaa")
def route(p):
    return client.chat.completions.create(model="m", messages=p)
''',
}


@pytest.mark.parametrize("start", ["src/myapp", "src", "."])
def test_a_scan_that_starts_inside_a_package(tmp_path, start):
    """R15 · the reviewer's sample: `foxy inspect src/myapp` must still trace `from myapp.audit import foxy`, as a
    scan from `src` or the tree's root does. Each file's names carry the packages above the scan root."""
    root = _write(tmp_path / "p", PACKAGE)
    result = sc.scan(str(root / start))
    assert {a.function: a.client_kind for a in result.audited} == {"ask": "code", "route": "code"}
    assert [c.covered for c in result.calls] == [True, True]


def test_a_client_from_a_package_outside_the_scanned_folder_stays_outside(tmp_path):
    """R15 · the stated limit: `src/myapp/api` scanned alone cannot see `myapp.audit`, so its call is flagged."""
    root = _write(tmp_path / "p", PACKAGE)
    result = sc.scan(str(root / "src" / "myapp" / "api"))
    assert result.audited == [] and [c.covered for c in result.calls] == [False]
    assert "scan the folder that holds the module that builds" in sc.LIMIT


def test_langchain_models_reached_through_a_method(tmp_path):
    """R16 · `llm.with_structured_output(S)` and `llm.bind_tools(t)` are chat models too; a method outside the
    invoke family is not itself a call; R4's prompt and history stay uncounted."""
    files = {"tools.py": '''
from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_community.chat_message_histories import ChatMessageHistory
llm = ChatOpenAI(model="m")
structured = llm.with_structured_output(dict)
retried = structured.with_retry()
prompt = ChatPromptTemplate([("user", "{q}")])
history = ChatMessageHistory()
n = llm.get_num_tokens("x")  # EXPECT: NONE

def ask(q):
    return structured.invoke(q)  # EXPECT: COV

def ask_retried(q):
    return retried.invoke(q)  # EXPECT: COV

def ask_tools(q, t):
    return llm.bind_tools(t).invoke(q)  # EXPECT: COV

def ask_chained(q, t):
    return ChatOpenAI(model="m").bind_tools(t).with_retry().stream(q)  # EXPECT: COV

def fmt(q):
    return prompt.invoke({"q": q})  # EXPECT: NONE

def remembered(q):
    return history.stream(q)  # EXPECT: NONE
'''}
    got, want = _answers(tmp_path / "p", files)
    assert got == want
    assert "LangChain" in sc.LIMIT


def test_a_chat_model_found_across_nested_blocks(tmp_path):
    """R16 · the chat variables are found until nothing is new: walked breadth first, `retried` comes before the
    `structured` it is built from, and `structured` before `llm`, so a fixed two passes would miss it. Added at
    rework 2's falsification: no earlier fixture needed more than one pass."""
    files = {"config.py": '''
from langchain_openai import ChatOpenAI
if PROVIDER == "openai":
    if FAST:
        llm = ChatOpenAI(model="m")
    structured = llm.with_structured_output(dict)
retried = structured.with_retry()

def ask(q):
    return retried.invoke(q)  # EXPECT: COV
'''}
    got, want = _answers(tmp_path / "p", files)
    assert got == want


def test_vertex_ai_gemini_counts(tmp_path):
    """R17 · `vertexai` and `google.cloud.aiplatform` are Google AI imports for the Google shapes; Pub/Sub and
    Firestore still are not."""
    files = {
        "vertex.py": '''
import vertexai
from vertexai.generative_models import GenerativeModel
vertexai.init(project="p")
model = GenerativeModel("gemini-1.5-pro")
def ask(q):
    return model.generate_content(q)  # EXPECT: COV
''',
        "platform.py": '''
from google.cloud import aiplatform
def ask(model, q):
    return model.generate_content(q)  # EXPECT: COV
''',
        "bot.py": '''
import google.cloud.pubsub_v1
from google.cloud import firestore
def say(bot, text):
    return bot.send_message(text)  # EXPECT: NONE
''',
    }
    got, want = _answers(tmp_path / "p", files)
    assert got == want
    assert "vertexai" in sc.LIMIT


@pytest.mark.skipif(sys.platform != "win32", reason="a junction is Windows'")
def test_the_scan_never_walks_into_a_junction(tmp_path):
    """R18 · `os.path.islink` does not see a junction and `os.walk` enters one: a junction to C:\\ or a parent
    folder took the scan out of the project. It needs no privilege to make."""
    import _winapi
    outside = _write(tmp_path / "outside", {"x.py": "from openai import OpenAI\nOpenAI().chat.completions.create()\n"})
    root = _write(tmp_path / "p", {"a.py": "x = 1\n"})
    _winapi.CreateJunction(str(outside), str(root / "joined"))
    result = sc.scan(str(root))
    assert result.calls == [] and result.files == 1
    assert dict(result.skipped) == {"joined": "a link"}


@needs_checkout
def test_demo_has_eleven_audited_functions_and_no_finding():
    """Step 0 on demo/: every audited function found, no AI call of the fixed list (its one real call is raw
    HTTP, a stated limit), nothing unparsed."""
    result = sc.scan(str(REPO / "demo"))
    assert len(result.audited) == 11, sorted((a.file, a.function) for a in result.audited)
    assert result.calls == [] and result.not_parsed == []
