"""`foxy inspect`: what a project's code and this machine's settings put at risk, found locally, with no network.
The one exception is the library check, and only with ``--libraries``: it sends the names and versions of the
libraries this Python runs to pypi.org (L74, ``libraries``).

L58 (foxy-extras plans/features-2027/f1-inspector.md, section 5, Amendment 1 and rework 1; the SRS's INS-1, INS-7,
INS-9). Named ``inspector``, not ``inspect``: a submodule named ``inspect`` rebinds a package-level name ``inspect``,
and replaces the standard library's for a whole process whose ``sys.path`` holds the package folder (Step 0, item 2).

``run(path)`` returns the report as a dict (``"schema": "foxy-inspect-v1"``). It is the command's, not a public
API: it is in neither ``__all__`` nor the API reference.

L59 (6.7) · while the program runs: a client that runs ``deep`` watches each audited call (``runtime``), and each
process adds its entry to ``run.json`` in the same folder, at exit or by ``report()``, the public call
(``foxy.inspector.report()``, A1.5). ``run`` reads those entries into the report as ``while_it_ran``, newest first;
they are not findings of the scan, so ``--fail-on`` does not count them (A1.6).

Every answer comes from the SDK's own readers, never a copy of their rules:
  * settings: ``FoxyConfig.resolve``, given the literal keyword arguments of each ``FoxyClient(...)`` the scan
    finds (``api_key=``, ``commitment_key=`` and ``endpoint=`` are recorded as given and never read), then
    ``client._corrected_config``, the corrections FoxyClient itself makes (R6);
  * the mode: ``org_policy.decide``, the table ``org_policy.resolve`` uses, with the workspace's cached
    ``sdk_enforcement`` from ``org_policy.cached`` (the file beside the spool; no fetch). When this machine cannot
    know the workspace's setting, every value it could hold is tried, and a mode they disagree on is "not known on
    this machine" (R9);
  * the commitment key: ``sidecar.commitment_key_source``, which ``foxy doctor`` prints from;
  * the spool: ``dispatch.health``, the readout ``foxy doctor`` makes, and only when the spool file exists. Its
    caps are the ones ``stats`` reports (R7).

A spool, the workspace cache beside it, or a key file that a client finds by a path its code computes is "set at
run time" and never read (rework 2, R14); a literal path is read as given.

Each client's settings, workspace, key and spool are read once, however many functions it audits (R10).

CONTENT-BLIND: the report holds file names, line numbers, function names and settings. The scan never reads a
call's arguments, so no prompt or response text can reach it. L74 · the library check adds installed libraries'
names and versions, and the ids of the advisories pypi.org lists for them; never an advisory's text. L75 · the
answer paths (``answers``) read the code's expressions, never a value they hold when the code runs, and add files,
lines, function names and counts.
"""
from __future__ import annotations

import os
import time
from functools import cached_property

# R19 · `catalogue` alone at import: `cli.main` reads `--fail-on`'s choices from it for every command, so the
# scan, the page (`output`) and the run-time watch (`runtime`) are imported where they are used, never by
# `foxy doctor`, `check` or `spool`.
from . import catalogue
from ..client import _foxys_own     # the client is loaded with foxy_audit; rework 1, Q1

SCHEMA = "foxy-inspect-v1"
RUN_TIME = "set at run time"
UNKNOWN = "not known on this machine"
_ORDER = {s: i for i, s in enumerate(catalogue.SEVERITIES)}


def report_folder() -> str:
    """``FOXY_INSPECT_REPORT``, else ``./.foxy-inspect`` in the working folder; absolute."""
    return os.path.abspath(os.environ.get("FOXY_INSPECT_REPORT", "").strip() or ".foxy-inspect")


def last(folder: str | None = None) -> dict | None:
    from . import output
    return output.read(folder or report_folder())


@_foxys_own
def write(result: dict, folder: str | None = None) -> tuple[str, str]:
    from . import output
    return output.write(result, folder or report_folder())


@_foxys_own
def report() -> dict | None:
    """This process's run report, when a client here runs ``deep`` (``FoxyClient(inspect="deep")`` or
    ``FOXY_INSPECT=deep``): merged into ``run.json`` in the report folder, and returned. None, with nothing written,
    when no client in this process runs deep. What it holds: each audited function's calls, the findings raised while
    it ran, the facts stated, and what was watched; never a prompt, a reply or a value (CB-1)."""
    from . import runtime
    return runtime.report()


class _Context:
    """The settings one client resolves to on this machine: the environment's, or a FoxyClient's in the code."""

    def __init__(self, client):
        from .. import client as client_module
        from ..config import FoxyConfig
        self.client = client
        self.run_time = set(client.run_time) if client else set()
        self.settings = dict(client.settings) if client else {}
        self.given = set(client.given) if client else set()
        try:
            cfg = FoxyConfig.resolve(**self.settings)
        except Exception:                      # noqa: BLE001 · a literal resolve() refuses: nothing is guessed
            cfg = FoxyConfig.resolve()
            self.run_time |= set(self.settings)
            self.settings = {}
        # R6 · FoxyClient's own corrections. A value set at run time is a value the client is given, so it is
        # never corrected here; a key given in code is a key the client has, so a placeholder stands in for it
        # while the corrections are made (never read, never shown).
        kwargs = {name: (self.settings[name] if name in self.settings else RUN_TIME)
                  for name in ("system_id", "audit_required") if name in self.settings or name in self.run_time}
        probe = cfg if "api_key" not in self.given else cfg.__class__(**{**cfg.__dict__, "api_key": "given in code"})
        corrected, self.set_aside = client_module._corrected_config(probe, **kwargs)
        self.cfg = corrected.__class__(**{**corrected.__dict__, "api_key": cfg.api_key})
        self.where = [{"file": client.file, "line": client.line}] if client else []
        self.label = f"FoxyClient at {client.file}:{client.line}" if client else "the environment's settings"

    def code_or_env(self, name: str, env: str) -> tuple[list, str]:
        """Where a setting comes from: the client's literal argument, or the environment."""
        if name in self.settings:
            return self.where, f"{name}={self.settings[name]!r} on {self.label}"
        if name in self.set_aside:
            return [], _SET_ASIDE[name]
        return [], (f"{env} on this machine" if os.environ.get(env) is not None else f"the default of {env}")

    def onoff(self, name: str, value) -> str:
        return RUN_TIME if name in self.run_time else ("on" if value else "off")

    @property
    def knows_pair(self) -> bool:
        """Is this machine's key and address the client's? Not when the code sets either."""
        return not self.given & {"api_key", "endpoint"}

    # R10 · each read once per client.
    @cached_property
    def copy(self) -> dict | None:
        """The copy of the workspace's policy beside this client's spool, read once (L85: the mode and the levels
        come from the same read)."""
        from .. import org_policy
        return org_policy.cached(self.cfg)

    @cached_property
    def workspace(self) -> tuple:
        return _workspace(self)

    @cached_property
    def key(self) -> tuple:
        return _key_state(self)

    @cached_property
    def spool(self) -> tuple:
        return _spool_state(self)


#: R6 · why a client here sets a variable aside, in the report's words (never the value).
_SET_ASIDE = {
    "system_id": "FOXY_SYSTEM_ID on this machine is not a usable id, so a client here sets it aside",
    "audit_required": "FOXY_AUDIT_REQUIRED on this machine is on, but there is no API key, so a client here "
                      "turns it off",
}


def _cached_date(entry: dict) -> str:
    return catalogue.cached_date(entry["fetched_at"])


def _workspace(ctx: _Context) -> tuple[bool, str | None, str]:
    """(known, the workspace's cached sdk_enforcement for this client, the words the report gives it)."""
    # R13 · first: FoxyClient takes no org-policy argument, so the variable is the whole answer for every client.
    if not ctx.cfg.org_policy_enabled:
        return True, None, "not used: FOXY_ORG_POLICY is off"
    if not ctx.knows_pair:
        return False, None, "not known: the client's key or address is set in code"
    if "spool_path" in ctx.run_time:
        # R14 · the cache sits beside the spool, so a spool the code finds at run time hides it too.
        return False, None, f"not known: the client's spool, and the cache beside it, are {RUN_TIME}"
    if not ctx.cfg.api_key:
        return False, None, f"{UNKNOWN}: there is no FOXY_API_KEY here"
    entry = ctx.copy
    if entry is None:
        return False, None, f"{UNKNOWN}: no program here has fetched it yet"
    if entry["mode"] is None:
        return True, None, f"none set (cached {_cached_date(entry)})"
    return True, entry["mode"], f"{entry['mode']} (cached {_cached_date(entry)})"


def _copy_state(ctx: _Context) -> tuple:
    """L85 (X6, X7; D4) · one client's copy of the workspace's policy in the state ``catalogue.levels`` takes, wherever
    `_workspace` reads it. Where it does not read one, the reason is `_workspace`'s, after its first colon."""
    known, _, words = ctx.workspace
    if known and ctx.cfg.org_policy_enabled and ctx.copy is not None:
        return catalogue.copy_state(ctx.copy)
    return "unknown", words.split(": ", 1)[-1]


def _levels(contexts: list) -> tuple[bool, str]:
    """L85 (X6, X7; D4) · (all high, the words) for the report, with ``FOXY_INSPECT_SERIOUS``. Amendment 61, G1 · from
    the copy of every client the scan traces, as `_workspace` reads each for the mode, beside the environment's: in
    the report's order (each function's client as "Policy in force" lists them, then this machine's). Of several,
    D6's rule: the most raising state is named, the first such client's. Neither a copy nor the machine lowers a
    level."""
    copy = min(map(_copy_state, contexts), key=lambda c: catalogue.COPY_STATES.index(c[0]))
    return catalogue.levels(copy, catalogue.serious_here())


def _policy(audited) -> tuple[object, object]:
    """(the policy as the report shows it, the canonical tag or None); RUN_TIME when the code computes it."""
    from .. import client, policy
    from . import scan as scanner
    if audited.policy is scanner.RUN_TIME:
        return RUN_TIME, scanner.RUN_TIME
    written = audited.policy
    folded = policy.normalise_policy_tag("default" if written is None else str(written))
    in_force = folded if client._POLICY_RE.match(folded) else "default"
    return {"written": written, "in_force": in_force}, policy.resolve_policy_tag(in_force)


def _mode(audited, ctx: _Context) -> dict:
    from .. import client, org_policy
    from . import scan as scanner
    if audited.mode is scanner.RUN_TIME:
        return {"value": RUN_TIME, "source": "decorator"}
    decorator = None
    if audited.mode is not None:
        decorator = str(audited.mode).strip().lower()
        decorator = decorator if decorator in client._MODES else "observe"
    if decorator is None and "mode" in ctx.run_time:
        return {"value": RUN_TIME, "source": "client"}
    known, org, why = ctx.workspace
    if known:
        value, tightened = org_policy.decide(ctx.cfg, decorator, org)
    else:
        # R9 · not known is not "none": every value the workspace could hold, and one answer only if all agree.
        answers = {org_policy.decide(ctx.cfg, decorator, held)[0] for held in (None, *org_policy.SDK_MODES)}
        if len(answers) > 1:
            return {"value": UNKNOWN, "source": "workspace",
                    "why": f"the workspace could change it, and its setting is {why}"}
        value, tightened = answers.pop(), False
    if tightened:
        source = "workspace"
    elif decorator is not None:
        source = "decorator"
    elif ctx.cfg.mode_is_explicit:
        source = "client" if "mode" in ctx.settings else "FOXY_MODE"
    elif org is not None:
        source = "workspace"
    else:
        source = "default"
    return {"value": value, "source": source}


def _system_id(audited, ctx: _Context):
    from . import scan as scanner
    if audited.system_id is scanner.RUN_TIME or (audited.system_id is None and "system_id" in ctx.run_time):
        return RUN_TIME
    value = audited.system_id if audited.system_id is not None else ctx.cfg.system_id
    return value or "not set"


def _spool_state(ctx: _Context) -> tuple[dict | None, str]:
    """The spool's counts by `foxy doctor`'s readout, or None; never opens a spool that does not exist.

    R8 · opening it is what `foxy doctor` does, and on a spool an older SDK wrote that open finishes the upgrade
    the program's next start would make (see ``run``). R7 · the caps are the ones ``stats`` reports, and for a
    client whose key or address is set in code its own pair's count is not known here."""
    from .. import dispatch, spool
    if "spool_path" in ctx.run_time:
        return None, f"the client's spool is {RUN_TIME}, so it is not read"      # R14
    path = ctx.cfg.spool_path or spool.default_path()
    if not os.path.exists(path):
        return None, f"none at {path}"
    stats = (dispatch.health(ctx.cfg).get("spools") or [{}])[0]
    if not {"pending", "fullest", "max_rows", "file_max_rows"} <= set(stats):
        return None, f"{path} could not be read ({stats.get('error', 'no counts')})"
    if stats["max_rows"] <= 0:
        return stats, f"{stats['pending']} records waiting at {path}; no cap"
    pair = (f"the fullest key and address hold {stats['fullest']} of {stats['max_rows']}" if ctx.knows_pair
            else "this client's key and address: not known for this client")
    return stats, (f"{stats['pending']} records waiting at {path}, of the {stats['file_max_rows']} the file may "
                   f"hold; {pair}")


def _key_state(ctx: _Context) -> tuple[str | None, str | None, str]:
    from .. import sidecar
    if ctx.given & {"api_key", "commitment_key"}:
        return None, None, "not known: a key is given in code, and the Inspector never reads it"
    if not ctx.cfg.api_key:
        return None, None, "no API key on this machine, so a program started here sends nothing"
    # R14 · a key file found by a path the code computes (its own, or the spool's it sits beside) is not read. A
    # commitment key that is set needs no file, so its answer stands.
    computed = "commitment_key_path" in ctx.run_time or (
        "spool_path" in ctx.run_time and "commitment_key_path" not in ctx.settings)
    if computed and not ctx.cfg.commitment_key:
        return None, None, f"the client's key file is {RUN_TIME}, so it is not read"
    source, path = sidecar.commitment_key_source(ctx.cfg)
    words = {
        "setting": "FOXY_COMMITMENT_KEY, a key Foxy Audit never sees",
        "api_key": "your API key, which Foxy Audit receives with every request",
        "file": f"the key file at {path}",
        "file_without_key": f"{path} holds no key, so the API key is used",
        "to_make": f"none yet: a program started here makes one at {path}",
    }
    return source, path, words[source]


@_foxys_own
def run(path: str = ".", *, security: bool = True, security_all: bool = False, libraries: bool = False) -> dict:
    """Inspect the Python project at ``path`` and this machine; ``write`` stores the report.

    L73 · with the `security` add-on, the code check (``security.check``) runs Bandit over the files the scan
    selected, in a child process of its own, and its holes are SEC- findings; ``security=False`` is
    ``--no-security``, ``security_all=True`` is ``--security-all``. The report's ``code_check`` says what it did.

    L74 · ``libraries=True`` is ``--libraries``: the library check (``libraries.check``) sends the names and versions
    of the libraries this Python runs to pypi.org and reads back their known holes, the LIB- findings. Off, it only
    counts them. The report's ``library_check`` says what it did, and lists every name and version it sent.

    It never imports or runs the project, and uses no network but the library check's, which runs only with
    ``libraries=True``. It reads this machine's settings, the workspace
    cache and the key file, and opens the spool as `foxy doctor` does. On a spool this SDK version wrote, that
    changes nothing. On a spool an older SDK wrote, it finishes the upgrade the program's next start would make:
    measured on one written before 1.15.0 (L58 rework 1, R8), it adds the newer columns, tables and indexes,
    writes each row's key fingerprint, and on POSIX narrows the file to its owner (0600). Every row stays, and no
    key is blanked."""
    from .. import __version__, ruleset
    from .. import policy as policy_rules
    from . import scan as scanner
    result = scanner.scan(path)
    contexts: dict = {}
    raised: list = []     # (finding, rows, where, source)

    def context(audited) -> _Context:
        key = (audited.client.file, audited.client.line) if audited.client_kind == "code" else "environment"
        if key not in contexts:
            contexts[key] = _Context(audited.client if audited.client_kind == "code" else None)
        return contexts[key]

    def raise_(finding_id: str, where: list, source: str, tag=None) -> None:
        finding = catalogue.BY_ID[finding_id]
        raised.append((finding, catalogue.rows_for(finding, tag), tuple(tuple(w.items()) for w in where), source))

    for call in result.calls:
        if not call.covered:
            raise_("COV-001", [{"file": call.file, "line": call.line}], "the code")

    functions = []
    for audited in result.audited:
        ctx = context(audited)
        shown_policy, tag = _policy(audited)
        mode = _mode(audited, ctx)
        checks = RUN_TIME
        if tag is not scanner.RUN_TIME:
            checks = list(policy_rules._BASELINE_CHECKS) + list(policy_rules._POLICY_EXTRA.get(tag or "", ()))
        value = mode["value"]
        before = value in ("block", "redact") if value in ("observe", "redact", "block") else value
        system_id = _system_id(audited, ctx)
        audit_required = ctx.onoff("audit_required", ctx.cfg.audit_required)
        functions.append({
            "file": audited.file, "line": audited.line, "function": audited.function,
            "client": ctx.label if audited.client_kind != "unknown" else "not traced: this machine's settings shown",
            "policy": shown_policy, "mode": mode, "checks": checks, "checks_before_the_call": before,
            "injection_classifier": ctx.onoff("injection_classifier", ctx.cfg.injection_classifier),
            "response_scan": RUN_TIME if "response_scan" in ctx.run_time else ctx.cfg.response_scan,
            "audit_required": audit_required, "system_id": system_id,
            "ruleset_version": ruleset.CURRENT_VERSION,
        })
        here = [{"file": audited.file, "line": audited.line}]
        regulated = tag in ("hipaa", "gdpr")
        if regulated and mode["value"] == "observe":
            raise_("INT-003", here, f"the {tag} policy in the code", tag)
        if regulated and audit_required == "off":
            raise_("INT-005", here, ctx.code_or_env("audit_required", "FOXY_AUDIT_REQUIRED")[1])
        if system_id == "not set":
            raise_("INT-010", here, ctx.code_or_env("system_id", "FOXY_SYSTEM_ID")[1])

    for ctx in contexts.values():
        source, path, _ = ctx.key
        if source in ("api_key", "file_without_key"):
            raise_("INT-004", [], ("FOXY_COMMITMENT_KEY on this machine" if source == "api_key"
                                   else f"the key file at {path}"))
        stats, words = ctx.spool
        if stats is not None and stats["max_rows"] > 0 and (
                (ctx.knows_pair and stats["fullest"] * 5 > stats["max_rows"] * 4)
                or stats["pending"] * 5 > stats["file_max_rows"] * 4):
            raise_("INT-006", [], words)
        if ctx.onoff("injection_classifier", ctx.cfg.injection_classifier) == "off":
            raise_("INT-008", *ctx.code_or_env("injection_classifier", "FOXY_INJECTION_CLASSIFIER"))
        if "response_scan" not in ctx.run_time and ctx.cfg.response_scan == "off":
            raise_("INT-009", *ctx.code_or_env("response_scan", "FOXY_RESPONSE_SCAN"))

    from . import security as code_check
    checked, holes = code_check.check(result, on=security, every=security_all)
    for finding_id, where in holes:
        raise_(finding_id, [where], "the code")

    # L74 · the library check (Amendment 8): off unless --libraries, and then the one part that uses the network.
    from . import libraries as library_check
    asked, known = library_check.check(result.root, on=libraries)
    for finding_id, where in known:
        raise_(finding_id, [where], "pypi.org")

    # L75 (f7-answer-safety.md, 4.2 B) · where the AI's answers go: the follower's places, raised from the code.
    for finding_id, where in result.answers.places:
        raise_(finding_id, [where], "the code")
    # L81 (f7-answer-safety.md, section 10) · what goes into the AI: the inputs follower's places, raised from the code.
    for finding_id, where in result.inputs.places:
        raise_(finding_id, [where], "the code")

    environment = contexts.get("environment") or _Context(None)
    # L85 (X6) · the levels, decided once: every level written, counted, sorted or compared follows them. Amendment
    # 61, G1 · from every traced client's copy and this machine's, the environment's last unless a function uses it.
    all_high, levels = _levels([*contexts.values(), *(() if "environment" in contexts else (environment,))])
    findings = _group(raised, all_high)
    summary = {"findings": len(findings),
               **{s: sum(f["severity"] == s for f in findings) for s in catalogue.SEVERITIES}}
    machine_cfg = environment.cfg
    from . import output
    runs = output.read_run(report_folder())
    _seen_while_running(findings, runs, result.root)
    return {
        "schema": SCHEMA,
        "sdk_version": __version__,
        "ruleset_version": ruleset.CURRENT_VERSION,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "root": result.root,
        "summary": summary,
        "findings": findings,
        "audited_functions": functions,
        "coverage": {
            "files_scanned": result.files,
            "not_parsed": [{"file": f, "reason": r} for f, r in result.not_parsed],
            "skipped": [{"path": p, "reason": r} for p, r in result.skipped],
            "ai_calls": len(result.calls),
            "unaudited": sum(not c.covered for c in result.calls),
            "limit": scanner.LIMIT,
        },
        # L73 · the code check: ran, off, needs the add-on, or did not run, and what it counted (D-h: additive).
        "code_check": checked,
        # L74 · the library check: off, ran or did not run, what it sent and what it never sends (B8: additive).
        "library_check": asked,
        # L75 · where the AI's answers go, integers only; absent in an older report, which reads as not looked at.
        "answer_paths": result.answers.block,
        # L81 · what goes into the AI, integers only; absent in an older report, which reads as not looked at.
        "inputs": result.inputs.block,
        "machine": {
            "workspace_mode": environment.workspace[2],
            # L85 (X7, D4) · which levels this report used, one of the six lines.
            "levels": levels,
            "commitment_key": environment.key[2],
            "spool": environment.spool[1],
            "mode": machine_cfg.mode + ("" if machine_cfg.mode_is_explicit else " (the default)"),
            "response_scan": machine_cfg.response_scan,
            "injection_classifier": "on" if machine_cfg.injection_classifier else "off",
            "audit_required": ("off: " + _SET_ASIDE["audit_required"] if "audit_required" in environment.set_aside
                               else "on" if machine_cfg.audit_required else "off"),
            "system_id": ("not set: " + _SET_ASIDE["system_id"] if "system_id" in environment.set_aside
                          else machine_cfg.system_id or "not set"),
        },
        # L59 · what programs here recorded while they ran (FOXY_INSPECT=deep), newest first; never a finding of the
        # scan, so never counted by --fail-on (A1.6).
        "while_it_ran": list(reversed(runs["processes"])) if runs else [],
    }


#: L78 (f7-answer-safety.md, 7.3 R9; Amendment 18, 18.3 item 10) · a place of the code reading, and the run's finding
#: of the same number.
_RUN_FOR = {"OUT-001": "RUN-101", "OUT-002": "RUN-102", "OUT-004": "RUN-104", "OUT-008": "RUN-108",
            "OUT-009": "RUN-109", "OUT-010": "RUN-110", "OUT-015": "RUN-115",
            # L84 (W8) · what goes into the AI: the scan's INP place and the run's finding of the same number
            "INP-001": "RUN-201", "INP-002": "RUN-202", "INP-003": "RUN-203"}


def _norm(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


def _seen_while_running(findings: list, runs, root) -> None:
    """R9 · an OUT place is marked seen when an entry of ``run.json`` holds the RUN id of the same number with a detail
    at its file and line: both paths full and normalised, the place's joined to the scan's root. Added after the
    places are grouped (each is hashed while they are), and only to a place that was seen."""
    arrived = set()
    processes = runs.get("processes") if isinstance(runs, dict) else None
    for process in processes if isinstance(processes, list) else []:
        for fn in process.get("functions") or [] if isinstance(process, dict) else []:
            for f in fn.get("findings") or [] if isinstance(fn, dict) else []:
                if not isinstance(f, dict) or f.get("id") not in _RUN_FOR.values():
                    continue
                for d in f.get("details") or []:
                    path, sep, line = str(d.get("what", "") if isinstance(d, dict) else "").rpartition(":")
                    if sep and path and line.isdigit():
                        arrived.add((f["id"], _norm(path), int(line)))
    if not arrived or not root:
        return
    for f in findings:
        rid = _RUN_FOR.get(f["id"])
        for w in f["where"] if rid else ():
            if (rid, _norm(os.path.join(root, str(w.get("file", "")))), w.get("line")) in arrived:
                w["seen_while_running"] = [rid]


def _group(raised: list, all_high: bool = False) -> list:
    """One entry per finding and set of rows: its places, where they came from, and how many. L85 · each level by
    ``catalogue.severity``, so the order follows the levels too."""
    groups: dict = {}
    for finding, rows, where, source in raised:
        entry = groups.setdefault((finding.id, tuple(r.id for r in rows)),
                                  {"finding": finding, "rows": rows, "places": [], "seen": set(), "sources": []})
        # L73 · a set beside the list: a project's code check can raise thousands of places.
        if (where, source) not in entry["seen"]:
            entry["seen"].add((where, source))
            entry["places"].append((where, source))
        if source not in entry["sources"]:
            entry["sources"].append(source)
    out = []
    for g in groups.values():
        f = g["finding"]
        out.append({
            "id": f.id, "severity": catalogue.severity(f, all_high), "title": f.title, "explanation": f.explanation,
            "fix": f.fix,
            "rows": [{"id": r.id, "regime": r.regime, "clause": r.clause} for r in g["rows"]],
            "where": [dict(w) for where, _ in g["places"] for w in where],
            "source": "; ".join(g["sources"]),
            "count": len(g["places"]),
        })
    out.sort(key=lambda f: (_ORDER[f["severity"]], f["id"], [r["id"] for r in f["rows"]]))
    return out
