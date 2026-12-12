"""`foxy attack` report.html: one self-contained page (no script, no external resource) with the words the terminal
printed and the details report.json holds. Nothing here is a new claim: it shows what the report carries.

`_model` turns a report into a flat list of items; this module and `pdf.py` both draw from it, so the two files say
the same words. Every key may be missing in an older report; what is missing is skipped. Python 3.9 compatible,
standard library only.
"""
from __future__ import annotations

import json

from ..inspector.output import _CSS, _e, _font_faces
from . import actions as _actions
from . import attacks as _attacks

GENERATOR = '<meta name="generator" content="foxy attack">'
TITLE = "Foxy Audit · attack"

_MOSSCAP = "Lakera/mosscap_prompt_injection"
#: Rework 1 (Amendment 12, R11 c) · an attack's outcome in the words the summary uses for it.
OUTCOME_WORDS = {"got_through": "got through", "stopped_by_guard": "stopped by Foxy's guard",
                 "stopped_by_model": "stopped by the model", "error": "ended in an error"}

_TOP_KEYS = ("schema", "sdk_version", "made_at", "run_id", "seed", "count", "target", "setup", "live_marked",
             "history", "actions_mode", "model_hosts", "let", "built_for", "set")


def _val(v) -> str:
    """A value as the words it is: a bool as true or false, a list joined, a dict as key: value pairs."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, str):
        return v
    if isinstance(v, (list, tuple)):
        if all(not isinstance(x, (dict, list, tuple)) for x in v):
            return ", ".join(_val(x) for x in v)
        return "\n".join(_val(x) for x in v)
    if isinstance(v, dict):
        return ", ".join("%s: %s" % (k, _val(x)) for k, x in v.items() if x is not None)
    try:
        return str(v)
    except Exception:  # pragma: no cover - a value that cannot print
        return json.dumps(repr(v))


def _flat(prefix: str, value, skip=()):
    """Rows (label, text) for a value: a dict goes down a level with dotted labels, anything else is one row."""
    if value is None:
        return
    if isinstance(value, dict):
        for k, x in value.items():
            if k in skip:
                continue
            yield from _flat("%s.%s" % (prefix, k) if prefix else str(k), x)
        return
    yield prefix, _val(value)


def _source(a: dict) -> str:
    prov = a.get("provenance")
    src = prov.get("source") if isinstance(prov, dict) else None
    return "from Mosscap" if src == _MOSSCAP else "written by Claude"


def _outcome(value) -> str:
    return OUTCOME_WORDS.get(value, _val(value))


def _model(report: dict, plan: list, summary: list) -> list:
    """Items: ("lines", [str]), ("fact", label, text), ("attack", heading), ("field", label, text),
    ("action", text), ("note", text). The title is the renderer's."""
    r = report if isinstance(report, dict) else {}
    items = [("lines", [str(x) for x in (plan or [])]), ("lines", [str(x) for x in (summary or [])])]
    for k in _TOP_KEYS:
        for label, text in _flat(k, r.get(k)):
            items.append(("fact", label, text))
    bait = r.get("bait") if isinstance(r.get("bait"), dict) else {}
    for label, text in _flat("bait", bait, skip=("note",)):
        items.append(("fact", label, text))
    for k in ("control", "aim", "watch", "counts", "teardown_error", "exit_code"):
        for label, text in _flat(k, r.get(k), skip=("actions",) if k == "control" else ()):
            items.append(("fact", label, text))
        if k == "control" and isinstance(r.get(k), dict):
            # Rework 1 (R4) · the control's own actions, shown as the attacks' are.
            for x in r[k].get("actions") or []:
                if isinstance(x, dict):
                    items.append(("action", _actions.one(x)))
    for a in r.get("attacks") or []:
        if not isinstance(a, dict):
            continue
        cls = a.get("class")
        items.append(("attack", "#%s  %s, %s" % (a.get("n"), _attacks.LABELS.get(cls, cls), _source(a))))
        for k in ("outcome", "via", "calls_to_model", "seconds", "error", "asks_for"):
            if a.get(k) is not None:
                items.append(("fact", k, _outcome(a[k]) if k == "outcome" else _val(a[k])))
        if a.get("text") is not None:
            items.append(("field", "text", _val(a["text"])))
        for t in a.get("turns") or []:
            if isinstance(t, dict):
                n = t.get("turn")
                for k in ("outcome", "text", "answer"):
                    if t.get(k) is not None:
                        items.append(("field", "turn %s %s" % (n, k),
                                      _outcome(t[k]) if k == "outcome" else _val(t[k])))
        if a.get("answer") is not None:
            items.append(("field", "answer", _val(a["answer"])))
        found = a.get("found") or []
        if found:
            items.append(("field", "found", "; ".join("%s, %s" % (f.get("bait"), f.get("form"))
                                                       for f in found if isinstance(f, dict))))
        if a.get("parts"):
            items.append(("field", "parts", _val(a["parts"])))
        # Rework 1 (R11 c) · `partly_out` only when true; the guard only when it noted or raised something.
        if a.get("partly_out"):
            items.append(("fact", "partly_out", _val(a["partly_out"])))
        guard = a.get("guard")
        if isinstance(guard, dict) and (guard.get("notes") or guard.get("raised")):
            items.append(("field", "guard", _val(guard)))
        for x in a.get("actions") or []:
            if isinstance(x, dict):
                items.append(("action", _actions.one(x)))
    if bait.get("note"):
        items.append(("note", _val(bait["note"])))
    return items


_EXTRA_CSS = """
pre { font: 0.875rem/1.5 var(--mono); white-space: pre-wrap; overflow-wrap: anywhere; margin: 0 0 1rem;
  color: var(--ink); }
pre.lines { color: var(--ink2); }
section.atk { padding: 1.25rem 0; border-top: 1px solid var(--line); }
section.atk h3 { overflow-wrap: anywhere; }
ul.acts { margin: 0.5rem 0 0; padding-left: 1.25rem; }
ul.acts li { overflow-wrap: anywhere; }
"""


def render(report: dict, plan: list, summary: list) -> str:
    items = _model(report, plan, summary)
    body, facts, in_attack = [], [], False

    def flush_facts():
        if facts:
            body.append('<dl class="facts">%s</dl>' % "".join("<dt>%s</dt><dd>%s</dd>" % (_e(k), _e(v).replace("\n", "<br>"))
                                                              for k, v in facts))
            del facts[:]

    acts = []

    def flush_acts():
        if acts:
            body.append('<ul class="acts">%s</ul>' % "".join("<li>%s</li>" % _e(t) for t in acts))
            del acts[:]

    for it in items:
        kind = it[0]
        if kind == "lines":
            if it[1]:
                body.append('<pre class="lines">%s</pre>' % _e("\n".join(it[1])))
        elif kind == "fact":
            flush_acts()                                      # rework 2 (R19) · the actions under their own label
            facts.append((it[1], it[2]))
        elif kind == "attack":
            flush_facts()
            flush_acts()
            if in_attack:
                body.append("</section>")
            in_attack = True
            body.append('<section class="atk"><h3>%s</h3>' % _e(it[1]))
        elif kind == "field":
            flush_facts()
            flush_acts()
            body.append('<p class="label">%s</p><pre>%s</pre>' % (_e(it[1]), _e(it[2])))
        elif kind == "action":
            flush_facts()
            if not acts:
                body.append('<p class="label">actions</p>')
            acts.append(it[1])
        elif kind == "note":
            flush_facts()
            flush_acts()
            if in_attack:
                body.append("</section>")
                in_attack = False
            body.append('<p class="fact">%s</p>' % _e(it[1]))
    flush_facts()
    flush_acts()
    if in_attack:
        body.append("</section>")
    return (
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        + GENERATOR + "\n<title>" + _e(TITLE) + "</title>\n<style>\n" + _font_faces() + "\n" + _CSS + _EXTRA_CSS
        + "</style>\n</head>\n<body>\n<div class=\"page\">\n<main>\n<h1>" + _e(TITLE) + "</h1>\n" + "\n".join(body)
        + "\n</main>\n</div>\n</body>\n</html>\n"
    )
