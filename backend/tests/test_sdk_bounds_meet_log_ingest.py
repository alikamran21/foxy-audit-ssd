"""#461 · the SDK's copies of the ledger's refusals are the ledger's own.

`sdk/src/foxy_audit/client.py` mirrors `LogIngest`'s rules for `agent`, `client_id`, `event_type`, `policy_tag`,
`token_count` and `event_metadata`, so that a value the backend would refuse is answered before it is sent
(`sdk/tests/test_wire_bounds.py`). A copy that drifts brings the defect back quietly: the SDK sends what the backend
refuses, and the batch re-queues for ever; or it refuses what the backend would take.

So the two are set against each other here. The SDK's constants are read from its source with `ast`, nothing
imported; the backend's come from `LogIngest` itself: its JSON schema for the patterns and the ceiling, the
validator's own allowlist (read as sdk/tests/test_explain_dates_only_what_it_can_date.py reads it), and the model,
probed, for the metadata bounds. Every pattern is also probed with the same strings on both sides.

Hermetic: pydantic and the backend's schemas, no database, no network.
"""
from __future__ import annotations

import ast
import pathlib
import re

import pytest
from pydantic import ValidationError

from app.schemas import LogIngest

_REPO = pathlib.Path(__file__).resolve().parents[2]
_CLIENT = _REPO / "sdk" / "src" / "foxy_audit" / "client.py"
_SCHEMAS = _REPO / "backend" / "app" / "schemas.py"

#: Strings each pattern is probed with on both sides.
_PROBES = ("", "a", "gpt-4o", "gpt-4o (Azure)", "azure/gpt-4o", "claude-3:opus v2", "a" * 32, "a" * 33,
           "a" * 128, "a" * 129, "a\n", "a b", "a\tb", "A:B.C-D_E/F", "slash/no", "modèle", "hipaa", "HIPAA",
           "pci-dss", "default", "interaction", "x;y", "<b>")


def _sdk() -> dict:
    """The module-level constants of the SDK's client: a compiled pattern as its source, a frozenset or a number
    as its value."""
    found = {}
    for node in ast.parse(_CLIENT.read_text(encoding="utf-8")).body:
        if not (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)):
            continue
        name, value = node.targets[0].id, node.value
        if isinstance(value, ast.Call) and ast.unparse(value.func) in ("re.compile", "frozenset"):
            found[name] = ast.literal_eval(value.args[0])
        elif isinstance(value, ast.Constant):
            found[name] = value.value
    return found


def _field(name: str) -> dict:
    schema = LogIngest.model_json_schema()["properties"][name]
    return next((s for s in schema.get("anyOf", [schema]) if s.get("type") in ("string", "integer")), schema)


def _ledger_takes(**fields) -> bool:
    row = {"prompt_hash": "a" * 64, "response_hash": "a" * 64, "token_count": 1, "policy_tag": "default", **fields}
    try:
        LogIngest.model_validate(row)
    except ValidationError:
        return False
    return True


def test_each_pattern_and_the_ceiling_are_the_ledgers() -> None:
    sdk = _sdk()
    assert "^" + sdk["_AGENT_RE"] + "$" == _field("agent")["pattern"]
    assert "^" + sdk["_CLIENT_ID_RE"] + "$" == _field("client_id")["pattern"]
    assert sdk["_POLICY_RE"] == _field("policy_tag")["pattern"] == _field("event_type")["pattern"]
    assert sdk["_TOKEN_COUNT_MAX"] == _field("token_count")["maximum"]


@pytest.mark.parametrize("field, constant", [("agent", "_AGENT_RE"), ("client_id", "_CLIENT_ID_RE"),
                                             ("event_type", "_POLICY_RE"), ("policy_tag", "_POLICY_RE")])
def test_the_sdk_and_the_ledger_agree_on_every_probe(field, constant) -> None:
    """The SDK matches with `fullmatch`, the backend with pydantic's engine: equal sources are not quite proof that
    the two read them alike (Python's `$` matches before a trailing newline), so each probe is asked of both."""
    pattern = re.compile(_sdk()[constant])
    disagree = [p for p in _PROBES if (pattern.fullmatch(p) is not None) != _ledger_takes(**{field: p})]
    assert not disagree, f"{field}: the SDK and the ledger disagree on {disagree!r}"


def test_natural_agent_names_are_taken_on_both_sides() -> None:
    """iris-b11 · `agent="gpt-4o (Azure)"` stopped an app at startup once the SDK refused what the ledger refused,
    so both copies take `( )` and `+` now, together. Markup and delimiters stay refused on both."""
    pattern = re.compile(_sdk()["_AGENT_RE"])
    for name in ("gpt-4o (Azure)", "gpt-4o+tools", "claude (eu) + rag"):
        assert pattern.fullmatch(name) and _ledger_takes(agent=name), name
    for name in ("<b>", "a;b", "x[1]", "a" + chr(10) + "b", "{name}"):
        assert not pattern.fullmatch(name) and not _ledger_takes(agent=name), name


def test_the_metadata_allowlist_is_the_ledgers() -> None:
    validator = next(node for node in ast.walk(ast.parse(_SCHEMAS.read_text(encoding="utf-8")))
                     if isinstance(node, ast.FunctionDef) and node.name == "_metadata_is_content_blind")
    # L56 R8 · the allowlist reads `EGRESS_KEYS`, so its expression is evaluated over schemas' own names.
    import app.schemas as schemas_module
    (allowed,) = [eval(compile(ast.Expression(node.value), "allowed", "eval"), vars(schemas_module))
                  for node in ast.walk(validator)
                  if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "allowed"]
    assert _sdk()["_METADATA_KEYS"] == allowed


def test_the_metadata_bounds_are_the_ledgers() -> None:
    sdk = _sdk()
    items, chars = sdk["_METADATA_MAX_ITEMS"], sdk["_METADATA_MAX_CHARS"]
    assert _ledger_takes(event_metadata={"trace_id": "x" * chars})
    assert not _ledger_takes(event_metadata={"trace_id": "x" * (chars + 1)})
    assert _ledger_takes(event_metadata={"retrieval_refs": ["x"] * items})
    assert not _ledger_takes(event_metadata={"retrieval_refs": ["x"] * (items + 1)})
    assert not _ledger_takes(event_metadata={"retrieval_refs": ["x" * (chars + 1)]})
