"""L55 · every staff action is decided for the customer's staff-access list (f5-live-proof.md, Amendment 3, 9).

Reads every `record_admin_action` call in `backend/app` (the source, with `ast`) and resolves its action: a string, an
f-string over the data browser's tables (`data.edit.<table>`, `data.delete.<table>`, expanded from
`admin_data.TABLE_REGISTRY`'s editable and deletable tables), or a lookup in a module-level dict (`_COUNTED[...]`).
Each must be in `staff_access.LISTED` (shown, with words) or classified as not shown, with a reason; an action that
cannot be resolved fails too, so a new staff action is never shown or hidden without a decision. A listed action
must pass `target_org_id` at one of its call sites at least, or the list could never show it. No database.
"""

from __future__ import annotations

import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "app"


def _module_dicts(tree: ast.Module) -> dict[str, list[str]]:
    out = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict):
            vals = [v.value for v in node.value.values if isinstance(v, ast.Constant) and isinstance(v.value, str)]
            for t in node.targets:
                if isinstance(t, ast.Name):
                    out[t.id] = vals
    return out


def _data_browser_actions() -> dict[str, list[str]]:
    from app.routers import admin_data
    edits, deletes = [], []
    for table, spec in admin_data.TABLE_REGISTRY.items():
        if table in admin_data._HARD_LOCKED:
            continue
        if spec["editable"]:
            edits.append(f"data.edit.{table}")
        if spec["deletable"]:
            deletes.append(f"data.delete.{table}")
    return {"data.edit.": edits, "data.delete.": deletes}


def _calls():
    """(file:line, [actions], passes target_org_id) for every record_admin_action call."""
    browser = _data_browser_actions()
    found = []
    for path in sorted(APP.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        dicts = _module_dicts(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "id", getattr(node.func, "attr", None))
            if name != "record_admin_action":
                continue
            arg = node.args[2] if len(node.args) > 2 else next((k.value for k in node.keywords if k.arg == "action"),
                                                                None)
            where = f"{path.relative_to(APP).as_posix()}:{node.lineno}"
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                actions = [arg.value]
            elif isinstance(arg, ast.JoinedStr) and isinstance(arg.values[0], ast.Constant) \
                    and arg.values[0].value in browser:
                actions = browser[arg.values[0].value]
            elif isinstance(arg, ast.Subscript) and isinstance(arg.value, ast.Name) and arg.value.id in dicts:
                actions = dicts[arg.value.id]
            else:
                actions = [f"<unresolved: {ast.unparse(arg) if arg is not None else None}>"]
            org_kw = any(k.arg == "target_org_id" for k in node.keywords)
            found.append((where, actions, org_kw))
    return found


def test_the_scan_sees_the_known_call_sites():
    calls = _calls()
    assert len(calls) >= 49, len(calls)
    flat = {a for _w, actions, _o in calls for a in actions}
    assert {"org.suspend", "staff.code_rejected", "data.edit.users", "data.delete.usage_daily"} <= flat, flat


def test_every_staff_action_is_listed_or_not_listed_with_a_reason():
    from app import staff_access
    undecided = sorted({(w, a) for w, actions, _o in _calls() for a in actions if not staff_access.is_classified(a)})
    assert not undecided, ("decide each in app/staff_access.py (LISTED with words, or NOT_LISTED with a reason): "
                           f"{undecided}")
    assert all(reason.strip() for reason in staff_access.NOT_LISTED.values())
    assert not set(staff_access.LISTED) & set(staff_access.NOT_LISTED)


def test_every_listed_action_is_written_with_the_workspace_somewhere():
    from app import staff_access
    with_org = {a for _w, actions, org_kw in _calls() if org_kw for a in actions}
    missing = sorted(set(staff_access.LISTED) - with_org)
    assert not missing, f"listed, but no call site records target_org_id, so the list can never show them: {missing}"


def test_every_listed_action_is_still_written():
    from app import staff_access
    written = {a for _w, actions, _o in _calls() for a in actions}
    assert not sorted(set(staff_access.LISTED) - written)


def test_the_data_browser_records_the_workspace_for_exactly_its_workspace_tables():
    from app import staff_access
    browser = _data_browser_actions()
    workspace = {a for a in browser["data.edit."] + browser["data.delete."]
                 if a.split(".", 2)[2] in staff_access.DATA_BROWSER_WORKSPACE_TABLES}
    assert workspace == {a for a in staff_access.LISTED if a.startswith("data.")}, workspace
