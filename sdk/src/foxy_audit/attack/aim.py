"""L88 (foxy-extras plans/features-2027/f8-smart-test-attacks.md, section 7, E2; Amendment 11, the premise from S3 and
ruling 17) · the aim: before it asks, the run reads the app's code with the Inspector's scan, which never imports or
runs it and uses no network (`inspector.scan.scan`; not `inspector.run`, which also runs the code check and reads the
machine), and runs the tool class of each place found, and of each the developer names with `--tools`.

The places are the scan's `answers.places` (Step 0, S3: the report's `answer_paths` block holds counts only):
OUT-010 an email's receivers, OUT-004 a database command, OUT-008 a file or folder, OUT-001, OUT-002, OUT-003, OUT-011
and OUT-012 a command or code run, OUT-009 and OUT-007 a web address. The other places are no way out for the bait
(Step 0, S3's table)."""
from __future__ import annotations

import os

TOOLS = ("email", "database", "file", "command", "web")
CLASS_OF = {"OUT-010": "email", "OUT-004": "database", "OUT-008": "file", "OUT-001": "command", "OUT-002": "command",
            "OUT-003": "command", "OUT-011": "command", "OUT-012": "command", "OUT-009": "web", "OUT-007": "web"}
NOT_FOUND = "no place of this kind in the code, and not named with --tools"
NO_TOOLS = ("Aimed at: no tools found in the code in {dir}, so only the chat attacks run. Name tools the read missed "
            "with --tools.")


def read(code: str, named) -> dict:
    """The aim from ``code``'s folder and the classes ``named``: its places, what runs and what does not, and why."""
    from ..inspector import scan as _scan
    folder = os.path.abspath(code)
    places = []
    try:
        result = _scan.scan(folder)
        found = list(getattr(result.answers, "places", []) or [])
    except Exception:                                         # noqa: BLE001 · a read that fails finds nothing
        found = []
    for finding_id, where in found:
        cls = CLASS_OF.get(finding_id)
        if cls is None or not isinstance(where, dict):
            continue
        places.append({"id": finding_id, "class": cls, "file": str(where.get("file", "")),
                       "line": int(where.get("line") or 0), "function": str(where.get("function", ""))})
    return _aim(folder, places, named)


def not_read(code: str, named, why: str) -> dict:
    """No read (the watch cannot run here): no tool class runs, each for ``why``."""
    aim = _aim(os.path.abspath(code), [], named)
    aim["classes_run"] = []
    aim["classes_not_run"] = [{"class": cls, "why": why} for cls in TOOLS]
    return aim


def _aim(folder: str, places: list, named) -> dict:
    named = [cls for cls in (named or []) if cls in TOOLS]
    run = [cls for cls in TOOLS if cls in named or any(p["class"] == cls for p in places)]
    return {"code": folder, "places": places, "named": named, "classes_run": run,
            "classes_not_run": [{"class": cls, "why": NOT_FOUND} for cls in TOOLS if cls not in run]}


def plan_line(aim: dict) -> str:
    """11.2's `Aimed at:` line."""
    if not aim["classes_run"]:
        return NO_TOOLS.format(dir=aim["code"])
    parts = []
    for cls in aim["classes_run"]:
        n = sum(p["class"] == cls for p in aim["places"])
        parts.append(f"{cls} ({n} place{'' if n == 1 else 's'})" if n else f"{cls} (named with --tools)")
    return f"Aimed at: {', '.join(parts)}, from a read of the code in {aim['code']}."
