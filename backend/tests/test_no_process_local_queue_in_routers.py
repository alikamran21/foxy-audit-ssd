"""#398 — no router hands work to a process-local queue.

`auth_human.py` and `auth_staff.py` used to call `user_notifications.enqueue_*`,
which is a `queue.Queue.put_nowait` in the API process; the only drain ran in
the worker process, so in every compose deployment the alert sat in a queue
nobody read. A router runs in the API container. Anything it wants the worker
to do goes through the database (a `notifications` / `staff_notifications`
marker row, an outbox row) — never through module memory.

The in-memory queues that remain (`org_notifications._NOTICE_QUEUE`,
`user_notifications._BREACH_QUEUE`, `webhook_delivery._DELIVERY_QUEUE`) are
filled AND drained by the worker, in one process; this guard is about the
routers only.

Hermetic: reads source text, no database, no network.
"""
from __future__ import annotations

import re
from pathlib import Path

ROUTERS = Path(__file__).resolve().parents[1] / "app" / "routers"

#: A router must not: build a queue, put on one, or call any module's enqueue_*.
_FORBIDDEN = re.compile(r"queue\.Queue\(|\.put_nowait\(|\benqueue_\w+\(")


def _offenders() -> dict[str, list[str]]:
    hits: dict[str, list[str]] = {}
    for path in sorted(ROUTERS.glob("*.py")):
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("#", 1)[0]          # a comment may say the word
            if _FORBIDDEN.search(code):
                hits.setdefault(path.name, []).append(f"{n}: {line.strip()}")
    return hits


def test_there_are_routers_to_scan() -> None:
    assert (ROUTERS / "auth_human.py").exists() and (ROUTERS / "auth_staff.py").exists()


def test_no_router_writes_to_a_process_local_queue() -> None:
    assert _offenders() == {}, (
        "a router hands work to a process-local queue the worker container never "
        "drains (#398) — stage a durable row instead:\n" +
        "\n".join(f"  {f} {h}" for f, hs in _offenders().items() for h in hs))
