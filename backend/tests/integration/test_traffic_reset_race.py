"""#118 · a traffic row queued by one test cannot land after the next test's wipe.

`TrafficMiddleware` writes on a ThreadPoolExecutor. Before the fix a row queued
by test N committed AFTER test N+1's TRUNCATE and sat under it as an ambient
row -- and any guard shaped `if prev_total == 0: assert ...` stopped asserting
without failing. The conftest reset now drains the pool before it truncates.

Driven against the reset itself: a deliberately slow write is queued, the exact
`reset_tables()` the autouse fixture runs is called, the pool is drained, and
the table must be empty -- the slow row was flushed BEFORE the wipe, not after.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

from sqlalchemy import text

from app.config import get_settings
from app.db import engine
from app.middleware import traffic as traffic_mw

sys.path.insert(0, str(Path(__file__).resolve().parent))
from conftest import reset_tables  # noqa: E402  -- the very function the fixture runs


def test_a_slow_traffic_write_cannot_land_after_the_reset(client, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "traffic_tracking_enabled", True)
    real = traffic_mw._write_event

    def slow(params):
        time.sleep(0.3)
        real(params)

    monkeypatch.setattr(traffic_mw, "_write_event", slow)
    # 401 (no credential) is still a request the middleware records; the status
    # is not the point, the queued write is.
    assert client.get("/v1/health").status_code in (200, 401)

    reset_tables()                                         # what the next test's setup does
    traffic_mw.flush(timeout=3.0)                          # anything still in flight lands now
    with engine.begin() as conn:
        stragglers = conn.execute(text("SELECT count(*) FROM traffic_events")).scalar_one()
    assert stragglers == 0, (
        f"{stragglers} traffic row(s) committed AFTER the reset's TRUNCATE -- the "
        "reset no longer drains the pool first")
