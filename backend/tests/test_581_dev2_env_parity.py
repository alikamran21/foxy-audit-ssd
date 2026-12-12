"""#581 · staging's compose file names every setting production's does, but the backup check's.

`deploy/docker-compose.dev2.yml` says it is generated from the prod file and that its environment block is an
allowlist: a value not named there never reaches the container. Its API service had lost `ANCHOR_INTERVAL_SECONDS`
(the health page's stall signal reads it, #397), so on staging the API and the worker could disagree about what
"stalled" means. The backup check's three settings stay out on purpose, and the file says why: staging runs no
backup cron, so the check would page about dumps that are never made. No database, and nothing imported.
"""

from __future__ import annotations

from pathlib import Path

import yaml

DEPLOY = Path(__file__).resolve().parents[2] / "deploy"
BACKUP_CHECK = {"BACKUP_DIR", "BACKUP_STALE_AFTER_SECONDS", "BACKUP_CHECK_INTERVAL_SECONDS"}


def _services(name: str) -> dict:
    return yaml.safe_load((DEPLOY / name).read_text(encoding="utf-8"))["services"]


def _keys(service: dict) -> set[str]:
    env = service.get("environment") or []
    return set(env) if isinstance(env, dict) else {e.split("=", 1)[0] for e in env}


def test_staging_names_every_setting_production_does_but_the_backup_checks():
    prod, dev2 = _services("docker-compose.prod.yml"), _services("docker-compose.dev2.yml")
    shared = sorted(set(prod) & set(dev2))
    assert {"foxy-backend", "foxy-worker", "foxy-migrate"} <= set(shared), shared
    missing = {name: sorted(_keys(prod[name]) - _keys(dev2[name]) - BACKUP_CHECK) for name in shared}
    assert not any(missing.values()), f"dev2 never passes these to its containers: {missing}"


def test_staging_says_why_the_backup_check_is_left_out():
    text = (DEPLOY / "docker-compose.dev2.yml").read_text(encoding="utf-8")
    assert "no backup cron" in text, "dev2 leaves the backup check out without saying why"
