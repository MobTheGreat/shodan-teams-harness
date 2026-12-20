"""The two scheduled jobs.

snapshot_job: take a snapshot; if it has alert-worthy changes, post an alert.
digest_job:   post the digest of the last N hours (default 24).
"""

from __future__ import annotations

import logging
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

from . import digest as D
from . import teams
from .config import Settings
from .engine import utcnow
from .snapshot import run_snapshot
from .store import Store

log = logging.getLogger("harness")


def _settings_for(settings: Settings, data_dir: Path | None, lists_dir: Path | None) -> Settings:
    if data_dir is None:
        return settings
    return replace(settings, data_dir=data_dir, lists_dir=lists_dir or settings.lists_dir)


def snapshot_job(client, settings: Settings, post: bool = True, poster=teams.post) -> dict:
    store = Store(settings.db_path)
    try:
        rep = run_snapshot(client, store, settings)
        events = [{"type": e.type, "source_id": e.source_id, "item": e.item, "ts": "", "detail": e.detail}
                  for e in rep.events]
        worthy = D.alert_worthy(events)
        result = {"run_id": rep.run_id, "counts": rep.counts(), "alerts": len(worthy),
                  "warnings": rep.warnings, "credits": rep.credits, "posted": False}
        if post and worthy:
            d = D.build(worthy, rep.started, rep.started, title="Shodan change alert")
            poster(teams.build_payload(d, "alert", store))
            result["posted"] = True
        log.info("snapshot %s", result)
        return result
    finally:
        store.close()


def digest_job(settings: Settings, hours: float = 24, post: bool = True, poster=teams.post,
               always_post: bool = True) -> dict:
    store = Store(settings.db_path)
    try:
        until = utcnow()
        since = until - timedelta(hours=hours)
        d = D.build(store.events_since(since, until), since, until, title="Shodan daily digest")
        result = {"events": d["total"], "sections": {k: v["count"] for k, v in d["sections"].items()},
                  "posted": False}
        if post and (d["sections"] or always_post):
            poster(teams.build_payload(d, "digest", store))
            result["posted"] = True
        log.info("digest %s", result)
        return result
    finally:
        store.close()
