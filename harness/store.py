"""SQLite store for runs, presence, episodes, events and host fingerprints.

Everything is kept in one local file.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path

from .engine import GONE_EV, NEW, RETURNED, Event, Presence, iso, parse_ts

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(
  id INTEGER PRIMARY KEY, started TEXT, finished TEXT, status TEXT, summary TEXT);
CREATE TABLE IF NOT EXISTS source_runs(
  run_id INTEGER, source_id TEXT, kind TEXT, ok INTEGER, count INTEGER, error TEXT, meta TEXT);
CREATE TABLE IF NOT EXISTS presence(
  source_id TEXT, item TEXT, state TEXT, first_seen TEXT, last_seen TEXT,
  missing_since TEXT, misses INTEGER, episode_start TEXT, returns INTEGER,
  return_times TEXT, last_change TEXT, last_reason TEXT,
  PRIMARY KEY(source_id, item));
CREATE TABLE IF NOT EXISTS episodes(
  id INTEGER PRIMARY KEY, source_id TEXT, item TEXT, start TEXT, end TEXT, end_reason TEXT);
CREATE INDEX IF NOT EXISTS ix_episodes_item ON episodes(item);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, run_id INTEGER, ts TEXT, source_id TEXT, item TEXT, type TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ix_events_item ON events(item);
CREATE TABLE IF NOT EXISTS hosts(
  ip TEXT PRIMARY KEY, status TEXT, fetched_at TEXT, fp TEXT, error TEXT);
"""


class Store:
    def __init__(self, path: Path | str) -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    def close(self) -> None:
        self.conn.close()

    # -- runs --------------------------------------------------------------
    def begin_run(self, now: datetime) -> int:
        cur = self.conn.execute("INSERT INTO runs(started, status) VALUES(?, 'running')", (iso(now),))
        return int(cur.lastrowid)

    def finish_run(self, run_id: int, now: datetime, status: str, summary: dict) -> None:
        self.conn.execute(
            "UPDATE runs SET finished=?, status=?, summary=? WHERE id=?",
            (iso(now), status, json.dumps(summary), run_id),
        )

    def record_source_run(self, run_id: int, res) -> None:
        self.conn.execute(
            "INSERT INTO source_runs VALUES(?,?,?,?,?,?,?)",
            (run_id, res.source_id, res.kind, int(res.ok), len(res.items), res.error,
             json.dumps({k: v for k, v in res.meta.items() if k != "labels"})),
        )

    def last_runs(self, n: int = 10) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (n,)).fetchall()

    # -- presence ----------------------------------------------------------
    def known_sources(self, prefix: str) -> set[str]:
        rows = self.conn.execute(
            "SELECT DISTINCT source_id FROM presence WHERE source_id LIKE ? AND state != 'gone'",
            (prefix + "%",),
        ).fetchall()
        return {r[0] for r in rows}

    def load_presence(self, source_id: str) -> dict[str, Presence]:
        rows = self.conn.execute("SELECT * FROM presence WHERE source_id=?", (source_id,)).fetchall()
        return {r["item"]: _row_to_presence(r) for r in rows}

    def save_presence(self, source_id: str, state: dict[str, Presence]) -> None:
        self.conn.executemany(
            "INSERT OR REPLACE INTO presence VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            [
                (source_id, item, p.state, iso(p.first_seen), iso(p.last_seen), iso(p.missing_since),
                 p.misses, iso(p.episode_start), p.returns, json.dumps([iso(t) for t in p.return_times]),
                 iso(p.last_change), p.last_reason)
                for item, p in state.items()
            ],
        )

    def presence_for_item(self, item: str) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM presence WHERE item=? ORDER BY source_id", (item,)).fetchall()

    def active_ips(self) -> set[str]:
        rows = self.conn.execute(
            "SELECT DISTINCT item FROM presence WHERE state IN ('present','missing') AND item NOT LIKE 'cidr:%'"
        ).fetchall()
        return {r[0] for r in rows}

    def state_counts(self) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT source_id, state, COUNT(*) AS n FROM presence GROUP BY source_id, state ORDER BY source_id, state"
        ).fetchall()

    def flappers(self, since: datetime) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT source_id, item, COUNT(*) AS returns, MAX(ts) AS last_return FROM events "
            "WHERE type='RETURNED' AND ts>=? GROUP BY source_id, item HAVING returns>=1 "
            "ORDER BY returns DESC, last_return DESC",
            (iso(since),),
        ).fetchall()

    # -- events / episodes -------------------------------------------------
    def add_events(self, run_id: int | None, now: datetime, events: list[Event],
                   presence_by_source: dict[str, dict[str, Presence]] | None = None) -> None:
        for ev in events:
            self.conn.execute(
                "INSERT INTO events(run_id, ts, source_id, item, type, detail) VALUES(?,?,?,?,?,?)",
                (run_id, iso(now), ev.source_id, ev.item, ev.type, json.dumps(ev.detail)),
            )
            if ev.type in (NEW, RETURNED):
                self.conn.execute(
                    "INSERT INTO episodes(source_id, item, start) VALUES(?,?,?)",
                    (ev.source_id, ev.item, iso(now)),
                )
            elif ev.type == GONE_EV:
                self.conn.execute(
                    "UPDATE episodes SET end=?, end_reason=? WHERE source_id=? AND item=? AND end IS NULL",
                    (ev.detail.get("last_seen") or iso(now), ev.detail.get("reason"), ev.source_id, ev.item),
                )

    def events_since(self, since: datetime, until: datetime | None = None) -> list[sqlite3.Row]:
        if until is None:
            return self.conn.execute(
                "SELECT * FROM events WHERE ts>=? ORDER BY ts, id", (iso(since),)
            ).fetchall()
        return self.conn.execute(
            "SELECT * FROM events WHERE ts>=? AND ts<=? ORDER BY ts, id", (iso(since), iso(until))
        ).fetchall()

    def events_for_item(self, item: str) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM events WHERE item=? ORDER BY ts, id", (item,)).fetchall()

    def episodes_for_item(self, item: str) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM episodes WHERE item=? ORDER BY source_id, start", (item,)
        ).fetchall()

    # -- hosts -------------------------------------------------------------
    def get_host(self, ip: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM hosts WHERE ip=?", (ip,)).fetchone()
        if not r:
            return None
        return {"ip": ip, "status": r["status"], "fetched_at": r["fetched_at"],
                "fp": json.loads(r["fp"]) if r["fp"] else None, "error": r["error"]}

    def put_host(self, ip: str, status: str, now: datetime, fp: dict | None, error: str | None = None) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO hosts VALUES(?,?,?,?,?)",
            (ip, status, iso(now), json.dumps(fp) if fp is not None else None, error),
        )

    def oldest_fetched(self, ips: set[str], n: int) -> list[str]:
        if n <= 0 or not ips:
            return []
        fetched = {r["ip"]: r["fetched_at"] for r in self.conn.execute("SELECT ip, fetched_at FROM hosts")}
        return sorted(ips, key=lambda ip: (fetched.get(ip) or "", ip))[:n]

    def commit(self) -> None:
        self.conn.commit()

    def rollback(self) -> None:
        self.conn.rollback()


def _row_to_presence(r: sqlite3.Row) -> Presence:
    return Presence(
        state=r["state"],
        first_seen=parse_ts(r["first_seen"]),
        last_seen=parse_ts(r["last_seen"]),
        missing_since=parse_ts(r["missing_since"]),
        misses=r["misses"] or 0,
        episode_start=parse_ts(r["episode_start"]),
        returns=r["returns"] or 0,
        return_times=[parse_ts(t) for t in json.loads(r["return_times"] or "[]")],
        last_change=parse_ts(r["last_change"]),
        last_reason=r["last_reason"],
    )
