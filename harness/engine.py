"""Presence/history engine. Pure functions, no I/O.

For one source, `reconcile` takes what we knew before (one Presence per item)
and what the source returned this run, and produces the new presence state
plus the change events.

States: present -> missing (seen absent, still inside the grace window)
        -> gone (absent past the grace window) -> present again (RETURNED).
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone

PRESENT = "present"
MISSING = "missing"
GONE = "gone"

NEW = "NEW"
RETURNED = "RETURNED"
GONE_EV = "GONE"
FLAPPING = "FLAPPING"
SOURCE_DROP = "SOURCE_DROP"
SOURCE_REMOVED = "SOURCE_REMOVED"


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt: datetime | None) -> str | None:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def parse_ts(text: str | None) -> datetime | None:
    if not text:
        return None
    t = text.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(t)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def hours_between(a: datetime, b: datetime) -> float:
    return round((b - a).total_seconds() / 3600.0, 1)


@dataclass
class Presence:
    state: str
    first_seen: datetime
    last_seen: datetime
    missing_since: datetime | None = None
    misses: int = 0
    episode_start: datetime | None = None
    returns: int = 0
    return_times: list[datetime] = field(default_factory=list)
    last_change: datetime | None = None
    last_reason: str | None = None


@dataclass
class Event:
    type: str
    source_id: str
    item: str
    detail: dict = field(default_factory=dict)


@dataclass
class Policy:
    grace_hours: float = 22.0
    flap_returns: int = 2
    flap_window_days: int = 30
    source_drop_ratio: float = 0.5
    source_drop_min: int = 5  # guard only applies when the source had at least this many


def _active(p: Presence) -> bool:
    return p.state in (PRESENT, MISSING)


def reconcile(
    source_id: str,
    prev: dict[str, Presence],
    observed: set[str],
    now: datetime,
    policy: Policy,
    removed: bool = False,
    force: bool = False,
) -> tuple[dict[str, Presence], list[Event]]:
    state = {k: replace(v, return_times=list(v.return_times)) for k, v in prev.items()}
    events: list[Event] = []

    if removed:
        for item, p in sorted(state.items()):
            if _active(p):
                events.append(_gone(source_id, item, p, now, reason="source_removed"))
        events.insert(0, Event(SOURCE_REMOVED, source_id, "*", {}))
        return state, events

    prev_active = sum(1 for p in state.values() if _active(p))
    suspect = (
        not force
        and prev_active >= policy.source_drop_min
        and len(observed) < prev_active * policy.source_drop_ratio
    )
    if suspect:
        events.append(Event(SOURCE_DROP, source_id, "*", {"previous": prev_active, "now": len(observed)}))

    window_start = now - timedelta(days=policy.flap_window_days)

    # Items seen this run.
    for item in sorted(observed):
        p = state.get(item)
        if p is None:
            state[item] = Presence(PRESENT, now, now, episode_start=now, last_change=now)
            events.append(Event(NEW, source_id, item, {}))
            continue
        if p.state == GONE:
            away = hours_between(p.last_seen, now)
            p.return_times = [t for t in p.return_times if t >= window_start] + [now]
            p.returns += 1
            events.append(Event(RETURNED, source_id, item, {
                "away_hours": away,
                "gone_since": iso(p.last_seen),
                "returns_total": p.returns,
                "last_reason": p.last_reason,
            }))
            if len(p.return_times) >= policy.flap_returns:
                events.append(Event(FLAPPING, source_id, item, {
                    "returns_in_window": len(p.return_times),
                    "window_days": policy.flap_window_days,
                }))
            p.state = PRESENT
            p.episode_start = now
            p.last_change = now
        p.state = PRESENT
        p.last_seen = now
        p.missing_since = None
        p.misses = 0

    if suspect:
        return state, events

    # Items not seen this run.
    for item, p in sorted(state.items()):
        if item in observed or not _active(p):
            continue
        if p.state == PRESENT:
            p.state = MISSING
            p.missing_since = now
            p.misses = 1
        else:
            p.misses += 1
        if hours_between(p.last_seen, now) >= policy.grace_hours:
            events.append(_gone(source_id, item, p, now))

    return state, events


def _gone(source_id: str, item: str, p: Presence, now: datetime, reason: str | None = None) -> Event:
    present_hours = hours_between(p.episode_start or p.first_seen, p.last_seen)
    p.state = GONE
    p.last_change = now
    p.missing_since = p.missing_since or now
    p.last_reason = reason
    detail = {"last_seen": iso(p.last_seen), "present_hours": present_hours}
    if reason:
        detail["reason"] = reason
    return Event(GONE_EV, source_id, item, detail)
