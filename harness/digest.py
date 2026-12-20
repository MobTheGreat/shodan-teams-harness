"""Change digest from stored events: plain text and a Teams Adaptive Card."""

from __future__ import annotations

import json
from collections import OrderedDict
from datetime import datetime

from .engine import iso
from .hosts import REASONS

SECTIONS = OrderedDict([
    ("NEW", "New"),
    ("RETURNED", "Came back"),
    ("GONE", "Dropped off"),
    ("FLAPPING", "Flapping (keeps coming back)"),
    ("SHODAN_SEEN", "Shodan sees it again"),
    ("SHODAN_LOST", "Shodan lost its data"),
    ("PORT_OPENED", "Port opened"),
    ("PORT_CLOSED", "Port closed"),
    ("NEW_CVE", "New CVEs"),
    ("CVE_CLEARED", "CVEs no longer listed"),
    ("CERT_CHANGED", "Certificate changed"),
    ("SOURCE_DROP", "Source warnings"),
    ("SOURCE_REMOVED", "Sources removed"),
    ("BASELINE", "Baseline (first read of a new source)"),
])

# Event types worth an immediate post after a snapshot (the rest wait for the daily digest).
ALERT_TYPES = {"NEW", "RETURNED", "FLAPPING", "PORT_OPENED", "NEW_CVE", "CERT_CHANGED",
               "SHODAN_SEEN", "SOURCE_DROP", "SOURCE_REMOVED"}

MAX_LINES = 15


def _src(source_id: str) -> str:
    return source_id.split(":", 1)[1] if ":" in source_id else source_id


def describe(ev: dict) -> str:
    t, item, d = ev["type"], ev["item"], ev["detail"]
    src = _src(ev["source_id"])
    if t == "NEW":
        return f"{item} ({src})"
    if t == "RETURNED":
        return f"{item} ({src}) - away {d.get('away_hours')} h, return #{d.get('returns_total')}"
    if t == "GONE":
        reason = REASONS.get(d.get("reason") or "unknown", d.get("reason"))
        return f"{item} ({src}) - last seen {d.get('last_seen')}; {reason}"
    if t == "FLAPPING":
        return f"{item} ({src}) - {d.get('returns_in_window')} returns in {d.get('window_days')} days"
    if t in ("PORT_OPENED", "PORT_CLOSED"):
        return f"{item} port {d.get('port')}"
    if t in ("NEW_CVE", "CVE_CLEARED"):
        cves = d.get("cves") or []
        more = f" +{len(cves) - 5} more" if len(cves) > 5 else ""
        return f"{item}: {', '.join(cves[:5])}{more}"
    if t == "SHODAN_SEEN":
        ports = ", ".join(str(p) for p in d.get("ports") or []) or "no ports"
        return f"{item} - Shodan has data again ({ports})"
    if t == "SHODAN_LOST":
        return f"{item} - Shodan no longer has data (last update {d.get('last_update')})"
    if t == "CERT_CHANGED":
        return f"{item} certificate fingerprint changed"
    if t == "SOURCE_DROP":
        return f"{src}: returned {d.get('now')} items vs {d.get('previous')} before; nothing marked gone"
    if t == "SOURCE_REMOVED":
        return f"{src} no longer exists; its IPs were marked dropped"
    return f"{item} {t}"


def section_key(ev: dict) -> str:
    if ev["type"] == "NEW" and ev["detail"].get("baseline"):
        return "BASELINE"
    return ev["type"]


def rows_to_events(rows) -> list[dict]:
    out = []
    for r in rows:
        detail = r["detail"]
        if isinstance(detail, str):
            detail = json.loads(detail or "{}")
        out.append({"type": r["type"], "source_id": r["source_id"], "item": r["item"],
                    "ts": r["ts"], "detail": detail or {}})
    return out


def build(rows, since: datetime, until: datetime, title: str = "Shodan changes") -> dict:
    events = rows_to_events(rows)
    sections = OrderedDict()
    for key, stitle in SECTIONS.items():
        evs = [e for e in events if section_key(e) == key]
        if evs:
            sections[key] = {"title": stitle, "count": len(evs), "lines": [describe(e) for e in evs]}
    return {"title": title, "since": iso(since), "until": iso(until), "total": len(events),
            "sections": sections, "events": events}


def alert_worthy(events: list[dict]) -> list[dict]:
    return [e for e in events if e["type"] in ALERT_TYPES and section_key(e) != "BASELINE"]


def to_text(d: dict) -> str:
    out = [f"{d.get('title', 'Shodan changes')} {d['since']} -> {d['until']}"]
    if not d["sections"]:
        out.append("No changes.")
        return "\n".join(out)
    out.append("  ".join(f"{s['title']}: {s['count']}" for s in d["sections"].values()))
    for s in d["sections"].values():
        out.append("")
        out.append(f"{s['title']} ({s['count']})")
        for line in s["lines"][:MAX_LINES]:
            out.append(f"  - {line}")
        if s["count"] > MAX_LINES:
            out.append(f"  ... +{s['count'] - MAX_LINES} more")
    return "\n".join(out)


def to_adaptive_card(d: dict) -> dict:
    body: list[dict] = [
        {"type": "TextBlock", "text": d.get("title", "Shodan changes"), "weight": "Bolder", "size": "Large"},
        {"type": "TextBlock", "text": f"{d['since']} to {d['until']}", "isSubtle": True, "spacing": "None"},
    ]
    if not d["sections"]:
        body.append({"type": "TextBlock", "text": "No changes since the last digest.", "wrap": True})
    else:
        body.append({"type": "FactSet", "facts": [
            {"title": s["title"], "value": str(s["count"])} for s in d["sections"].values()
        ]})
        for key, s in d["sections"].items():
            lines = s["lines"][:MAX_LINES]
            if s["count"] > MAX_LINES:
                lines.append(f"... +{s['count'] - MAX_LINES} more")
            body.append({
                "type": "Container",
                "separator": True,
                "style": "attention" if key in ("FLAPPING", "NEW_CVE", "SOURCE_DROP") else "default",
                "items": [{"type": "TextBlock", "text": f"{s['title']} ({s['count']})", "weight": "Bolder"}] + [
                    # One block per line: Teams does not reliably honour single
                    # newlines inside one TextBlock.
                    {"type": "TextBlock", "text": f"• {l}", "wrap": True, "size": "Small", "spacing": "None"}
                    for l in lines
                ],
            })
    return {
        "type": "AdaptiveCard",
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "version": "1.5",
        "body": body,
    }
