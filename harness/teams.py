"""Post digests and change alerts to a Teams channel through a Teams
Workflows webhook, with an optional review step.

Payload shape. Works with two kinds of workflow:
- a stock "send webhook alerts to a channel" workflow reads `attachments`
  and posts the card as is;
- a custom review workflow also reads `harness.review_input`, runs a review
  prompt on it (see docs/review_prompt.md), and posts the card with the
  review added.

The webhook URL contains a signature, so treat it as a secret: it comes
from the TEAMS_WEBHOOK_URL setting and is never logged.
"""

from __future__ import annotations

import json
import os
import time

import requests

from . import digest as D

MAX_REVIEW_EVENTS = 150


def webhook_url() -> str | None:
    return (os.environ.get("TEAMS_WEBHOOK_URL") or "").strip() or None


def host_context(store, ip: str) -> dict | None:
    """Short Shodan context for one IP, for the reviewer."""
    if ip.startswith("cidr:") or ip == "*":
        return None
    rec = store.get_host(ip) if store else None
    if not rec:
        return None
    if rec.get("status") == "notfound":
        return {"shodan": "no data"}
    fp = rec.get("fp") or {}
    products = sorted({
        " ".join(x for x in (s.get("product"), s.get("version")) if x)
        for s in fp.get("services") or [] if s.get("product")
    })
    return {
        "org": fp.get("org"),
        "asn": fp.get("asn"),
        "hostnames": (fp.get("hostnames") or [])[:5],
        "ports": fp.get("ports"),
        "products": products[:10],
        "cve_count": len(fp.get("vulns") or []),
        "cves": (fp.get("vulns") or [])[:10],
        "shodan_last_update": fp.get("last_update"),
    }


def review_input(d: dict, store=None) -> dict:
    """Compact, structured input for the review prompt.

    Everything in here that came from Shodan (hostnames, products, banners)
    is outside data. The prompt tells the model to treat it as data only.
    """
    events = [e for e in d.get("events", []) if D.section_key(e) != "BASELINE"]
    trimmed = events[:MAX_REVIEW_EVENTS]
    items = []
    for e in trimmed:
        entry = {"change": e["type"], "item": e["item"], "source": e["source_id"],
                 "detail": {k: v for k, v in e["detail"].items() if k != "baseline"}}
        ctx = host_context(store, e["item"])
        if ctx:
            entry["shodan"] = ctx
        items.append(entry)
    return {
        "window": {"from": d.get("since"), "to": d.get("until")},
        "counts": {s["title"]: s["count"] for s in d.get("sections", {}).values()},
        "changes": items,
        "truncated": len(events) > len(trimmed),
    }


def build_payload(d: dict, kind: str, store=None, card: dict | None = None) -> dict:
    card = card or D.to_adaptive_card(d)
    return {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": None,
            "content": card,
        }],
        "harness": {
            "kind": kind,  # digest | alert
            "title": d.get("title"),
            "review_requested": bool(d.get("sections")),
            # Sent as a JSON string so the workflow can pass it straight to the prompt.
            "review_input": json.dumps(review_input(d, store), separators=(",", ":")),
        },
    }


def sample_digest() -> dict:
    """Synthetic digest (documentation IP ranges) for testing the workflow."""
    from datetime import datetime, timezone

    now = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
    rows = [
        {"type": "NEW", "source_id": "query:Example net 203.0.113.0/24", "item": "203.0.113.10", "ts": "",
         "detail": {}},
        {"type": "PORT_OPENED", "source_id": "host", "item": "203.0.113.10", "ts": "", "detail": {"port": 3389}},
        {"type": "RETURNED", "source_id": "monitor:Example carrier list", "item": "198.51.100.7", "ts": "",
         "detail": {"away_hours": 72.0, "returns_total": 3, "gone_since": "2026-12-13T12:00:00Z"}},
        {"type": "FLAPPING", "source_id": "monitor:Example carrier list", "item": "198.51.100.7", "ts": "",
         "detail": {"returns_in_window": 3, "window_days": 30}},
        {"type": "GONE", "source_id": "monitor:Example carrier list", "item": "198.51.100.20", "ts": "",
         "detail": {"last_seen": "2026-12-15T12:00:00Z", "reason": "shodan_stale", "present_hours": 400.0}},
        {"type": "NEW_CVE", "source_id": "host", "item": "192.0.2.44", "ts": "",
         "detail": {"cves": ["CVE-9999-0001"]}},
    ]
    return D.build(rows, now, now, title="Shodan changes (TEST - sample data)")


def post(payload: dict, url: str | None = None, session=None, retries: int = 3,
         sleep=time.sleep) -> int:
    url = url or webhook_url()
    if not url:
        raise RuntimeError("TEAMS_WEBHOOK_URL is not set")
    s = session or requests
    last = None
    for attempt in range(retries + 1):
        try:
            resp = s.post(url, json=payload, timeout=30)
        except requests.RequestException as exc:
            last = f"network error: {type(exc).__name__}"
        else:
            if resp.status_code in (200, 202):
                return resp.status_code
            last = f"HTTP {resp.status_code}"
            if resp.status_code not in (429, 500, 502, 503, 504):
                break
        if attempt < retries:
            sleep(2 ** (attempt + 1))
    # Never include the URL: it carries the workflow signature.
    raise RuntimeError(f"Teams webhook post failed ({last})")
