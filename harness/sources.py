"""Readers for the three IP sources: Shodan Monitor, our own list, saved queries.

Each reader returns SourceResult objects. A result with ok=False means the
source could not be read this run; the engine then leaves that source's
history untouched instead of marking everything as gone.
"""

from __future__ import annotations

import csv
import ipaddress
import math
from dataclasses import dataclass, field
from pathlib import Path

from .config import Settings

CIDR_PREFIX = "cidr:"


@dataclass
class SourceResult:
    source_id: str
    kind: str  # monitor | list | query
    items: set[str] = field(default_factory=set)
    ok: bool = True
    error: str | None = None
    removed: bool = False  # the source itself no longer exists (alert deleted)
    meta: dict = field(default_factory=dict)


def is_cidr_item(item: str) -> bool:
    return item.startswith(CIDR_PREFIX)


def normalize_entry(entry: str, expand_max: int) -> list[str]:
    """Turn an IP or CIDR string into tracked items.

    Single addresses stay as-is. Small networks are expanded to their
    addresses; larger ones are tracked as one 'cidr:<net>' item.
    Raises ValueError for anything that isn't an IP or network.
    """
    text = entry.strip()
    if "/" not in text:
        return [str(ipaddress.ip_address(text))]
    net = ipaddress.ip_network(text, strict=False)
    if net.num_addresses == 1:
        return [str(net.network_address)]
    if net.num_addresses <= expand_max:
        return [str(a) for a in net]
    return [CIDR_PREFIX + str(net)]


def _unique_ids(alerts: list[dict]) -> dict[str, str]:
    """Map alert id -> source id, disambiguating duplicate names."""
    names: dict[str, int] = {}
    for a in alerts:
        n = str(a.get("name") or a.get("id"))
        names[n] = names.get(n, 0) + 1
    out = {}
    for a in alerts:
        n = str(a.get("name") or a.get("id"))
        out[str(a.get("id"))] = f"monitor:{n}" if names[n] == 1 else f"monitor:{n} [{a.get('id')}]"
    return out


def read_monitor(client, settings: Settings, known_monitor_sources: set[str] | None = None) -> list[SourceResult]:
    try:
        alerts = client.alerts()
    except Exception as exc:  # noqa: BLE001 - any failure means "couldn't read"
        return [SourceResult("monitor:*", "monitor", ok=False, error=str(exc))]

    ids = _unique_ids(alerts)
    results: list[SourceResult] = []
    for alert in alerts:
        sid = ids[str(alert.get("id"))]
        res = SourceResult(sid, "monitor", meta={"alert_id": alert.get("id"), "name": alert.get("name")})
        bad = []
        for entry in (alert.get("filters") or {}).get("ip") or []:
            try:
                res.items.update(normalize_entry(str(entry), settings.cidr_expand_max))
            except ValueError:
                bad.append(str(entry))
        if bad:
            res.meta["invalid"] = bad
        results.append(res)

    current = {r.source_id for r in results}
    for gone in sorted((known_monitor_sources or set()) - current):
        results.append(SourceResult(gone, "monitor", removed=True, meta={"note": "alert no longer in Shodan Monitor"}))
    return results


def read_tracked_list(path: Path, settings: Settings) -> SourceResult:
    sid = "list:tracked"
    if not path.is_file():
        return SourceResult(sid, "list", ok=False, error=f"list file not found: {path}")
    res = SourceResult(sid, "list")
    bad = []
    labels = {}
    with path.open(newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            raw = (row.get("ip") or "").strip()
            if not raw or raw.startswith("#"):
                continue
            try:
                items = normalize_entry(raw, settings.cidr_expand_max)
            except ValueError:
                bad.append(raw)
                continue
            res.items.update(items)
            for it in items:
                labels[it] = (row.get("label") or "").strip()
    res.meta["labels"] = labels
    if bad:
        res.meta["invalid"] = bad
    return res


def read_saved_query_rows(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    with path.open(newline="", encoding="utf-8-sig") as fh:
        rows = []
        for row in csv.DictReader(fh):
            name = (row.get("name") or "").strip()
            query = (row.get("query") or "").strip()
            enabled = (row.get("enabled") or "yes").strip().lower() not in ("no", "false", "0", "")
            if name and query and not name.startswith("#") and enabled:
                try:
                    pages = int((row.get("max_pages") or "1").strip())
                except ValueError:
                    pages = 1
                rows.append({"name": name, "query": query, "max_pages": max(1, pages)})
        return rows


def run_domain_lookup(client, sid: str, domain: str, max_pages: int, cap: int) -> SourceResult:
    """Shodan DNS: every subdomain's A/AAAA record becomes a tracked IP."""
    res = SourceResult(sid, "query", meta={"query": f"domain:{domain}", "credits": 0})
    try:
        hostnames = {}
        for page in range(1, min(max_pages, cap) + 1):
            body = client.dns_domain(domain, page)
            res.meta["credits"] += 1
            for rec in body.get("data") or []:
                if rec.get("type") in ("A", "AAAA") and rec.get("value"):
                    res.items.add(rec["value"])
                    sub = rec.get("subdomain") or ""
                    hostnames[rec["value"]] = f"{sub}.{domain}" if sub else domain
            if not body.get("more"):
                break
        res.meta["truncated"] = bool(body.get("more"))
        res.meta["total"] = len(res.items)
        res.meta["pages"] = res.meta["credits"]
        res.meta["hostnames"] = hostnames
        return res
    except Exception as exc:  # noqa: BLE001
        return SourceResult(sid, "query", ok=False, error=str(exc), meta={"query": f"domain:{domain}"})


def run_saved_query(client, name: str, query: str, max_pages: int, cap: int) -> SourceResult:
    sid = f"query:{name}"
    if query.lower().startswith("domain:"):
        return run_domain_lookup(client, sid, query.split(":", 1)[1].strip(), max_pages, cap)
    try:
        total = client.count(query)  # free
        pages = min(max_pages, cap, math.ceil(total / 100)) if total else 0
        res = SourceResult(sid, "query", meta={"query": query, "total": total, "pages": pages, "credits": pages})
        for page in range(1, pages + 1):
            body = client.search(query, page)
            for m in body.get("matches") or []:
                ip = m.get("ip_str")
                if ip:
                    res.items.add(ip)
        res.meta["truncated"] = total > pages * 100
        return res
    except Exception as exc:  # noqa: BLE001
        return SourceResult(sid, "query", ok=False, error=str(exc), meta={"query": query})


def read_saved_queries(client, path: Path, settings: Settings) -> list[SourceResult]:
    return [
        run_saved_query(client, r["name"], r["query"], r["max_pages"], settings.query_max_pages_cap)
        for r in read_saved_query_rows(path)
    ]
