"""Host fingerprints from Shodan /shodan/host/{ip}, diffs between them, and
the "why did it drop off" explanation."""

from __future__ import annotations

from datetime import datetime

from .engine import parse_ts

PORT_OPENED = "PORT_OPENED"
PORT_CLOSED = "PORT_CLOSED"
NEW_CVE = "NEW_CVE"
CVE_CLEARED = "CVE_CLEARED"
CERT_CHANGED = "CERT_CHANGED"
SHODAN_LOST = "SHODAN_LOST"   # Shodan had data for the IP, now has none
SHODAN_SEEN = "SHODAN_SEEN"   # Shodan had no data, now has some

REASONS = {
    "not_in_shodan": "Shodan has no current data for this IP",
    "shodan_stale": "Shodan hasn't rescanned it recently (data aged out)",
    "still_in_shodan": "Shodan still sees it; it left the list or no longer matches the query/alert",
    "source_removed": "The alert or source it came from was removed",
    "range": "Tracked as a range",
    "unknown": "Not checked",
}


def fingerprint(host: dict) -> dict:
    vulns = host.get("vulns") or []
    if isinstance(vulns, dict):
        vulns = list(vulns.keys())
    services = []
    certs = set()
    for b in host.get("data") or []:
        services.append({
            "port": b.get("port"),
            "transport": b.get("transport") or "tcp",
            "product": b.get("product"),
            "version": b.get("version"),
            "module": (b.get("_shodan") or {}).get("module"),
        })
        sha = (((b.get("ssl") or {}).get("cert") or {}).get("fingerprint") or {}).get("sha256")
        if sha:
            certs.add(sha)
        for cve in (b.get("vulns") or {}):
            if cve not in vulns:
                vulns.append(cve)
    ports = host.get("ports") or sorted({s["port"] for s in services if s["port"] is not None})
    return {
        "ports": sorted(int(p) for p in ports),
        "vulns": sorted(set(vulns)),
        "certs": sorted(certs),
        "services": sorted(services, key=lambda s: (s["port"] or 0, s["transport"])),
        "hostnames": sorted(host.get("hostnames") or []),
        "org": host.get("org"),
        "isp": host.get("isp"),
        "asn": host.get("asn"),
        "os": host.get("os"),
        "country": host.get("country_code") or (host.get("location") or {}).get("country_code"),
        "last_update": host.get("last_update"),
    }


def diff_fingerprints(old: dict, new: dict) -> list[tuple[str, dict]]:
    out: list[tuple[str, dict]] = []
    op, np_ = set(old.get("ports") or []), set(new.get("ports") or [])
    for p in sorted(np_ - op):
        out.append((PORT_OPENED, {"port": p}))
    for p in sorted(op - np_):
        out.append((PORT_CLOSED, {"port": p}))
    ov, nv = set(old.get("vulns") or []), set(new.get("vulns") or [])
    if nv - ov:
        out.append((NEW_CVE, {"cves": sorted(nv - ov)}))
    if ov - nv:
        out.append((CVE_CLEARED, {"cves": sorted(ov - nv)}))
    oc, nc = set(old.get("certs") or []), set(new.get("certs") or [])
    if oc and nc and oc != nc:
        out.append((CERT_CHANGED, {"old": sorted(oc), "new": sorted(nc)}))
    return out


def classify_drop(record: dict | None, now: datetime, stale_days: int) -> str:
    """record: {"status": ok|notfound|error, "fp": {...}} or None."""
    if not record or record.get("status") == "error":
        return "unknown"
    if record.get("status") == "notfound":
        return "not_in_shodan"
    last = parse_ts((record.get("fp") or {}).get("last_update"))
    if last is None:
        return "unknown"
    if (now - last).days >= stale_days:
        return "shodan_stale"
    return "still_in_shodan"
