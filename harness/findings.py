"""Turn stored change events into findings: one row per IP that changed.

A finding is what the team works from. It carries a severity, what changed,
what is open now, a passive next step and the owner on record.

Severity rule: High when a new CVE is listed or a risky port opened,
otherwise Medium. An optional review (see docs/review_prompt.md) can then
set the final severity and the next step. The rule value is kept beside it.
"""

from __future__ import annotations

import csv
import ipaddress
import json
from datetime import datetime
from pathlib import Path

from . import digest as D
from . import exposure as X

LABELS = {
    "NEW": "New address", "RETURNED": "Came back", "FLAPPING": "Keeps coming back",
    "PORT_OPENED": "Port opened", "NEW_CVE": "New CVEs listed", "CERT_CHANGED": "Certificate changed",
    "SHODAN_SEEN": "Shodan sees it again",
}
RANK = {"High": 0, "Medium": 1, "Low": 2}


def read_owner_map(path: Path) -> list[tuple[ipaddress.IPv4Network, str]]:
    """lists/owner_map.csv: cidr,owner. Text only. Nothing here is ever used to contact anyone."""
    if not path.is_file():
        return []
    out = []
    with path.open(newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            try:
                out.append((ipaddress.ip_network((row.get("cidr") or "").strip(), strict=False),
                            (row.get("owner") or "").strip()))
            except ValueError:
                continue
    return sorted(out, key=lambda r: r[0].prefixlen, reverse=True)   # most specific first


def owner_for(ip: str, owner_map) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    for net, owner in owner_map:
        if addr.version == net.version and addr in net:
            return owner
    return ""


def rule_severity(events: list[dict]) -> str:
    for e in events:
        if e["type"] == "NEW_CVE":
            return "High"
        if e["type"] == "PORT_OPENED" and str(e["detail"].get("port")) in X.RISKY_PORTS:
            return "High"
    return "Medium"


def _describe(e: dict) -> str:
    t, d = e["type"], e["detail"]
    label = LABELS.get(t, t)
    if t == "PORT_OPENED":
        port = str(d.get("port"))
        name = X.SERVICES.get(port, ("", ""))[0]
        return f"{label}: {port}{' ' + name if name else ''}"
    if t == "NEW_CVE":
        return f"{label}: {len(d.get('cves') or [])}"
    if t == "RETURNED":
        return f"{label} after {d.get('away_hours')} h"
    return label


def build_findings(store, since: datetime, until: datetime, owner_map=(), reviews: dict | None = None) -> list[dict]:
    """One finding per IP with alert-worthy changes in the window, most severe first."""
    events = D.alert_worthy(D.rows_to_events(store.events_since(since, until)))
    by_ip: dict[str, list[dict]] = {}
    for e in events:
        if e["item"] != "*" and not e["item"].startswith("cidr:"):
            by_ip.setdefault(e["item"], []).append(e)
    findings = []
    for ip, evs in by_ip.items():
        rec = store.get_host(ip) or {}
        fp = rec.get("fp") or {}
        ports = [str(p) for p in fp.get("ports") or []]
        all_ports, risky, other = X.chips(ports)
        cat = X.category(ports) if ports else "Other"
        sev = rule_severity(evs)
        review = (reviews or {}).get(ip) or {}
        final = {"high": "High", "medium": "Medium", "low": "Low"}.get(str(review.get("risk", "")).lower(), sev)
        named = [e["source_id"] for e in evs if e["source_id"] != "host"]
        findings.append({
            "ip": ip,
            "hostname": (fp.get("hostnames") or [""])[0],
            "where": (named[0].split(":", 1)[1] if named else "Host change"),
            "severity": final,
            "rule_severity": sev,
            "reviewed": bool(review),
            "status": "New",
            "issue": "; ".join(dict.fromkeys(_describe(e) for e in evs)),
            "types": sorted({e["type"] for e in evs}),
            "ports": all_ports, "risky_ports": risky, "other_ports": other,
            "exposure": cat,
            "cves": len(fp.get("vulns") or []),
            "next": review.get("next") or X.NEXT_STEP[cat],
            "owner": owner_for(ip, owner_map),
            "last_change": max(e["ts"] for e in evs),
            "events": len(evs),
        })
    findings.sort(key=lambda f: (RANK[f["severity"]], f["ip"]))
    for n, f in enumerate(findings, 1):
        f["id"] = n
    return findings


def load_reviews(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
