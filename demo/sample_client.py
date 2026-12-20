"""A stand-in for the Shodan client that answers from memory. No network calls.

The scenario in scenario.py changes its attributes between runs.
"""

from __future__ import annotations

from harness.shodan_client import NotFound


class SampleClient:
    def __init__(self) -> None:
        self.alert_list: list[dict] = []      # {"id", "name", "filters": {"ip": [...]}}
        self.hosts: dict[str, dict] = {}      # ip -> host record
        self.query_results: dict[str, list[str]] = {}

    def api_info(self) -> dict:
        return {"plan": "sample", "query_credits": 100, "scan_credits": 0, "monitored_ips": 16}

    def alerts(self) -> list[dict]:
        return self.alert_list

    def host(self, ip: str) -> dict:
        if ip not in self.hosts:
            raise NotFound(ip)
        return self.hosts[ip]

    def count(self, query: str) -> int:
        return len(self.query_results.get(query, []))

    def search(self, query: str, page: int = 1) -> dict:
        ips = self.query_results.get(query, [])
        return {"matches": [{"ip_str": ip} for ip in ips[(page - 1) * 100: page * 100]]}

    def dns_domain(self, domain: str, page: int = 1) -> dict:
        return {"data": [], "more": False}


def host(ports, hostname="", vulns=(), cert="", updated="2026-12-13T10:00:00.000000") -> dict:
    data = []
    for p in ports:
        banner = {"port": p, "transport": "tcp", "_shodan": {"module": "sample"}}
        if cert and p in (443, 8443):
            banner["ssl"] = {"cert": {"fingerprint": {"sha256": cert}}}
        data.append(banner)
    return {"ports": list(ports), "vulns": list(vulns), "data": data, "last_update": updated,
            "org": "Example Org", "hostnames": [hostname] if hostname else []}
