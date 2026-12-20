"""A fake Shodan client for tests. Mutate its attributes between runs."""

from harness.shodan_client import NotFound, ShodanError


class FakeShodan:
    def __init__(self):
        self.alert_list = []          # list of {"id","name","filters":{"ip":[...]}}
        self.hosts = {}               # ip -> host json
        self.query_results = {}       # query -> list of ips
        self.fail_alerts = False
        self.fail_hosts = set()
        self.calls = []

    def api_info(self):
        self.calls.append(("api_info",))
        return {"plan": "test", "query_credits": 100, "scan_credits": 0, "monitored_ips": 10}

    def alerts(self):
        self.calls.append(("alerts",))
        if self.fail_alerts:
            raise ShodanError("boom")
        return self.alert_list

    def host(self, ip):
        self.calls.append(("host", ip))
        if ip in self.fail_hosts:
            raise ShodanError("timeout")
        if ip not in self.hosts:
            raise NotFound(ip)
        return self.hosts[ip]

    def count(self, query):
        self.calls.append(("count", query))
        return len(self.query_results.get(query, []))

    dns = {}  # domain -> list of pages, each {"data": [...], "more": bool}

    def dns_domain(self, domain, page=1):
        self.calls.append(("dns", domain, page))
        return self.dns[domain][page - 1]

    def search(self, query, page=1):
        self.calls.append(("search", query, page))
        ips = self.query_results.get(query, [])
        return {"matches": [{"ip_str": ip} for ip in ips[(page - 1) * 100: page * 100]]}


def host_json(ports, vulns=(), last_update="2026-12-15T10:00:00.000000", cert=None):
    data = []
    for p in ports:
        b = {"port": p, "transport": "tcp", "product": f"svc{p}", "_shodan": {"module": "http"}}
        if cert and p == 443:
            b["ssl"] = {"cert": {"fingerprint": {"sha256": cert}}}
        data.append(b)
    return {"ports": list(ports), "vulns": list(vulns), "data": data, "last_update": last_update,
            "org": "Example Org", "hostnames": ["h.example.com"]}
