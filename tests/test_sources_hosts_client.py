from datetime import datetime, timezone
from pathlib import Path

import pytest

from harness import hosts as H
from harness.config import Settings
from harness.shodan_client import NotFound, PassiveOnlyViolation, ShodanClient, ShodanError, check_path
from harness.sources import normalize_entry, read_monitor, read_saved_queries, read_tracked_list, run_saved_query

from .fakes import FakeShodan, host_json


def settings(tmp_path: Path) -> Settings:
    return Settings(data_dir=tmp_path / "data", lists_dir=tmp_path / "lists")


# -- normalize -------------------------------------------------------------
def test_normalize_single_and_small_and_large():
    assert normalize_entry("203.0.113.4", 16) == ["203.0.113.4"]
    assert normalize_entry("203.0.113.4/32", 16) == ["203.0.113.4"]
    assert normalize_entry("198.51.100.0/30", 16) == ["198.51.100.0", "198.51.100.1", "198.51.100.2", "198.51.100.3"]
    assert normalize_entry("198.51.100.5/24", 16) == ["cidr:198.51.100.0/24"]
    with pytest.raises(ValueError):
        normalize_entry("not-an-ip", 16)


# -- monitor ---------------------------------------------------------------
def test_monitor_alerts_duplicates_and_removed(tmp_path):
    fake = FakeShodan()
    fake.alert_list = [
        {"id": "a1", "name": "Edge", "filters": {"ip": ["192.0.2.1", "bad", "198.51.100.0/24"]}},
        {"id": "a2", "name": "Dup", "filters": {"ip": ["192.0.2.2"]}},
        {"id": "a3", "name": "Dup", "filters": {"ip": ["192.0.2.3"]}},
    ]
    res = read_monitor(fake, settings(tmp_path), {"monitor:Old"})
    ids = [r.source_id for r in res]
    assert ids == ["monitor:Edge", "monitor:Dup [a2]", "monitor:Dup [a3]", "monitor:Old"]
    assert res[0].items == {"192.0.2.1", "cidr:198.51.100.0/24"}
    assert res[0].meta["invalid"] == ["bad"]
    assert res[3].removed


def test_monitor_failure_is_not_ok(tmp_path):
    fake = FakeShodan()
    fake.fail_alerts = True
    res = read_monitor(fake, settings(tmp_path))
    assert len(res) == 1 and not res[0].ok


# -- own list --------------------------------------------------------------
def test_tracked_list(tmp_path):
    s = settings(tmp_path)
    s.lists_dir.mkdir()
    s.tracked_list_path.write_text(
        "ip,label,reason,added_by,added_on\n192.0.2.1,VPN,x,me,\n# comment,,,,\n,,,,\nnope,,,,\n203.0.113.0/31,pair,,,\n",
        encoding="utf-8",
    )
    r = read_tracked_list(s.tracked_list_path, s)
    assert r.ok and r.items == {"192.0.2.1", "203.0.113.0", "203.0.113.1"}
    assert r.meta["invalid"] == ["nope"] and r.meta["labels"]["192.0.2.1"] == "VPN"


def test_tracked_list_missing_is_not_ok(tmp_path):
    s = settings(tmp_path)
    assert not read_tracked_list(s.tracked_list_path, s).ok


# -- saved queries ---------------------------------------------------------
def test_saved_query_counts_first_and_caps_pages():
    fake = FakeShodan()
    fake.query_results["org:X"] = [f"10.0.{i // 250}.{i % 250}" for i in range(350)]
    r = run_saved_query(fake, "X", "org:X", max_pages=10, cap=2)
    assert fake.calls[0] == ("count", "org:X")
    assert [c for c in fake.calls if c[0] == "search"] == [("search", "org:X", 1), ("search", "org:X", 2)]
    assert len(r.items) == 200 and r.meta["truncated"] and r.meta["credits"] == 2


def test_saved_query_zero_results_uses_no_credits():
    fake = FakeShodan()
    r = run_saved_query(fake, "none", "org:none", 3, 5)
    assert r.ok and r.meta["credits"] == 0 and not [c for c in fake.calls if c[0] == "search"]


def test_domain_lookup_collects_a_records_and_pages():
    fake = FakeShodan()
    fake.dns = {"example.com": [
        {"data": [{"subdomain": "www", "type": "A", "value": "203.0.113.5"},
                  {"subdomain": "mail", "type": "MX", "value": "mx.example.com"}], "more": True},
        {"data": [{"subdomain": "", "type": "AAAA", "value": "2001:db8::1"}], "more": False},
    ]}
    r = run_saved_query(fake, "Example DNS", "domain:example.com", max_pages=5, cap=5)
    assert r.ok and r.items == {"203.0.113.5", "2001:db8::1"}
    assert r.meta["credits"] == 2 and not r.meta["truncated"]
    assert r.meta["hostnames"]["203.0.113.5"] == "www.example.com"


def test_domain_lookup_respects_page_cap():
    fake = FakeShodan()
    fake.dns = {"example.com": [{"data": [], "more": True}] * 5}
    r = run_saved_query(fake, "x", "domain:example.com", max_pages=5, cap=2)
    assert r.meta["credits"] == 2 and r.meta["truncated"]


def test_dns_path_allowed():
    check_path("/dns/domain/example.com")
    with pytest.raises(PassiveOnlyViolation):
        check_path("/dns/resolve")


def test_saved_queries_csv_skips_disabled(tmp_path):
    s = settings(tmp_path)
    s.lists_dir.mkdir()
    s.saved_queries_path.write_text("name,query,max_pages,enabled\nA,org:A,1,yes\nB,org:B,1,no\n", encoding="utf-8")
    fake = FakeShodan()
    res = read_saved_queries(fake, s.saved_queries_path, s)
    assert [r.source_id for r in res] == ["query:A"]


# -- hosts -----------------------------------------------------------------
def test_fingerprint_and_diff():
    old = H.fingerprint(host_json([80, 443], ["CVE-1"], cert="aa"))
    new = H.fingerprint(host_json([443, 8443], ["CVE-1", "CVE-2"], cert="bb"))
    assert old["ports"] == [80, 443] and old["certs"] == ["aa"]
    d = dict((t, v) for t, v in H.diff_fingerprints(old, new))
    assert d[H.PORT_OPENED] == {"port": 8443}
    assert d[H.PORT_CLOSED] == {"port": 80}
    assert d[H.NEW_CVE] == {"cves": ["CVE-2"]}
    assert H.CERT_CHANGED in d


def test_fingerprint_banner_level_vuln_dict():
    h = host_json([443])
    h["vulns"] = []
    h["data"][0]["vulns"] = {"CVE-9": {}}
    assert H.fingerprint(h)["vulns"] == ["CVE-9"]


def test_classify_drop():
    now = datetime(2026, 12, 16, tzinfo=timezone.utc)
    fresh = {"status": "ok", "fp": {"last_update": "2026-12-14T00:00:00.000000"}}
    stale = {"status": "ok", "fp": {"last_update": "2026-10-01T00:00:00.000000"}}
    assert H.classify_drop(fresh, now, 30) == "still_in_shodan"
    assert H.classify_drop(stale, now, 30) == "shodan_stale"
    assert H.classify_drop({"status": "notfound"}, now, 30) == "not_in_shodan"
    assert H.classify_drop(None, now, 30) == "unknown"


# -- client ----------------------------------------------------------------
def test_scan_paths_refused():
    for bad in ("/shodan/scan", "/shodan/scan/internet", "/shodan/alert", "/dns/resolve", "/dns/reverse"):
        with pytest.raises(PassiveOnlyViolation):
            check_path(bad)
    check_path("/shodan/host/203.0.113.4")
    check_path("/shodan/host/2001:db8::1")


class _Resp:
    def __init__(self, code, body):
        self.status_code, self._body, self.text = code, body, str(body)

    def json(self):
        return self._body


class _Session:
    def __init__(self, responses):
        self.responses = list(responses)
        self.urls = []

    def get(self, url, params=None, timeout=None):
        self.urls.append((url, params))
        return self.responses.pop(0)


def _client(responses):
    return ShodanClient("SECRETKEY", session=_Session(responses), sleep=lambda s: None, clock=lambda: 0.0)


def test_client_retries_then_succeeds():
    c = _client([_Resp(503, {}), _Resp(200, {"total": 7})])
    assert c.count("x") == 7 and c.calls == 2


def test_client_404_is_notfound():
    with pytest.raises(NotFound):
        _client([_Resp(404, {"error": "No information available for that IP."})]).host("203.0.113.4")


def test_client_error_message_redacts_key():
    c = _client([_Resp(400, {"error": "bad request key=SECRETKEY"})])
    with pytest.raises(ShodanError) as ei:
        c.count("x")
    assert "SECRETKEY" not in str(ei.value)


def test_client_requires_key():
    with pytest.raises(ShodanError):
        ShodanClient("")
