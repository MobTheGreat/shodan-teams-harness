import json
from datetime import datetime, timedelta, timezone

from demo.sample_client import SampleClient, host
from harness import cards
from harness import findings as F
from harness.config import Settings
from harness.snapshot import run_snapshot
from harness.store import Store

T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)


def world(tmp_path):
    lists = tmp_path / "lists"
    lists.mkdir()
    (lists / "tracked_ips.csv").write_text("ip,label,reason,added_by,added_on\n192.0.2.9,sample,,,\n", encoding="utf-8")
    (lists / "owner_map.csv").write_text("cidr,owner\n192.0.2.0/24,Sample team\n192.0.2.9/32,Closer team\n", encoding="utf-8")
    s = Settings(data_dir=tmp_path / "data", lists_dir=lists)
    c = SampleClient()
    c.hosts["192.0.2.9"] = host([443], "a.example.com", cert="x1")
    return s, c, Store(s.db_path)


def test_risky_port_is_high_and_other_port_is_medium(tmp_path):
    s, c, store = world(tmp_path)
    run_snapshot(c, store, s, now=T0, details="all")
    c.hosts["192.0.2.9"] = host([22, 443], "a.example.com", cert="x1")
    run_snapshot(c, store, s, now=T0 + timedelta(hours=3), details="all")
    f = F.build_findings(store, T0 + timedelta(hours=1), T0 + timedelta(hours=4))
    assert [(x["ip"], x["severity"], x["exposure"]) for x in f] == [("192.0.2.9", "High", "Remote access")]
    assert f[0]["risky_ports"] == "22 SSH" and f[0]["other_ports"] == "443 HTTPS"

    c.hosts["192.0.2.9"] = host([22, 443, 8443], "a.example.com", cert="x1")
    run_snapshot(c, store, s, now=T0 + timedelta(hours=6), details="all")
    f = F.build_findings(store, T0 + timedelta(hours=5), T0 + timedelta(hours=7))
    assert f[0]["severity"] == "Medium" and f[0]["issue"] == "Port opened: 8443 HTTPS"
    store.close()


def test_review_sets_final_severity_and_keeps_the_rule_value(tmp_path):
    s, c, store = world(tmp_path)
    run_snapshot(c, store, s, now=T0, details="all")
    c.hosts["192.0.2.9"] = host([443], "a.example.com", cert="x2")
    run_snapshot(c, store, s, now=T0 + timedelta(hours=3), details="all")
    f = F.build_findings(store, T0 + timedelta(hours=1), T0 + timedelta(hours=4),
                         reviews={"192.0.2.9": {"risk": "low", "next": "Renewal. No action."}})
    assert f[0]["severity"] == "Low" and f[0]["rule_severity"] == "Medium" and f[0]["next"] == "Renewal. No action."
    store.close()


def test_owner_map_uses_the_most_specific_range(tmp_path):
    s, _, store = world(tmp_path)
    m = F.read_owner_map(s.lists_dir / "owner_map.csv")
    assert F.owner_for("192.0.2.9", m) == "Closer team"
    assert F.owner_for("192.0.2.10", m) == "Sample team"
    assert F.owner_for("203.0.113.1", m) == ""
    store.close()


def _finding(n, sev, **kw):
    base = {"id": n, "ip": f"203.0.113.{n}", "hostname": "", "where": "Sample", "severity": sev, "status": "New",
            "issue": "Port opened: 22 SSH", "types": ["PORT_OPENED"], "ports": "22 SSH", "risky_ports": "22 SSH",
            "other_ports": "", "exposure": "Remote access", "cves": 0, "next": "Check it.", "owner": ""}
    return {**base, **kw}


def test_alert_card_has_one_panel_per_ip_and_red_only_for_high():
    card = cards.alert_card([_finding(1, "High"), _finding(2, "Medium")], T0)
    panels = [b for b in card["body"] if b.get("showBorder")]
    assert [p["style"] for p in panels] == ["attention", "emphasis"]
    assert "2 IPs changed" in json.dumps(card)
    json.dumps(card)


def test_digest_card_shows_five_and_counts_the_rest():
    fs = [_finding(n, "High" if n < 3 else "Medium") for n in range(1, 9)]
    text = json.dumps(cards.digest_card(fs, fs[:2], T0))
    assert "2 high-severity findings need attention." in text
    assert "3 more in the tracker." in text
    assert "203.0.113.5" in text and "203.0.113.6" not in text


def test_empty_digest_card_says_nothing_is_waiting():
    text = json.dumps(cards.digest_card([], [], T0))
    assert "All clear" in text and "Nothing waiting on the team." in text
