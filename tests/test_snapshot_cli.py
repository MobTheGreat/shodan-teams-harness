import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from harness import digest as D
from harness.cli import main
from harness.config import Settings
from harness.snapshot import run_snapshot
from harness.store import Store

from .fakes import FakeShodan, host_json

T0 = datetime(2026, 12, 1, 6, 0, tzinfo=timezone.utc)


def setup(tmp_path: Path):
    s = Settings(data_dir=tmp_path / "data", lists_dir=tmp_path / "lists", details_rotate=0)
    s.lists_dir.mkdir(parents=True)
    s.tracked_list_path.write_text("ip,label,reason,added_by,added_on\n198.51.100.9,ours,,,\n", encoding="utf-8")
    s.saved_queries_path.write_text("name,query,max_pages,enabled\n", encoding="utf-8")
    fake = FakeShodan()
    fake.alert_list = [{"id": "a1", "name": "Edge", "filters": {"ip": ["192.0.2.1", "192.0.2.2"]}}]
    fake.hosts = {"192.0.2.1": host_json([443], last_update="2026-11-30T00:00:00"),
                  "192.0.2.2": host_json([22], last_update="2026-11-30T00:00:00"),
                  "198.51.100.9": host_json([80], last_update="2026-11-30T00:00:00")}
    return s, fake, Store(s.db_path)


def test_full_cycle_new_gone_returned_with_reasons(tmp_path):
    s, fake, store = setup(tmp_path)
    r1 = run_snapshot(fake, store, s, now=T0)
    assert r1.counts() == {"NEW": 3} and r1.host_lookups == 3

    # 192.0.2.2 leaves the alert while Shodan still sees it; 192.0.2.1 opens a port.
    fake.alert_list[0]["filters"]["ip"] = ["192.0.2.1"]
    fake.hosts["192.0.2.1"] = host_json([443, 3389], ["CVE-9999-1"], last_update="2026-12-01T12:00:00")
    s.details_rotate = 10
    r2 = run_snapshot(fake, store, s, now=T0 + timedelta(days=1))
    c = r2.counts()
    assert c["GONE"] == 1 and c["PORT_OPENED"] == 1 and c["NEW_CVE"] == 1
    gone = [e for e in r2.events if e.type == "GONE"][0]
    assert gone.item == "192.0.2.2" and gone.detail["reason"] == "still_in_shodan"

    fake.alert_list[0]["filters"]["ip"] = ["192.0.2.1", "192.0.2.2"]
    r3 = run_snapshot(fake, store, s, now=T0 + timedelta(days=3))
    assert r3.counts().get("RETURNED") == 1

    eps = store.episodes_for_item("192.0.2.2")
    assert [(e["start"], e["end"], e["end_reason"]) for e in eps] == [
        ("2026-12-01T06:00:00Z", "2026-12-01T06:00:00Z", "still_in_shodan"),
        ("2026-12-04T06:00:00Z", None, None),
    ]
    store.close()


def test_failed_source_leaves_history_alone(tmp_path):
    s, fake, store = setup(tmp_path)
    run_snapshot(fake, store, s, now=T0, details="none")
    fake.fail_alerts = True
    rep = run_snapshot(fake, store, s, now=T0 + timedelta(days=2), details="none")
    assert rep.counts() == {}
    assert any("not read this run" in w for w in rep.warnings)
    assert {p.state for p in store.load_presence("monitor:Edge").values()} == {"present"}
    store.close()


def test_dry_run_saves_nothing(tmp_path):
    s, fake, store = setup(tmp_path)
    rep = run_snapshot(fake, store, s, now=T0, dry_run=True, details="none")
    assert rep.counts() == {"NEW": 3}
    assert store.last_runs() == [] and store.load_presence("monitor:Edge") == {}
    store.close()


def test_notfound_host_gives_not_in_shodan_reason(tmp_path):
    s, fake, store = setup(tmp_path)
    run_snapshot(fake, store, s, now=T0)
    del fake.hosts["192.0.2.2"]
    fake.alert_list[0]["filters"]["ip"] = ["192.0.2.1"]
    rep = run_snapshot(fake, store, s, now=T0 + timedelta(days=1))
    gone = [e for e in rep.events if e.type == "GONE"][0]
    assert gone.detail["reason"] == "not_in_shodan"
    store.close()


def test_shodan_visibility_flips(tmp_path):
    s, fake, store = setup(tmp_path)
    s.details_rotate = 10
    run_snapshot(fake, store, s, now=T0)
    lost = fake.hosts.pop("198.51.100.9")
    r2 = run_snapshot(fake, store, s, now=T0 + timedelta(hours=6))
    assert [(e.type, e.item) for e in r2.events] == [("SHODAN_LOST", "198.51.100.9")]
    fake.hosts["198.51.100.9"] = lost
    r3 = run_snapshot(fake, store, s, now=T0 + timedelta(hours=12))
    assert [(e.type, e.item, e.detail["ports"]) for e in r3.events] == [("SHODAN_SEEN", "198.51.100.9", [80])]
    text = D.to_text(D.build(store.events_since(T0 + timedelta(hours=1)), T0, T0 + timedelta(hours=12)))
    assert "Shodan lost its data" in text and "Shodan sees it again" in text
    store.close()


def test_host_errors_stop_after_five(tmp_path):
    s, fake, store = setup(tmp_path)
    fake.alert_list[0]["filters"]["ip"] = [f"10.0.0.{i}" for i in range(1, 9)]
    fake.fail_hosts = {f"10.0.0.{i}" for i in range(1, 9)}
    rep = run_snapshot(fake, store, s, now=T0)
    assert rep.host_errors == 5
    assert any("stopped" in w for w in rep.warnings)
    store.close()


def test_digest_text_and_card(tmp_path):
    s, fake, store = setup(tmp_path)
    run_snapshot(fake, store, s, now=T0, details="none")
    d = D.build(store.events_since(T0 - timedelta(hours=1)), T0 - timedelta(hours=1), T0)
    text = D.to_text(d)
    assert "Baseline (first read of a new source): 3" in text and "192.0.2.1 (Edge)" in text
    card = D.to_adaptive_card(d)
    assert card["type"] == "AdaptiveCard" and card["version"] == "1.5"
    json.dumps(card)
    store.close()


def test_cli_end_to_end(tmp_path, capsys):
    s, fake, store = setup(tmp_path)
    store.close()
    assert main(["snapshot", "--show"], client_factory=lambda: fake, settings=s) == 0
    out = capsys.readouterr().out
    assert "monitor:Edge: 2 item(s) ok" in out and "NEW=3" in out
    assert main(["status"], client_factory=lambda: fake, settings=s) == 0
    assert main(["history", "192.0.2.1"], client_factory=lambda: fake, settings=s) == 0
    assert "monitor:Edge" in capsys.readouterr().out
    card = tmp_path / "card.json"
    assert main(["changes", "--days", "36500", "--card", str(card)], client_factory=lambda: fake, settings=s) == 0
    assert json.loads(card.read_text())["type"] == "AdaptiveCard"
    assert main(["host", "198.51.100.9"], client_factory=lambda: fake, settings=s) == 0
    assert main(["flappers"], client_factory=lambda: fake, settings=s) == 0
    assert main(["doctor"], client_factory=lambda: fake, settings=s) == 0
