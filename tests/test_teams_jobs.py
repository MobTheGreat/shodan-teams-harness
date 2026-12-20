import json
from datetime import timedelta

import pytest

from harness import digest as D
from harness import teams
from harness.cli import main
from harness.jobs import digest_job, snapshot_job
from harness.snapshot import run_snapshot

from .fakes import host_json
from .test_snapshot_cli import T0, setup


# -- teams payload ---------------------------------------------------------
def test_payload_shape_and_review_input():
    d = teams.sample_digest()
    p = teams.build_payload(d, "digest")
    att = p["attachments"][0]
    assert att["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert att["content"]["type"] == "AdaptiveCard"
    assert p["harness"]["review_requested"] is True
    ri = json.loads(p["harness"]["review_input"])
    assert {c["change"] for c in ri["changes"]} >= {"NEW", "PORT_OPENED", "FLAPPING", "GONE"}
    json.dumps(p)


def test_review_input_excludes_baseline_and_adds_host_context(tmp_path):
    s, fake, store = setup(tmp_path)
    run_snapshot(fake, store, s, now=T0)  # baseline
    fake.alert_list[0]["filters"]["ip"] = ["192.0.2.1", "192.0.2.2", "192.0.2.5"]
    fake.hosts["192.0.2.5"] = host_json([3389], ["CVE-X"])
    run_snapshot(fake, store, s, now=T0 + timedelta(hours=3))
    d = D.build(store.events_since(T0 - timedelta(hours=1)), T0, T0 + timedelta(hours=3))
    assert d["sections"]["BASELINE"]["count"] == 3
    ri = teams.review_input(d, store)
    assert [c["item"] for c in ri["changes"]] == ["192.0.2.5"]
    assert ri["changes"][0]["shodan"]["ports"] == [3389]
    assert ri["changes"][0]["shodan"]["cves"] == ["CVE-X"]
    store.close()


def test_empty_digest_requests_no_review():
    from datetime import datetime, timezone
    now = datetime(2026, 12, 16, tzinfo=timezone.utc)
    p = teams.build_payload(D.build([], now, now), "digest")
    assert p["harness"]["review_requested"] is False


class _R:
    def __init__(self, code):
        self.status_code = code


class _S:
    def __init__(self, codes):
        self.codes = list(codes)
        self.n = 0

    def post(self, url, json=None, timeout=None):
        self.n += 1
        return _R(self.codes.pop(0))


def test_post_retries_and_hides_url():
    s = _S([503, 202])
    assert teams.post({}, url="https://hooks.example.com/sig=abc", session=s, sleep=lambda x: None) == 202
    s = _S([400])
    with pytest.raises(RuntimeError) as ei:
        teams.post({}, url="https://hooks.example.com/sig=abc", session=s, sleep=lambda x: None)
    assert "sig=abc" not in str(ei.value) and s.n == 1


def test_post_requires_url(monkeypatch):
    monkeypatch.delenv("TEAMS_WEBHOOK_URL", raising=False)
    with pytest.raises(RuntimeError):
        teams.post({})


# -- jobs ------------------------------------------------------------------
def test_snapshot_job_posts_only_when_alert_worthy(tmp_path):
    s, fake, store = setup(tmp_path)
    store.close()
    sent = []
    r1 = snapshot_job(fake, s, poster=sent.append)       # first run: baseline only
    assert r1["counts"]["NEW"] == 3 and r1["posted"] is False and sent == []
    r2 = snapshot_job(fake, s, poster=sent.append)       # no change
    assert r2["posted"] is False
    fake.alert_list[0]["filters"]["ip"].append("192.0.2.7")
    r3 = snapshot_job(fake, s, poster=sent.append)
    assert r3["posted"] is True and len(sent) == 1
    assert sent[0]["harness"]["kind"] == "alert"
    assert "192.0.2.7" in sent[0]["harness"]["review_input"]


def test_digest_job_posts_even_when_quiet(tmp_path):
    s, fake, store = setup(tmp_path)
    store.close()
    sent = []
    r = digest_job(s, poster=sent.append)
    assert r["posted"] and sent[0]["harness"]["review_requested"] is False
    r = digest_job(s, poster=sent.append, always_post=False)
    assert not r["posted"]


# -- CLI post --------------------------------------------------------------
def test_cli_post_test_and_print(tmp_path, capsys):
    s, fake, store = setup(tmp_path)
    store.close()
    sent = []
    assert main(["post", "--test"], settings=s, poster=lambda p: sent.append(p) or 202) == 0
    assert "TEST" in sent[0]["attachments"][0]["content"]["body"][0]["text"]
    assert main(["post", "--print", "--days", "1"], settings=s) == 0
    assert '"attachments"' in capsys.readouterr().out
