from datetime import datetime, timedelta, timezone

from harness.engine import (FLAPPING, GONE, GONE_EV, MISSING, NEW, PRESENT, RETURNED, SOURCE_DROP,
                            SOURCE_REMOVED, Policy, reconcile)

T0 = datetime(2026, 12, 1, 6, 0, tzinfo=timezone.utc)
POL = Policy(grace_hours=22, flap_returns=2, flap_window_days=30)


def types(evs):
    return [(e.type, e.item) for e in evs]


def run(prev, observed, t, **kw):
    return reconcile("monitor:A", prev, set(observed), t, POL, **kw)


def test_first_run_all_new():
    st, evs = run({}, ["192.0.2.1", "192.0.2.2"], T0)
    assert types(evs) == [(NEW, "192.0.2.1"), (NEW, "192.0.2.2")]
    assert st["192.0.2.1"].state == PRESENT


def test_short_absence_is_a_blip_not_gone():
    st, _ = run({}, ["192.0.2.1"], T0)
    st, evs = run(st, [], T0 + timedelta(hours=6))
    assert evs == [] and st["192.0.2.1"].state == MISSING
    st, evs = run(st, ["192.0.2.1"], T0 + timedelta(hours=12))
    assert evs == [] and st["192.0.2.1"].state == PRESENT and st["192.0.2.1"].misses == 0


def test_gone_after_grace_on_daily_cadence():
    st, _ = run({}, ["192.0.2.1"], T0)
    st, evs = run(st, [], T0 + timedelta(days=1))
    assert types(evs) == [(GONE_EV, "192.0.2.1")]
    assert st["192.0.2.1"].state == GONE
    assert evs[0].detail["last_seen"] == "2026-12-01T06:00:00Z"


def test_gone_after_grace_on_six_hour_cadence():
    st, _ = run({}, ["192.0.2.1"], T0)
    for h in (6, 12, 18):
        st, evs = run(st, [], T0 + timedelta(hours=h))
        assert evs == []
    st, evs = run(st, [], T0 + timedelta(hours=24))
    assert types(evs) == [(GONE_EV, "192.0.2.1")]
    st, evs = run(st, [], T0 + timedelta(hours=30))
    assert evs == []  # stays gone, no repeat event


def test_returned_and_flapping():
    st, _ = run({}, ["192.0.2.1"], T0)
    st, _ = run(st, [], T0 + timedelta(days=1))
    st, evs = run(st, ["192.0.2.1"], T0 + timedelta(days=3))
    assert types(evs) == [(RETURNED, "192.0.2.1")]
    assert evs[0].detail["away_hours"] == 72.0
    st, _ = run(st, [], T0 + timedelta(days=4))
    st, evs = run(st, ["192.0.2.1"], T0 + timedelta(days=5))
    assert types(evs) == [(RETURNED, "192.0.2.1"), (FLAPPING, "192.0.2.1")]
    assert st["192.0.2.1"].returns == 2


def test_old_returns_fall_out_of_flap_window():
    st, _ = run({}, ["192.0.2.1"], T0)
    st, _ = run(st, [], T0 + timedelta(days=1))
    st, _ = run(st, ["192.0.2.1"], T0 + timedelta(days=2))
    st, _ = run(st, [], T0 + timedelta(days=50))
    st, evs = run(st, ["192.0.2.1"], T0 + timedelta(days=51))
    assert types(evs) == [(RETURNED, "192.0.2.1")]


def test_sudden_drop_guard_marks_nothing():
    ips = [f"10.0.0.{i}" for i in range(10)]
    st, _ = run({}, ips, T0)
    st, evs = run(st, ips[:2], T0 + timedelta(days=1))
    assert [e.type for e in evs] == [SOURCE_DROP]
    assert all(p.state == PRESENT for p in st.values())


def test_force_overrides_drop_guard():
    ips = [f"10.0.0.{i}" for i in range(10)]
    st, _ = run({}, ips, T0)
    st, evs = run(st, ips[:2], T0 + timedelta(days=1), force=True)
    assert sum(e.type == GONE_EV for e in evs) == 8


def test_removed_source_marks_all_gone():
    st, _ = run({}, ["192.0.2.1", "192.0.2.2"], T0)
    st, evs = run(st, [], T0 + timedelta(hours=1), removed=True)
    assert evs[0].type == SOURCE_REMOVED
    assert {(e.type, e.detail.get("reason")) for e in evs[1:]} == {(GONE_EV, "source_removed")}
    assert all(p.state == GONE for p in st.values())


def test_prev_state_not_mutated():
    st, _ = run({}, ["192.0.2.1"], T0)
    snapshot_state = st["192.0.2.1"].state
    run(st, [], T0 + timedelta(days=1))
    assert st["192.0.2.1"].state == snapshot_state
