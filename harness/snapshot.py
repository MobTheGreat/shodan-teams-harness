"""One snapshot run: read sources, reconcile history, fetch host details,
explain drops, write everything in a single transaction."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

from . import hosts as H
from .config import Settings
from .engine import GONE_EV, NEW, RETURNED, Event, Policy, reconcile, utcnow
from .shodan_client import NotFound
from .sources import SourceResult, is_cidr_item, read_monitor, read_saved_queries, read_tracked_list
from .store import Store

ALL_SOURCES = ("monitor", "list", "queries")
MAX_CONSECUTIVE_HOST_ERRORS = 5


@dataclass
class SnapshotReport:
    run_id: int | None
    started: datetime
    sources: list[SourceResult] = field(default_factory=list)
    events: list[Event] = field(default_factory=list)
    host_lookups: int = 0
    host_errors: int = 0
    credits: int = 0
    warnings: list[str] = field(default_factory=list)
    dry_run: bool = False

    def counts(self) -> dict[str, int]:
        return dict(Counter(e.type for e in self.events))


def policy_from(settings: Settings) -> Policy:
    return Policy(
        grace_hours=settings.grace_hours,
        flap_returns=settings.flap_returns,
        flap_window_days=settings.flap_window_days,
        source_drop_ratio=settings.source_drop_ratio,
    )


def collect_sources(client, store: Store, settings: Settings, which=ALL_SOURCES) -> list[SourceResult]:
    results: list[SourceResult] = []
    if "monitor" in which:
        results += read_monitor(client, settings, store.known_sources("monitor:"))
    if "list" in which:
        results.append(read_tracked_list(settings.tracked_list_path, settings))
    if "queries" in which:
        results += read_saved_queries(client, settings.saved_queries_path, settings)
    return results


def run_snapshot(
    client,
    store: Store,
    settings: Settings,
    now: datetime | None = None,
    which=ALL_SOURCES,
    details: str = "changed",  # changed | all | none
    dry_run: bool = False,
    force: bool = False,
) -> SnapshotReport:
    now = now or utcnow()
    run_id = None if dry_run else store.begin_run(now)
    report = SnapshotReport(run_id, now, dry_run=dry_run)
    policy = policy_from(settings)

    try:
        report.sources = collect_sources(client, store, settings, which)
        new_states = {}
        for res in report.sources:
            report.credits += int(res.meta.get("credits") or 0)
            if not res.ok:
                report.warnings.append(f"{res.source_id}: not read this run ({res.error}); its history was left as is")
                continue
            if res.meta.get("invalid"):
                report.warnings.append(f"{res.source_id}: skipped invalid entries {res.meta['invalid'][:5]}")
            if res.meta.get("truncated"):
                report.warnings.append(
                    f"{res.source_id}: {res.meta['total']} results but only {res.meta['pages']} page(s) read (credit cap)"
                )
            prev = store.load_presence(res.source_id)
            state, evs = reconcile(res.source_id, prev, res.items, now, policy, removed=res.removed, force=force)
            if not prev:
                # First time this source is read: its NEW items are the baseline, not news.
                for e in evs:
                    if e.type == NEW:
                        e.detail["baseline"] = True
            new_states[res.source_id] = state
            report.events += evs

        # Host details.
        changed_ips = {e.item for e in report.events
                       if e.type in (NEW, RETURNED, GONE_EV) and not is_cidr_item(e.item) and e.item != "*"}
        active = store.active_ips() | {i for res in report.sources if res.ok for i in res.items if not is_cidr_item(i)}
        if details == "all":
            to_fetch = sorted(active | changed_ips)
        elif details == "changed":
            rotate = store.oldest_fetched(active - changed_ips, settings.details_rotate)
            to_fetch = sorted(changed_ips) + rotate
        else:
            to_fetch = []

        host_events: list[Event] = []
        records: dict[str, dict] = {}
        consecutive = 0
        for ip in to_fetch:
            if consecutive >= MAX_CONSECUTIVE_HOST_ERRORS:
                report.warnings.append(
                    f"host lookups stopped after {consecutive} errors in a row; {len(to_fetch) - report.host_lookups} skipped"
                )
                break
            old = store.get_host(ip)
            report.host_lookups += 1
            try:
                fp = H.fingerprint(client.host(ip))
                rec = {"status": "ok", "fp": fp}
                consecutive = 0
                if old and old.get("status") == "ok" and old.get("fp"):
                    for typ, detail in H.diff_fingerprints(old["fp"], fp):
                        host_events.append(Event(typ, "host", ip, detail))
            except NotFound:
                rec = {"status": "notfound", "fp": None}
                consecutive = 0
            except Exception as exc:  # noqa: BLE001
                rec = {"status": "error", "fp": old.get("fp") if old else None, "error": str(exc)}
                report.host_errors += 1
                consecutive += 1
            # Shodan visibility flips (has data <-> no data), independent of list membership.
            old_status = old.get("status") if old else None
            if old_status == "ok" and rec["status"] == "notfound":
                host_events.append(Event(H.SHODAN_LOST, "host", ip, {
                    "last_update": (old.get("fp") or {}).get("last_update")}))
            elif old_status == "notfound" and rec["status"] == "ok":
                host_events.append(Event(H.SHODAN_SEEN, "host", ip, {
                    "ports": (rec.get("fp") or {}).get("ports")}))
            records[ip] = rec

        # Explain drops.
        for ev in report.events:
            if ev.type != GONE_EV or ev.detail.get("reason"):
                continue
            if is_cidr_item(ev.item):
                reason = "range"
            else:
                reason = H.classify_drop(records.get(ev.item) or store.get_host(ev.item), now, settings.stale_days)
            ev.detail["reason"] = reason
            st = new_states.get(ev.source_id, {}).get(ev.item)
            if st:
                st.last_reason = reason
        report.events += host_events

        if dry_run:
            return report

        for res in report.sources:
            store.record_source_run(run_id, res)
        for sid, state in new_states.items():
            store.save_presence(sid, state)
        for ip, rec in records.items():
            if rec["status"] == "error" and rec.get("fp") is None and store.get_host(ip) is None:
                store.put_host(ip, "error", now, None, rec.get("error"))
            elif rec["status"] != "error":
                store.put_host(ip, rec["status"], now, rec["fp"])
        store.add_events(run_id, now, report.events)
        status = "ok" if all(r.ok for r in report.sources) else "partial"
        store.finish_run(run_id, utcnow(), status, {
            "counts": report.counts(), "host_lookups": report.host_lookups,
            "host_errors": report.host_errors, "credits": report.credits, "warnings": report.warnings,
        })
        store.commit()
        return report
    except BaseException:
        store.rollback()
        raise
