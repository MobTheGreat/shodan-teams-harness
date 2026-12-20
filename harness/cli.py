"""Command line for the engine.

    python -m harness doctor
    python -m harness snapshot [--sources monitor,list,queries] [--details changed|all|none] [--dry-run] [--force]
    python -m harness status
    python -m harness changes [--days 7] [--card out.json]
    python -m harness history <ip-or-cidr:net>
    python -m harness host <ip> [--refresh]
    python -m harness flappers [--days 30]
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import timedelta
from pathlib import Path

from . import digest as D
from . import hosts as H
from .config import Settings, get_api_key
from .engine import utcnow
from .shodan_client import NotFound, ShodanClient, ShodanError
from .snapshot import ALL_SOURCES, run_snapshot
from .store import Store


def _client(args) -> ShodanClient:
    factory = getattr(args, "_client_factory", None)
    if factory:
        return factory()
    key = get_api_key()
    if not key:
        raise SystemExit("SHODAN_API_KEY is not set (environment variable or a local .env file).")
    return ShodanClient(key)


def _store(settings: Settings) -> Store:
    return Store(settings.db_path)


def cmd_doctor(args, settings: Settings) -> int:
    print(f"data dir : {settings.data_dir}")
    print(f"lists dir: {settings.lists_dir}")
    print(f"own list : {'found' if settings.tracked_list_path.is_file() else 'MISSING'} ({settings.tracked_list_path.name})")
    print(f"queries  : {'found' if settings.saved_queries_path.is_file() else 'MISSING'} ({settings.saved_queries_path.name})")
    client = _client(args)
    info = client.api_info()
    print(f"shodan   : plan={info.get('plan')} query_credits={info.get('query_credits')} "
          f"scan_credits={info.get('scan_credits')} monitored_ips={info.get('monitored_ips')}")
    alerts = client.alerts()
    print(f"monitor  : {len(alerts)} alert(s)")
    for a in alerts:
        ips = (a.get("filters") or {}).get("ip") or []
        print(f"   - {a.get('name')}: {len(ips)} entr{'y' if len(ips) == 1 else 'ies'}")
    return 0


def cmd_snapshot(args, settings: Settings) -> int:
    which = tuple(s.strip() for s in args.sources.split(",") if s.strip())
    bad = set(which) - set(ALL_SOURCES)
    if bad:
        raise SystemExit(f"unknown source(s): {', '.join(sorted(bad))}")
    store = _store(settings)
    try:
        rep = run_snapshot(_client(args), store, settings, which=which, details=args.details,
                           dry_run=args.dry_run, force=args.force)
    finally:
        store.close()
    tag = " (dry run, nothing saved)" if rep.dry_run else f" (run {rep.run_id})"
    print(f"Snapshot {rep.started.isoformat()}{tag}")
    for s in rep.sources:
        state = "ok" if s.ok else f"FAILED: {s.error}"
        extra = " [removed]" if s.removed else ""
        print(f"  {s.source_id}: {len(s.items)} item(s) {state}{extra}")
    print(f"  host lookups: {rep.host_lookups} (errors {rep.host_errors}); query credits used: {rep.credits}")
    counts = rep.counts()
    print("  changes: " + (", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "none"))
    for w in rep.warnings:
        print(f"  WARNING: {w}")
    if args.show:
        rows = [{"type": e.type, "source_id": e.source_id, "item": e.item, "ts": "", "detail": json.dumps(e.detail)}
                for e in rep.events]
        print()
        print(D.to_text(D.build(rows, rep.started, rep.started)))
    return 0


def cmd_status(args, settings: Settings) -> int:
    store = _store(settings)
    try:
        runs = store.last_runs(5)
        if not runs:
            print("No snapshots yet. Run: python -m harness snapshot")
            return 0
        print("Recent runs:")
        for r in runs:
            summ = json.loads(r["summary"] or "{}")
            print(f"  #{r['id']} {r['started']} {r['status']} {summ.get('counts', {})}")
        print("\nTracked items by source:")
        current = None
        for r in store.state_counts():
            if r["source_id"] != current:
                current = r["source_id"]
                print(f"  {current}")
            print(f"     {r['state']:8} {r['n']}")
    finally:
        store.close()
    return 0


def cmd_changes(args, settings: Settings) -> int:
    store = _store(settings)
    try:
        until = utcnow()
        since = until - timedelta(days=args.days)
        d = D.build(store.events_since(since, until), since, until)
    finally:
        store.close()
    if args.json:
        print(json.dumps(d, indent=2))
    else:
        print(D.to_text(d))
    if args.card:
        Path(args.card).write_text(json.dumps(D.to_adaptive_card(d), indent=2), encoding="utf-8")
        print(f"\nAdaptive Card written to {args.card}")
    return 0


def cmd_history(args, settings: Settings) -> int:
    store = _store(settings)
    try:
        pres = store.presence_for_item(args.item)
        if not pres:
            print(f"{args.item} has never been tracked.")
            return 1
        print(f"{args.item}")
        for p in pres:
            print(f"  {p['source_id']}: {p['state']}  first {p['first_seen']}  last {p['last_seen']}  "
                  f"returns {p['returns']}" + (f"  last drop: {p['last_reason']}" if p["last_reason"] else ""))
        print("\n  On-list periods:")
        for e in store.episodes_for_item(args.item):
            end = e["end"] or "now"
            why = f"  ({H.REASONS.get(e['end_reason'], e['end_reason'])})" if e["end_reason"] else ""
            print(f"    {e['source_id']}: {e['start']} -> {end}{why}")
        print("\n  Events:")
        for e in store.events_for_item(args.item):
            print(f"    {e['ts']} {e['type']:12} {e['source_id']} {e['detail']}")
    finally:
        store.close()
    return 0


def cmd_host(args, settings: Settings) -> int:
    store = _store(settings)
    try:
        rec = None if args.refresh else store.get_host(args.ip)
        if rec is None or rec.get("status") != "ok":
            try:
                fp = H.fingerprint(_client(args).host(args.ip))
                rec = {"status": "ok", "fp": fp}
            except NotFound:
                print(f"{args.ip}: Shodan has no data for this IP.")
                return 1
            store.put_host(args.ip, "ok", utcnow(), rec["fp"])
            store.commit()
        fp = rec["fp"]
        print(f"{args.ip}  org={fp.get('org')}  isp={fp.get('isp')}  asn={fp.get('asn')}  country={fp.get('country')}")
        print(f"  hostnames: {', '.join(fp.get('hostnames') or []) or '-'}")
        print(f"  os: {fp.get('os') or '-'}   Shodan last update: {fp.get('last_update')}")
        print(f"  ports: {', '.join(str(p) for p in fp.get('ports') or []) or '-'}")
        for s in fp.get("services") or []:
            prod = " ".join(x for x in (s.get("product"), s.get("version")) if x) or s.get("module") or ""
            print(f"    {s.get('port')}/{s.get('transport')}  {prod}")
        vulns = fp.get("vulns") or []
        print(f"  CVEs ({len(vulns)}): {', '.join(vulns[:20]) or '-'}{' ...' if len(vulns) > 20 else ''}")
        lists = store.presence_for_item(args.ip)
        print("  on lists: " + (", ".join(f"{p['source_id']} ({p['state']})" for p in lists) or "none"))
    finally:
        store.close()
    return 0


def cmd_flappers(args, settings: Settings) -> int:
    store = _store(settings)
    try:
        rows = store.flappers(utcnow() - timedelta(days=args.days))
    finally:
        store.close()
    if not rows:
        print(f"No IP came back after dropping off in the last {args.days} days.")
        return 0
    print(f"IPs that came back after dropping off (last {args.days} days):")
    for r in rows:
        print(f"  {r['item']:40} {r['source_id']:30} returns={r['returns']}  last={r['last_return']}")
    return 0


def cmd_post(args, settings: Settings) -> int:
    from . import teams

    if args.test:
        d = teams.sample_digest()
        payload = teams.build_payload(d, "digest")
    else:
        store = _store(settings)
        try:
            until = utcnow()
            since = until - timedelta(days=args.days)
            d = D.build(store.events_since(since, until), since, until, title="Shodan daily digest")
            payload = teams.build_payload(d, "digest", store)
        finally:
            store.close()
    if args.print:
        print(json.dumps(payload, indent=2))
        return 0
    poster = getattr(args, "_poster", None) or teams.post
    code = poster(payload)
    print(f"Posted to Teams (HTTP {code}): {sum(s['count'] for s in d['sections'].values())} change(s), "
          f"review requested: {payload['harness']['review_requested']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="harness", description="Exposure tracking engine")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="check settings and the Shodan key").set_defaults(func=cmd_doctor)

    s = sub.add_parser("snapshot", help="read sources, record changes")
    s.add_argument("--sources", default=",".join(ALL_SOURCES), help="comma list of monitor,list,queries")
    s.add_argument("--details", choices=["changed", "all", "none"], default="changed",
                   help="which IPs get a Shodan host lookup (default: changed + a rotating slice)")
    s.add_argument("--dry-run", action="store_true", help="compute changes but save nothing")
    s.add_argument("--force", action="store_true", help="ignore the sudden-drop guard")
    s.add_argument("--show", action="store_true", help="print this run's changes")
    s.set_defaults(func=cmd_snapshot)

    sub.add_parser("status", help="recent runs and counts").set_defaults(func=cmd_status)

    c = sub.add_parser("changes", help="what changed recently")
    c.add_argument("--days", type=float, default=1)
    c.add_argument("--json", action="store_true")
    c.add_argument("--card", help="also write a Teams Adaptive Card JSON to this path")
    c.set_defaults(func=cmd_changes)

    h = sub.add_parser("history", help="on/off timeline for one IP or cidr:<net>")
    h.add_argument("item")
    h.set_defaults(func=cmd_history)

    o = sub.add_parser("host", help="Shodan details for one IP")
    o.add_argument("ip")
    o.add_argument("--refresh", action="store_true", help="ignore the stored copy")
    o.set_defaults(func=cmd_host)

    f = sub.add_parser("flappers", help="IPs that dropped off and came back")
    f.add_argument("--days", type=int, default=30)
    f.set_defaults(func=cmd_flappers)

    t = sub.add_parser("post", help="post a digest to the Teams channel (TEAMS_WEBHOOK_URL)")
    t.add_argument("--days", type=float, default=1)
    t.add_argument("--test", action="store_true", help="post a small synthetic sample instead")
    t.add_argument("--print", action="store_true", help="print the payload, don't send")
    t.set_defaults(func=cmd_post)
    return p


def main(argv: list[str] | None = None, client_factory=None, settings: Settings | None = None,
         poster=None) -> int:
    args = build_parser().parse_args(argv)
    args._client_factory = client_factory
    args._poster = poster
    settings = settings or Settings.from_env()
    try:
        return args.func(args, settings)
    except ShodanError as exc:
        print(f"Shodan error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
