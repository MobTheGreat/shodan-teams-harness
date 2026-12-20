"""Run the engine on made-up data and write the results to out/.

    python -m demo.run_demo

No network calls and no API key. A stand-in client answers from memory.
Writes: the two card JSON files, an HTML preview of each, the findings
tracker, the change log and a plain-text digest.
"""

from __future__ import annotations

import json
import shutil
from datetime import timedelta
from pathlib import Path

from harness import cards, digest as D, findings as F
from harness.config import Settings
from harness.snapshot import run_snapshot
from harness.store import Store

from . import preview
from .sample_client import SampleClient
from .scenario import ALERT_STEP, START, STEPS

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "out"


def main() -> int:
    if OUT.exists():
        shutil.rmtree(OUT)
    (OUT / "data").mkdir(parents=True)
    settings = Settings(data_dir=OUT / "data", lists_dir=ROOT / "lists")
    owner_map = F.read_owner_map(ROOT / "lists" / "owner_map.csv")
    reviews = F.load_reviews(ROOT / "demo" / "sample_reviews.json")
    client = SampleClient()
    store = Store(settings.db_path)
    alert = None
    try:
        for hours, step in STEPS:
            now = START + timedelta(hours=hours)
            step(client)
            rep = run_snapshot(client, store, settings, now=now, details="all")
            counts = ", ".join(f"{k} {v}" for k, v in sorted(rep.counts().items())) or "no changes"
            print(f"{now:%b %d %H:%M}  snapshot {rep.run_id}: {counts}")
            if hours == ALERT_STEP:
                run_findings = F.build_findings(store, now, now, owner_map, reviews)
                alert = cards.alert_card(run_findings, now)

        end = START + timedelta(hours=STEPS[-1][0])
        after_baseline = START + timedelta(minutes=1)
        open_findings = F.build_findings(store, after_baseline, end, owner_map, reviews)
        day_findings = F.build_findings(store, end - timedelta(hours=24), end, owner_map, reviews)
        runs = len(STEPS)
        digest = cards.digest_card(open_findings, day_findings, end,
                                   status=f"Tracking {len(store.active_ips())} addresses. {runs} snapshot runs in this sample.")
        d = D.build(store.events_since(end - timedelta(hours=24), end), end - timedelta(hours=24), end,
                    title="Shodan daily digest")
        log = [(e["ts"], D.SECTIONS.get(D.section_key(e), e["type"]), D.describe(e))
               for e in D.rows_to_events(store.events_since(after_baseline, end))]
    finally:
        store.close()

    (OUT / "alert_card.json").write_text(json.dumps(alert, indent=2), encoding="utf-8")
    (OUT / "digest_card.json").write_text(json.dumps(digest, indent=2), encoding="utf-8")
    (OUT / "findings.json").write_text(json.dumps(open_findings, indent=2), encoding="utf-8")
    (OUT / "digest.txt").write_text(D.to_text(d), encoding="utf-8")
    note = "Card JSON drawn by the local preview. In a live setup the same JSON is posted to a Teams channel."
    (OUT / "alert.html").write_text(preview.card_page("Change alert card", note, alert), encoding="utf-8")
    (OUT / "digest.html").write_text(preview.card_page("Daily digest card", note, digest), encoding="utf-8")
    (OUT / "tracker.html").write_text(preview.tracker_page(open_findings), encoding="utf-8")
    (OUT / "log.html").write_text(preview.log_page(log), encoding="utf-8")
    sev = {s: sum(1 for f in open_findings if f["severity"] == s) for s in ("High", "Medium", "Low")}
    print(f"\n{len(open_findings)} findings: {sev['High']} High, {sev['Medium']} Medium, {sev['Low']} Low")
    print("Wrote out/alert.html, out/digest.html, out/tracker.html, out/log.html, the card JSON and out/digest.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
