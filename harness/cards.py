"""The two Teams cards as Adaptive Card JSON: the change alert and the daily digest.

Layout: a blue banner header, then calm panels. Red is kept for High only.
- Alert: one bordered panel per IP with four labelled lines
  (Changed, Open now, Next step, Owner).
- Digest: one sentence, four count tiles, what is exposed, then the findings
  to look at first.

Elements such as Badge, Icon and rounded corners are Teams extensions to the
Adaptive Card schema. Each one has a fallback for clients that lack it.
"""

from __future__ import annotations

import base64
import os
import struct
import zlib
from collections import Counter
from datetime import datetime

from . import exposure as X

SHOWN_IN_DIGEST = 5


def _links() -> tuple[str, str]:
    # Placeholders. Set these to the tracker and host page addresses for a live run.
    return (os.environ.get("TRACKER_URL", "https://tracker.example.com/finding/"),
            os.environ.get("HOST_PAGE_URL", "https://www.example.com/host/"))


def _banner_image(c1=(20, 60, 110), c2=(60, 30, 100)) -> str:
    """Tiny horizontal-gradient PNG as a data URI (256x1, stretched by the card)."""
    w = 256
    row = b"\x00" + b"".join(bytes(int(c1[i] + (c2[i] - c1[i]) * x / (w - 1)) for i in range(3)) for x in range(w))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, 1, 8, 2, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(row)) + chunk(b"IEND", b""))
    return "data:image/png;base64," + base64.b64encode(png).decode()


BANNER = _banner_image()


def _style(sev: str) -> str:
    return {"High": "Attention", "Medium": "Warning"}.get(sev, "Subtle")


def badge(text: str, sev: str, size: str = "Large") -> dict:
    return {"type": "Badge", "text": text, "size": size, "shape": "Rounded", "appearance": "Filled",
            "style": _style(sev), "horizontalAlignment": "Right",
            "fallback": {"type": "TextBlock", "text": text, "weight": "Bolder", "horizontalAlignment": "Right"}}


def icon(name: str, color: str = "Default", size: str = "Small") -> dict:
    return {"type": "Icon", "name": name, "color": color, "size": size, "style": "Regular", "fallback": "drop"}


def banner(caption: str, title: str, context: str, badge_text: str, sev: str) -> dict:
    return {"type": "Container", "bleed": True, "backgroundImage": {"url": BANNER, "fillMode": "Cover"}, "items": [
        {"type": "ColumnSet", "columns": [
            {"type": "Column", "width": "stretch", "items": [
                {"type": "TextBlock", "text": caption, "size": "Small", "weight": "Bolder", "color": "Light"},
                {"type": "TextBlock", "text": title, "weight": "Bolder", "size": "ExtraLarge", "wrap": True,
                 "spacing": "None", "color": "Light"},
                {"type": "TextBlock", "text": context, "spacing": "None", "wrap": True, "color": "Light",
                 "size": "Small"}]},
            {"type": "Column", "width": "auto", "verticalContentAlignment": "Center",
             "items": [badge(badge_text, sev, "ExtraLarge")]}]}]}


def stat(label: str, value: int, color: str = "Default") -> dict:
    return {"type": "Column", "width": "stretch", "style": "emphasis", "roundedCorners": True, "items": [
        {"type": "TextBlock", "text": label, "size": "Small", "isSubtle": True, "wrap": True},
        {"type": "TextBlock", "text": str(value), "size": "ExtraLarge", "weight": "Bolder", "spacing": "None",
         "color": color, "wrap": True}]}


def _line(icon_name: str, label: str, value: str, **kw) -> dict:
    return {"type": "ColumnSet", "spacing": "Small", "columns": [
        {"type": "Column", "width": "20px", "items": [icon(icon_name, "Default", "xSmall")]},
        {"type": "Column", "width": "74px", "items": [
            {"type": "TextBlock", "text": label, "size": "Small", "isSubtle": True}]},
        {"type": "Column", "width": "stretch", "items": [
            {"type": "TextBlock", "text": value, "size": "Small", "wrap": True, **kw}]}]}


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def change_summary(findings: list[dict]) -> str:
    """"2 ports opened, 1 certificate change" from the change types across the findings."""
    names = {"NEW": ("new address", "new addresses"), "PORT_OPENED": ("port change", "port changes"),
             "NEW_CVE": ("CVE change", "CVE changes"), "CERT_CHANGED": ("certificate change", "certificate changes"),
             "RETURNED": ("return", "returns"), "FLAPPING": ("flapping address", "flapping addresses"),
             "SHODAN_SEEN": ("seen again", "seen again")}
    counts = Counter(t for f in findings for t in f["types"])
    parts = [_plural(counts[t], *names[t]) for t in names if counts.get(t)]
    return " \u00b7 ".join(parts) or "no changes"


def _wrap(body: list) -> dict:
    return {"type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "version": "1.5", "body": body}


def alert_card(findings: list[dict], when: datetime, caption: str = "SHODAN") -> dict:
    tracker, host_page = _links()
    top = findings[0]["severity"] if findings else "Low"
    context = " \u00b7 ".join([when.strftime("%b %d, %H:%M UTC"),
                               _plural(len(findings), "IP changed", "IPs changed"), change_summary(findings)])
    body = [banner(caption, "Exposure change alert", context, top, top)]
    for f in findings:
        sev = f["severity"]
        where = f"{f['hostname']} \u00b7 {f['where']}" if f["hostname"] else f["where"]
        open_now = f["ports"] + (f" \u00b7 {_plural(f['cves'], 'CVE listed', 'CVEs listed')}" if f["cves"] else "")
        items = [
            {"type": "ColumnSet", "columns": [
                {"type": "Column", "width": "auto", "verticalContentAlignment": "Center",
                 "items": [icon(X.ICONS[f["exposure"]], _style(sev) if sev != "Low" else "Default", "Large")]},
                {"type": "Column", "width": "stretch", "items": [
                    {"type": "TextBlock", "text": f["ip"], "fontType": "Monospace", "weight": "Bolder",
                     "size": "Large", "wrap": True},
                    {"type": "TextBlock", "text": where, "spacing": "None", "isSubtle": True, "size": "Small",
                     "wrap": True}]},
                {"type": "Column", "width": "auto", "items": [
                    badge(sev, sev),
                    {"type": "TextBlock", "text": f["status"], "size": "Small", "isSubtle": True,
                     "spacing": "Small", "horizontalAlignment": "Right"}]}]},
            _line("ArrowSync", "Changed", f["issue"], weight="Bolder"),
        ]
        if f["ports"]:
            items.append(_line("PlugConnected", "Open now", open_now, fontType="Monospace"))
        items.append(_line("Lightbulb", "Next step", f["next"]))
        if f["owner"]:
            items.append(_line("Person", "Owner", f["owner"]))
        items.append({"type": "ActionSet", "spacing": "Small", "actions": [
            {"type": "Action.OpenUrl", "title": "Open finding", "url": f"{tracker}{f['id']}"},
            {"type": "Action.OpenUrl", "title": "View on Shodan", "url": f"{host_page}{f['ip']}"}]})
        body.append({"type": "Container", "spacing": "Medium", "roundedCorners": True, "showBorder": True,
                     "style": "attention" if sev == "High" else "emphasis", "items": items})
    return _wrap(body)


def digest_card(open_findings: list[dict], day_findings: list[dict], when: datetime, status: str = "",
                caption: str = "SHODAN") -> dict:
    tracker, _ = _links()
    n = Counter(f["severity"] for f in open_findings)
    high, med, low = n.get("High", 0), n.get("Medium", 0), n.get("Low", 0)
    top = "High" if high else "Medium" if med else "Low"
    badge_text = f"{high} High" if high else f"{med} Medium" if med else "All clear"
    lead = (f"{_plural(high, 'high-severity finding needs', 'high-severity findings need')} attention. "
            if high else "No high-severity findings are open. ")
    sentence = f"{lead}In the last 24 hours: {change_summary(day_findings)}."
    cats = Counter(f["exposure"] for f in open_findings)
    exposed = " \u00b7 ".join(f"{c} {cats[c]}" for c in X.CATEGORY_ORDER if cats.get(c))
    body = [
        banner(caption, "Daily exposure digest",
               f"{when.strftime('%A, %b %d')} \u00b7 {_plural(len(open_findings), 'open finding', 'open findings')}",
               badge_text, top),
        {"type": "TextBlock", "text": sentence, "wrap": True, "spacing": "Medium"},
        {"type": "ColumnSet", "spacing": "Large", "columns": [
            stat("High", high, "Attention"), stat("Medium", med, "Warning"), stat("Low", low),
            stat("No owner", sum(1 for f in open_findings if not f["owner"]))]},
    ]
    if not open_findings:
        body.append({"type": "TextBlock", "isSubtle": True, "wrap": True,
                     "text": "No open findings. Nothing waiting on the team."})
    else:
        body.append({"type": "ColumnSet", "spacing": "Medium", "columns": [
            {"type": "Column", "width": "auto", "items": [icon("Globe")]},
            {"type": "Column", "width": "stretch", "items": [
                {"type": "TextBlock", "text": "What is exposed", "weight": "Bolder", "wrap": True},
                {"type": "TextBlock", "text": exposed, "isSubtle": True, "spacing": "None", "wrap": True}]}]})
        body.append({"type": "TextBlock", "text": "Needs attention first", "weight": "Bolder", "size": "Medium",
                     "spacing": "Large"})
        for f in open_findings[:SHOWN_IN_DIGEST]:
            what = X.SHORT[f["exposure"]]
            ports = f["risky_ports"] or f["other_ports"]
            line = " \u00b7 ".join(x for x in (what, ports, _plural(f["cves"], "CVE", "CVEs") if f["cves"] else "") if x)
            sub = " \u00b7 ".join(x for x in (f["hostname"], f["owner"]) if x)
            left = [{"type": "TextBlock", "text": f["ip"], "wrap": True, "size": "Medium", "weight": "Bolder",
                     "fontType": "Monospace"},
                    {"type": "TextBlock", "text": line, "wrap": True, "spacing": "None"}]
            if sub:
                left.append({"type": "TextBlock", "text": sub, "wrap": True, "spacing": "None", "isSubtle": True,
                             "size": "Small"})
            body.append({"type": "Container", "spacing": "Small", "style": "emphasis", "roundedCorners": True,
                         "selectAction": {"type": "Action.OpenUrl", "tooltip": "Open this finding",
                                          "url": f"{tracker}{f['id']}"},
                         "items": [{"type": "ColumnSet", "columns": [
                             {"type": "Column", "width": "stretch", "items": left},
                             {"type": "Column", "width": "auto", "verticalContentAlignment": "Center",
                              "items": [badge(f["severity"], f["severity"])]}]}]})
        more = len(open_findings) - SHOWN_IN_DIGEST
        if more > 0:
            body.append({"type": "TextBlock", "text": f"{more} more in the tracker.", "wrap": True, "spacing": "Medium"})
    if status:
        body.append({"type": "TextBlock", "text": status, "isSubtle": True, "size": "Small", "wrap": True,
                     "spacing": "Small"})
    body.append({"type": "ActionSet", "actions": [
        {"type": "Action.OpenUrl", "title": "Open tracker", "iconUrl": "icon:Open", "url": tracker}]})
    return _wrap(body)
