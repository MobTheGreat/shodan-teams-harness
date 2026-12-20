"""Local HTML preview of the card JSON and the tracker rows.

This is a small stand-in renderer for the demo. It draws the subset of
Adaptive Card elements the cards use, so the layout can be checked without a
Teams channel. Teams draws the real thing; fonts and spacing differ a little.
"""

from __future__ import annotations

from html import escape

GLYPH = {"BuildingFactory": "\U0001F3ED", "Desktop": "\U0001F5A5", "Settings": "\u2699", "Database": "\U0001F5C4",
         "ArrowUpload": "\u2912", "Mail": "\u2709", "LockClosed": "\U0001F512", "Call": "\U0001F4DE",
         "Link": "\U0001F517", "Clock": "\U0001F552", "Globe": "\U0001F310", "QuestionCircle": "?",
         "ArrowSync": "\u27F3", "PlugConnected": "\U0001F50C", "Lightbulb": "\U0001F4A1", "Person": "\U0001F464"}

CSS = """
*{box-sizing:border-box} body{margin:0;background:#141414;color:#fff;font:14px/1.4 'Segoe UI',Arial,sans-serif}
.ribbon{background:#f2c811;color:#111;font-weight:700;text-align:center;padding:6px 10px;letter-spacing:.06em}
.page{padding:22px;max-width:980px;margin:0 auto} h1{font-size:18px;margin:0 0 4px} .note{color:#adadad;margin:0 0 16px}
.card{width:560px;background:#292929;border-radius:8px;padding:14px;overflow:hidden;margin:0 auto}
.container{padding:10px 12px;margin-top:10px} .container.bleed{margin:-14px -14px 0;padding:14px;background-size:cover}
.container.attention{background:#3d1114} .container.emphasis{background:#1f1f1f}
.border{border:1px solid #4a4a4a} .attention.border{border-color:#a4262c} .round{border-radius:8px}
.cols{display:flex;gap:10px;margin-top:6px} .col{min-width:0} .col.stretch{flex:1} .col.auto{flex:0 0 auto}
.col.emphasis{background:#1f1f1f;padding:8px 10px} .vcenter{display:flex;flex-direction:column;justify-content:center}
.tb{margin-top:6px;overflow-wrap:anywhere} .tb.sp-None{margin-top:0} .tb.sp-Medium{margin-top:12px} .tb.sp-Large{margin-top:18px}
.cols.sp-Large{margin-top:18px} .cols.sp-Medium{margin-top:12px} .container.sp-Small{margin-top:6px}
.s-Small{font-size:12px} .s-Medium{font-size:15px} .s-Large{font-size:18px} .s-ExtraLarge{font-size:22px}
.bold{font-weight:700} .subtle{color:#adadad} .mono{font-family:Consolas,'Courier New',monospace} .right{text-align:right}
.c-Attention{color:#f1707b} .c-Warning{color:#f8d22a} .c-Light{color:#fff}
.badge{display:inline-block;border-radius:4px;padding:2px 8px;font-weight:700;font-size:12px}
.badge.ExtraLarge{font-size:14px;padding:4px 10px} .b-Attention{background:#c4314b} .b-Warning{background:#e9a100;color:#111}
.b-Subtle{background:#555}
.icon{font-family:'Segoe UI Symbol','Segoe UI Emoji',sans-serif} .i-xSmall{font-size:13px} .i-Small{font-size:16px} .i-Large{font-size:30px}
.actions{margin-top:8px;display:flex;gap:8px} .btn{border:1px solid #666;border-radius:4px;padding:4px 12px;font-weight:600}
table{border-collapse:collapse;width:100%;background:#292929;border-radius:8px;overflow:hidden}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #3a3a3a;vertical-align:top} th{color:#adadad;font-weight:600;font-size:12px}
tr.group td{background:#1f1f1f;font-weight:700} .nowrap{white-space:nowrap}
"""


def _text(e: dict) -> str:
    cls = ["tb", f"s-{e.get('size', 'Default')}", f"sp-{e.get('spacing', 'Default')}"]
    if e.get("weight") == "Bolder":
        cls.append("bold")
    if e.get("isSubtle"):
        cls.append("subtle")
    if e.get("fontType") == "Monospace":
        cls.append("mono")
    if e.get("horizontalAlignment") == "Right":
        cls.append("right")
    if e.get("color") in ("Attention", "Warning", "Light"):
        cls.append(f"c-{e['color']}")
    return f'<div class="{" ".join(cls)}">{escape(str(e.get("text", "")))}</div>'


def _element(e: dict) -> str:
    t = e.get("type")
    if t == "TextBlock":
        return _text(e)
    if t == "Badge":
        return (f'<div class="right"><span class="badge {e.get("size", "")} b-{e.get("style", "Subtle")}">'
                f'{escape(e.get("text", ""))}</span></div>')
    if t == "Icon":
        colour = f" c-{e['color']}" if e.get("color") in ("Attention", "Warning") else ""
        return f'<div class="icon i-{e.get("size", "Small")}{colour}">{GLYPH.get(e.get("name"), "")}</div>'
    if t == "ColumnSet":
        cols = []
        for c in e.get("columns", []):
            w = str(c.get("width", "stretch"))
            cls = ["col", w if w in ("auto", "stretch") else ""]
            style = f' style="flex:0 0 {w}"' if w.endswith("px") else ""
            if c.get("style") == "emphasis":
                cls.append("emphasis")
            if c.get("roundedCorners"):
                cls.append("round")
            if c.get("verticalContentAlignment") == "Center":
                cls.append("vcenter")
            cols.append(f'<div class="{" ".join(x for x in cls if x)}"{style}>'
                        + "".join(_element(i) for i in c.get("items", [])) + "</div>")
        return f'<div class="cols sp-{e.get("spacing", "Default")}">{"".join(cols)}</div>'
    if t == "Container":
        cls = ["container", e.get("style", ""), f"sp-{e.get('spacing', 'Default')}"]
        if e.get("bleed"):
            cls.append("bleed")
        if e.get("roundedCorners"):
            cls.append("round")
        if e.get("showBorder"):
            cls.append("border")
        bg = e.get("backgroundImage")
        style = f' style="background-image:url({bg["url"]})"' if bg else ""
        return (f'<div class="{" ".join(x for x in cls if x)}"{style}>'
                + "".join(_element(i) for i in e.get("items", [])) + "</div>")
    if t == "ActionSet":
        return ('<div class="actions">' + "".join(f'<span class="btn">{escape(a.get("title", ""))}</span>'
                                                  for a in e.get("actions", [])) + "</div>")
    return ""


def page(title: str, note: str, inner: str) -> str:
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{escape(title)}</title>'
            f"<style>{CSS}</style></head><body>"
            '<div class="ribbon">SAMPLE DATA ONLY &middot; made-up addresses and names</div>'
            f'<div class="page"><h1>{escape(title)}</h1><p class="note">{escape(note)}</p>{inner}</div></body></html>')


def card_page(title: str, note: str, card: dict) -> str:
    return page(title, note, '<div class="card">' + "".join(_element(e) for e in card["body"]) + "</div>")


def tracker_page(findings: list[dict]) -> str:
    rows = []
    for sev in ("High", "Medium", "Low"):
        group = [f for f in findings if f["severity"] == sev]
        if not group:
            continue
        rows.append(f'<tr class="group"><td colspan="7">{sev} ({len(group)})</td></tr>')
        for f in group:
            style = {"High": "Attention", "Medium": "Warning"}.get(sev, "Subtle")
            rule = "" if f["rule_severity"] == sev else f' <span class="subtle s-Small">(rule: {f["rule_severity"]})</span>'
            rows.append(
                "<tr>"
                f'<td><span class="badge b-{style}">{sev}</span>{rule}</td>'
                f'<td><div class="mono bold">{escape(f["ip"])}</div><div class="subtle s-Small">{escape(f["hostname"])}</div></td>'
                f'<td>{escape(f["exposure"])}</td>'
                f'<td class="mono s-Small">{escape(f["ports"])}{" &middot; " + str(f["cves"]) + " CVEs" if f["cves"] else ""}</td>'
                f'<td>{escape(f["issue"])}</td>'
                f'<td>{escape(f["next"])}</td>'
                f'<td>{escape(f["owner"] or "No owner on record")}</td>'
                "</tr>")
    head = "<tr><th>Severity</th><th>Address</th><th>Exposure</th><th>Open now</th><th>What changed</th><th>Next step</th><th>Owner</th></tr>"
    return page("Findings tracker", "One row per address that changed, grouped by severity.",
                f"<table>{head}{''.join(rows)}</table>")


def log_page(lines: list[tuple[str, str, str]]) -> str:
    rows = "".join(f'<tr><td class="mono s-Small nowrap">{escape(ts)}</td><td>{escape(kind)}</td><td>{escape(text)}</td></tr>'
                   for ts, kind, text in lines)
    return page("Change log", "Every change the engine recorded across the sample runs, oldest first.",
                f"<table><tr><th>Time (UTC)</th><th>Change</th><th>Detail</th></tr>{rows}</table>")
