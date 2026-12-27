"""Terminal, JSON and HTML output. Everything shown was written by strangers, so it is cleaned for the terminal and escaped for
HTML: a user agent must not be able to move the cursor or run a script in the analyst's browser."""
import datetime as dt
import html
import json
import unicodedata

from . import __version__
from .playbooks import steps
from .respond import decide

VERDICTS = {
    "ai-identified": "AI, đã nhận diện framework", "ai-very-likely": "Rất có thể do AI điều khiển", "ai-suspected": "Nghi do AI điều khiển",
    "automation-or-unknown": "Chưa đủ bằng chứng là AI",
}
SEVERITY = {"critical": "Nghiêm trọng", "high": "Cao", "medium": "Trung bình", "low": "Thấp"}


def clean(value, limit=200):
    """Printable text on one line: control, bidirectional and other format characters are removed."""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    text = "".join(" " if c in "\r\n\t" else c for c in text[: limit * 4] if c in "\r\n\t" or unicodedata.category(c) not in ("Cc", "Cf", "Co", "Cs"))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def when(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def as_json(incidents, cfg, stats):
    rows = []
    for i in incidents:
        addresses, reason = decide(i, cfg)
        rows.append({**i.as_dict(), "response": {"block": addresses, "why_not": reason}})
    return json.dumps({"tool": f"agentwarden {__version__}", "lines": stats.lines, "events": stats.events, "incidents": rows}, ensure_ascii=False, indent=1, default=str)


def as_text(incidents, cfg, stats, limit=20, verbose=False):
    out = [f"{stats.lines} dòng, {stats.events} sự kiện đọc được, {stats.unread} dòng bỏ qua. {len(incidents)} sự cố."]
    for i in incidents[:limit]:
        d = i.as_dict()
        out += ["", f"{i.id}  {SEVERITY[i.severity]:<12} risk {i.risk:>3}  AI {i.ai:>3}  {VERDICTS[i.verdict]}" + (f": {', '.join(i.frameworks[:4])}" if i.frameworks else ""),
                f"  {when(i.first)} -> {when(i.last)} UTC   {', '.join(clean(e, 70) for e in d['entities'][:4])}" + (f" (+{len(d['entities']) - 4})" if len(d["entities"]) > 4 else "")]
        for f in d["findings"]:
            out.append(f"  - [{f['id'].split(':')[0]}] {clean(f['title'], 100)} (x{f['count']}, {f['confidence']})")
            if verbose:
                out += [f"      {clean(k, 40)}: {clean(v, 160)}" for k, v in f["evidence"].items() if v not in ("", None)]
        addresses, reason = decide(i, cfg)
        out.append(f"  => chặn: {', '.join(addresses[:5])}" if addresses else f"  => không chặn: {reason}")
    if len(incidents) > limit:
        out.append(f"\n... còn {len(incidents) - limit} sự cố, xem báo cáo JSON hoặc HTML")
    return "\n".join(out)


CSS = """
:root{--bg:#f6f7f8;--card:#fff;--ink:#1b2024;--soft:#5b6670;--line:#d9dee2;--risk:#b3261e;--ai:#1f5f8b;--track:#e6eaed}
@media(prefers-color-scheme:dark){:root{--bg:#14181b;--card:#1c2125;--ink:#e8ecef;--soft:#9aa6af;--line:#31393f;--risk:#f0857c;--ai:#7fbde6;--track:#2b3338}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,sans-serif}
main{max-width:980px;margin:0 auto;padding:32px 16px 64px}h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:0}.soft{color:var(--soft)}
article{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:18px 20px;margin-top:16px}
header{display:flex;flex-wrap:wrap;gap:6px 14px;align-items:baseline;justify-content:space-between}
.bars{display:grid;grid-template-columns:auto 1fr auto;gap:6px 12px;align-items:center;margin:14px 0;max-width:460px}
.bar{display:block;width:100%;height:8px;border-radius:4px;background:var(--track)}
.r{fill:var(--risk)}.a{fill:var(--ai)}b.n{font-variant-numeric:tabular-nums}
details{border-top:1px solid var(--line);padding:8px 0}summary{cursor:pointer}
dl{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:2px 14px;margin:8px 0;font-size:13px}dt{color:var(--soft)}dd{margin:0;overflow-wrap:anywhere;font-family:ui-monospace,monospace}
ul{margin:6px 0;padding-left:20px}code{font-family:ui-monospace,monospace;font-size:13px;overflow-wrap:anywhere}
"""


def card(d, addresses, reason, foot=""):
    """One incident, from Incident.as_dict() or from the JSON report. `foot` is trusted HTML."""
    e = lambda v, n=300: html.escape(clean(v, n))   # noqa: E731
    rows = []
    for f in d["findings"]:
        pairs = "".join(f"<dt>{e(k, 40)}</dt><dd>{e(v)}</dd>" for k, v in f["evidence"].items() if v not in ("", None))
        todo = "".join(f"<li>{html.escape(s)}</li>" for s in steps(f["id"], f["layer"]))
        rows.append(f"<details><summary>{e(f['title'])} <span class=soft>· {e(f['id'].split(':')[0])} · {e(f['confidence'])} · ×{int(f['count'])} · {when(f['first'])[11:]}</span></summary>"
                    f"<dl>{pairs}<dt>ATT&amp;CK</dt><dd>{e(', '.join(f['techniques']) or '-')}</dd></dl>{'<ul>' + todo + '</ul>' if todo else ''}</details>")
    who = ", ".join(f"<code>{e(x, 90)}</code>" for x in d["entities"][:12]) + (f" và {len(d['entities']) - 12} đối tượng khác" if len(d["entities"]) > 12 else "")
    risk, ai = int(d["risk"]), int(d["ai_likelihood"])
    return (f"<article><header><h2>{e(d['id'])} · {SEVERITY[d['severity']]} · {VERDICTS[d['verdict']]}</h2><span class=soft>{when(d['first'])} → {when(d['last'])} UTC</span></header>"
            + (f"<div>Framework: <b>{e(', '.join(d['frameworks'][:6]))}</b></div>" if d["frameworks"] else "")
            + f"<div class=bars><span>Nguy hiểm</span>{bar('r', risk)}<b class=n>{risk}</b><span>Khả năng là AI</span>{bar('a', ai)}<b class=n>{ai}</b></div>"
            + f"<p>{who}</p>{''.join(rows)}<p class=soft>" + (f"Đề xuất chặn: <code>{e(', '.join(addresses))}</code>" if addresses else f"Không chặn tự động: {e(reason)}") + f"</p>{foot}</article>")


def bar(kind, value):
    """A meter as SVG: the dashboard's content policy allows no inline styles."""
    return f"<svg class=bar viewBox='0 0 100 1' preserveAspectRatio=none aria-hidden=true><rect class={kind} width={value} height=1 /></svg>"


def as_html(incidents, cfg, stats, title="Báo cáo AgentWarden", limit=300):
    cards = [card(i.as_dict(), *decide(i, cfg)) for i in incidents[:limit]]
    more = f"<p class=soft>Còn {len(incidents) - limit} sự cố không hiển thị, xem bản JSON.</p>" if len(incidents) > limit else ""
    return (f"<!DOCTYPE html><html lang=vi><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>{html.escape(title)}</title><style>{CSS}</style></head>"
            f"<body><main><h1>{html.escape(title)}</h1><div class=soft>{stats.events} sự kiện · {len(incidents)} sự cố · tạo lúc {when(dt.datetime.now(dt.timezone.utc).timestamp())} UTC</div>"
            f"{''.join(cards) or '<article>Không có sự cố nào.</article>'}{more}</main></body></html>")
