"""The dashboard: incidents, the blocklist and its history, with buttons to block and to let go.

It runs apart from `watch` and only edits the state folder, so it needs no right over the firewall. It is a page about attackers,
fed by text attackers wrote, that can cut people off. So: a password, loopback only unless it sits behind HTTPS, a token on every
form, a content policy without inline scripts or styles, and every value escaped.
"""
import hashlib
import hmac
import html
import json
import os
import secrets
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .events import Nets, client_address
from .report import CSS, SEVERITY, bar, card, clean
from .respond import write_atomic
from .state import Refused

SESSION, MAX_BODY = 12 * 3600, 4096
TRIES, TRY_WINDOW = 10, 300
BY = {"auto": "Tự động", "cli": "Dòng lệnh", "web": "Dashboard"}
ACTIONS = {"block": "Chặn", "unblock": "Gỡ chặn", "clear": "Gỡ tất cả", "pause": "Tạm dừng tự động", "resume": "Bật lại tự động", "end-exemption": "Bỏ miễn trừ",
           "error": "Lỗi áp luật", "dry-run": "Chạy thử", "login": "Đăng nhập"}

STYLE = CSS + """
main{max-width:1120px;padding-top:20px}a{color:var(--ai)}h1{font-size:22px}
nav{background:var(--card);border-bottom:1px solid var(--line)}nav>div{max-width:1120px;margin:0 auto;padding:0 16px;display:flex;flex-wrap:wrap;gap:4px 22px;align-items:center}
nav b{padding:14px 0}nav a{padding:14px 0 11px;text-decoration:none;color:var(--soft);border-bottom:3px solid transparent}nav a[aria-current]{color:var(--ink);border-color:var(--ai)}nav form{margin-left:auto}
button,input,select{font:inherit;color:inherit}input,select{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:7px 10px;min-width:0}
button{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:7px 14px;cursor:pointer;white-space:nowrap}button:hover{border-color:var(--soft)}
button.go{background:var(--ai);border-color:var(--ai);color:var(--card)}button.stop{background:var(--risk);border-color:var(--risk);color:var(--card)}button.plain{border:0;background:none;color:var(--soft);padding:7px 0}
:focus-visible{outline:2px solid var(--ai);outline-offset:2px}
.state{display:flex;flex-wrap:wrap;gap:2px 22px;margin:14px 0}.note{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--ai);border-radius:6px;padding:10px 14px;margin:12px 0}.note.bad{border-left-color:var(--risk)}
.note form{display:inline}.line{display:flex;flex-wrap:wrap;gap:8px;align-items:end;margin:14px 0}.line label{display:grid;gap:3px;font-size:13px;color:var(--soft)}.line .wide{flex:1 1 220px}
.table{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:8px}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:9px 14px;border-top:1px solid var(--line);vertical-align:middle}
thead th{border-top:0;font-size:13px;font-weight:500;color:var(--soft);white-space:nowrap}td.num{white-space:nowrap;font-variant-numeric:tabular-nums}td .bar{display:inline-block;width:64px;margin-right:8px;vertical-align:middle}td form{margin:0;text-align:right}
td.do{position:sticky;right:0;background:var(--card)}td.why{min-width:200px;overflow-wrap:anywhere}td code{white-space:nowrap}.sev{font-weight:600;white-space:nowrap}.critical,.high{color:var(--risk)}.empty{padding:28px;text-align:center;color:var(--soft)}
.ips{list-style:none;padding:0;margin:12px 0 0;border-top:1px solid var(--line)}.ips li{display:flex;gap:12px;align-items:center;justify-content:space-between;padding:8px 0;border-bottom:1px solid var(--line)}.ips form{margin:0}
.login{max-width:360px;margin:12vh auto}.login form{display:grid;gap:12px;margin-top:14px}h2.gap{margin:30px 0 10px}
"""

# Refreshes the part that changes, unless someone is reading an opened finding or filling in a form
SCRIPT = """
const local=r=>r.querySelectorAll('time').forEach(t=>{t.textContent=new Date(t.dateTime).toLocaleString('vi-VN',{hour12:false})});
local(document);
setInterval(async()=>{
  const live=document.getElementById('live');
  if(!live||document.hidden||live.contains(document.activeElement)||live.querySelector('details[open]'))return;
  try{
    const answer=await fetch(location.href,{cache:'no-store'});
    if(answer.redirected){location.reload();return}
    const next=new DOMParser().parseFromString(await answer.text(),'text/html').getElementById('live');
    if(next&&!live.contains(document.activeElement)&&!live.querySelector('details[open]')){local(next);live.replaceWith(next)}
  }catch(e){document.getElementById('lost').hidden=false;return}
  document.getElementById('lost').hidden=true;
},5000);
"""


def e(value, limit=300):
    return html.escape(clean(value, limit))


def moment(ts):
    iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))
    return f"<time datetime={iso}>{iso[:10]} {iso[11:19]} UTC</time>"


def span(seconds):
    return f"{seconds / 3600:.0f} giờ" if seconds >= 5400 else f"{max(1, round(seconds / 60))} phút"


class Dashboard:
    def __init__(self, store, cfg, password, secure=False):
        self.store, self.cfg, self.secure = store, cfg, secure
        self.key = hashlib.sha256(password.encode()).digest()
        self.sessions, self.failures, self.lock = {}, {}, threading.Lock()

    # --- sessions -------------------------------------------------------------------------------------------------------

    def login(self, who, password, now):
        """A session id, None for a wrong password, or False when this address has to wait."""
        with self.lock:
            self.failures = {k: v for k, v in ((k, [t for t in v if now - t < TRY_WINDOW]) for k, v in self.failures.items()) if v}
            if len(self.failures.get(who, ())) >= TRIES:
                return False
            if not hmac.compare_digest(hashlib.sha256(password.encode()).digest(), self.key):
                self.failures.setdefault(who, []).append(now)
                return None
            self.sessions = {k: v for k, v in self.sessions.items() if v["until"] > now}
            sid = secrets.token_urlsafe(32)
            self.sessions[sid] = {"until": now + SESSION, "csrf": secrets.token_urlsafe(24)}
        self.store.note(now, action="login", by="web")
        return sid

    def session(self, cookie, now):
        for part in (cookie or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "aw":
                s = self.sessions.get(value)
                return (value, s) if s and s["until"] > now else (None, None)
        return None, None

    # --- pages ----------------------------------------------------------------------------------------------------------

    def page(self, title, body, here="", csrf=""):
        links = "".join(f"<a href='{u}'{' aria-current=page' if u == here else ''}>{t}</a>" for u, t in (("/", "Sự cố"), ("/blocks", "Đang chặn"), ("/audit", "Nhật ký")))
        nav = f"<nav><div><b>AgentWarden</b>{links}{self.button('/logout', 'Đăng xuất', csrf, cls='plain')}</div></nav>" if csrf else ""
        lost = "<div id=lost class='note bad' hidden>Mất kết nối tới dashboard, số liệu bên dưới có thể đã cũ.</div>"
        return (f"<!DOCTYPE html><html lang=vi><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>{e(title)} · AgentWarden</title>"
                f"<link rel=stylesheet href=/style.css></head><body>{nav}<main>{lost if csrf else ''}{body}</main>{'<script src=/app.js></script>' if csrf else ''}</body></html>")

    @staticmethod
    def button(action, label, csrf, cls="", **fields):
        hidden = "".join(f"<input type=hidden name={k} value='{html.escape(str(v), quote=True)}'>" for k, v in {"csrf": csrf, **fields}.items())
        return f"<form method=post action={action}>{hidden}<button class='{cls}'>{label}</button></form>"

    def notices(self, csrf, back):
        """What the reader must know before trusting the page: is anything watching, and is anything really being blocked?"""
        status, control = self.store.status(), self.store.control()
        out = []
        if not status["alive"]:
            seen = f" Lần cuối: {moment(status['time'])}." if status.get("time") else ""
            out.append(f"<div class='note bad'><b>watch không chạy.</b> Không có sự cố mới, và thay đổi ở đây chưa tới firewall.{seen}</div>")
        if status.get("error"):
            out.append(f"<div class='note bad'><b>Chưa áp được luật chặn:</b> {e(status['error'])}</div>")
        if control["paused"]:
            p = control["paused"]
            out.append(f"<div class='note bad'><b>Tự động chặn đang tạm dừng:</b> {e(p['reason'])}, {moment(p['since'])}. {self.button('/resume', 'Bật lại', csrf, back=back)}</div>")
        mode = status.get("mode", self.cfg.enforce["mode"])
        text = {"on": f"Bật ({e(status.get('backend', self.cfg.enforce['backend']))})", "dry-run": "Chạy thử, chưa chặn thật", "off": "Tắt, chỉ ghi danh sách"}[mode]
        return "".join(out) + (f"<div class='state soft'><span>Chặn: <b>{text}</b></span><span>{'Đang chặn' if mode == 'on' else 'Trong danh sách'}: <b>{len(self.store.blocks())}</b> địa chỉ</span>"
                               f"<span>Đã đọc: <b>{f"{int(status.get('events', 0)):,}".replace(',', '.')}</b> sự kiện</span></div>")

    def home(self, query, csrf):
        level, words, ai = query.get("level", ""), query.get("q", "")[:100], query.get("ai", "") == "1"
        found, blocks, rows = self.store.incidents(), self.store.blocks(), []
        for d in found:
            if (level and d["severity"] != level) or (ai and d["ai_likelihood"] < 50):
                continue
            if words and words.lower() not in json.dumps([d["id"], d["entities"], d["frameworks"], [f["title"] for f in d["findings"]]], ensure_ascii=False).lower():
                continue
            ips = [x[3:] for x in d["entities"] if x.startswith("ip:")]
            held = sum(x in blocks for x in ips)
            more = f" <span class=soft>+{len(d['entities']) - 1}</span>" if len(d["entities"]) > 1 else ""
            what = ", ".join(d["frameworks"][:3]) or max(d["findings"], key=lambda f: f["risk"])["title"]
            rows.append(f"<tr><td class=num><a href='/incident/{e(d['id'], 20)}'>{e(d['id'], 20)}</a></td><td class='sev {d['severity']}'>{SEVERITY[d['severity']]}</td>"
                        f"<td class=num>{bar('r', int(d['risk']))}{int(d['risk'])}</td><td class=num>{bar('a', int(d['ai_likelihood']))}{int(d['ai_likelihood'])}</td>"
                        f"<td><code>{e(d['entities'][0], 60)}</code>{more}</td><td class=why>{e(what, 90)}</td>"
                        f"<td class=num>{moment(d['last'])}</td><td>{f'{held} IP' if held else '–'}</td></tr>")
        options = "".join(f"<option value='{k}'{' selected' if k == level else ''}>{v}</option>" for k, v in (("", "Tất cả"), *SEVERITY.items()))
        empty = "Không có sự cố nào khớp bộ lọc." if found else "Chưa có sự cố nào."
        table = (f"<div class=table><table><thead><tr><th>Mã<th>Mức<th>Nguy hiểm<th>AI<th>Đối tượng<th>Dấu hiệu chính<th>Lần cuối<th>IP chặn</tr></thead><tbody>{''.join(rows)}</tbody></table></div>"
                 if rows else f"<div class='table empty'>{empty}</div>")
        return (f"<h1>Sự cố</h1><form class=line method=get action=/><label>Mức<select name=level>{options}</select></label><label>Nguồn<select name=ai><option value=''>Tất cả</option>"
                f"<option value=1{' selected' if ai else ''}>Nghi do AI</option></select></label><label class=wide>Tìm IP, framework, dấu hiệu<input name=q value='{html.escape(words, quote=True)}'></label><button>Lọc</button></form>"
                f"<div id=live>{self.notices(csrf, '/')}{table}</div>")

    def incident(self, ident, csrf):
        d = next((d for d in self.store.incidents() if d["id"] == ident), None)
        if d is None:
            return None
        blocks, back = self.store.blocks(), f"/incident/{ident}"
        reason = f"{ident}: {max(d['findings'], key=lambda f: f['risk'])['title']}"

        def items(entities):
            out = []
            for ip in sorted((x[3:] for x in entities if x.startswith("ip:")), key=lambda ip: ip not in blocks)[:100]:
                why = self.store.protected(ip)
                action = (f"<span class=soft>Không chặn được: {e(why)}</span>" if why else self.button("/unblock", "Gỡ chặn", csrf, address=ip, back=back) if ip in blocks
                          else self.button("/block", "Chặn", csrf, address=ip, back=back, reason=reason))
                state = f" <span class=soft>trong danh sách chặn, còn {span(blocks[ip]['until'] - time.time())}</span>" if ip in blocks else ""
                out.append(f"<li><span><code>{e(ip, 60)}</code>{state}</span>{action}</li>")
            return f"<ul class=ips>{''.join(out)}</ul>" if out else ""

        # First the addresses with evidence of their own. One low finding, or a mere relation, is not a reason to cut someone off
        firm = {f["entity"] for f in d["findings"] if f["confidence"] != "low"} | {f"ip:{a}" for a in (*d["response"]["block"], *blocks)}
        foot, rest = items([x for x in d["entities"] if x in firm]), [x for x in d["entities"] if x.startswith("ip:") and x not in firm]
        if rest:
            related = items(rest) + (f"<p class=soft>Chỉ hiển thị 100 trên {len(rest)}.</p>" if len(rest) > 100 else "")
            foot += f"<details><summary>{len(rest)} địa chỉ liên quan <span class=soft>· chưa đủ bằng chứng riêng, xem kỹ trước khi chặn</span></summary>{related}</details>"
        return f"<p><a href=/>← Tất cả sự cố</a></p><div id=live>{self.notices(csrf, back)}{card(d, d['response']['block'], d['response']['why_not'], foot)}</div>"

    def blocked(self, csrf):
        now, control, status = time.time(), self.store.control(), self.store.status()
        applied = set(status.get("applied", ())) if status["alive"] and status.get("mode") == "on" else None
        rows = "".join(
            f"<tr><td><code>{e(a, 60)}</code></td><td class=num>{span(b['until'] - now)}</td><td class=num>{BY.get(b['by'], e(b['by'], 20))}</td><td class=why>{e(b['reason'] or '–')}</td>"
            f"<td>{'Có' if applied is not None and a in applied else 'Chưa'}</td><td class=do>{self.button('/unblock', 'Gỡ chặn', csrf, address=a, back='/blocks')}</td></tr>"
            for a, b in sorted(self.store.blocks(now).items(), key=lambda x: -x[1]["since"]))
        table = (f"<div class=table><table><thead><tr><th>Địa chỉ<th>Còn<th>Bởi<th>Lý do<th>Đã vào firewall<th></tr></thead><tbody>{rows}</tbody></table></div>" if rows
                 else "<div class='table empty'>Không chặn địa chỉ nào.</div>")
        free = "".join(f"<li><span><code>{e(a, 60)}</code> <span class=soft>còn {span(x['until'] - now)}</span></span>{self.button('/end-exemption', 'Bỏ miễn trừ', csrf, address=a, back='/blocks')}</li>"
                       for a, x in sorted(control["exempt"].items()))
        free = f"<h2 class=gap>Đang miễn trừ</h2><p class=soft>Vừa được gỡ chặn bằng tay, tự động sẽ không chặn lại cho tới khi hết hạn.</p><ul class=ips>{free}</ul>" if free else ""
        pause = "" if control["paused"] else self.button("/pause", "Tạm dừng tự động chặn", csrf, back="/blocks")
        form = (f"<form class=line method=post action=/block><input type=hidden name=csrf value='{csrf}'><input type=hidden name=back value=/blocks><label>Địa chỉ IP<input name=address required maxlength=45 autocomplete=off></label>"
                f"<label>Số giờ<input name=hours type=number min=1 max=8760 value={float(self.cfg.response['ttl_hours']):g}></label><label class=wide>Lý do<input name=reason maxlength=200></label><button class=stop>Chặn</button></form>")
        return (f"<h1>Đang chặn</h1>{form}<div id=live>{self.notices(csrf, '/blocks')}{table}{free}</div><h2 class=gap>Dừng</h2><div class=line>{pause}</div>"
                f"<details><summary>Khẩn cấp: gỡ tất cả</summary><p>Mọi địa chỉ được gỡ chặn, và tự động chặn tạm dừng cho tới khi bạn bật lại.</p>{self.button('/clear', 'Gỡ tất cả và tạm dừng', csrf, 'stop', back='/blocks')}</details>")

    def history(self, csrf):
        rows = "".join(f"<tr><td class=num>{moment(x.get('ts', 0))}</td><td class=num>{ACTIONS.get(x.get('action'), e(x.get('action', ''), 30))}</td><td><code>{e(x.get('address') or '–', 60)}</code></td>"
                       f"<td>{BY.get(x.get('by'), '–')}</td><td class=why>{e(' · '.join(str(v) for v in (x.get('incident'), x.get('reason')) if v) or '–')}</td></tr>" for x in self.store.audit())
        return "<h1>Nhật ký</h1><div id=live>" + (f"<div class=table><table><thead><tr><th>Lúc<th>Việc<th>Địa chỉ<th>Bởi<th>Chi tiết</tr></thead><tbody>{rows}</tbody></table></div>" if rows
                                                  else "<div class='table empty'>Chưa có thay đổi nào.</div>") + "</div>"

    # --- requests -------------------------------------------------------------------------------------------------------

    def handle(self, who, method, target, body="", cookie="", origin="", host=""):
        """(status, headers, body) for one request."""
        now, url = time.time(), urlsplit(target)
        path, query = url.path, {k: v[0] for k, v in parse_qs(url.query).items()}
        go = lambda where, **h: (303, {"Location": where, **h}, "")   # noqa: E731
        if method in ("GET", "HEAD") and path in ("/style.css", "/app.js"):
            return 200, {"Content-Type": "text/css; charset=utf-8" if path == "/style.css" else "text/javascript; charset=utf-8"}, STYLE if path == "/style.css" else SCRIPT
        sid, session = self.session(cookie, now)
        form = {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()} if method == "POST" else {}
        if method == "POST" and origin and urlsplit(origin).netloc != host:
            return 403, {}, self.page("Từ chối", "<h1>Từ chối</h1><p>Biểu mẫu được gửi từ một trang khác.</p>")
        if path == "/login":
            if method == "POST":
                sid = self.login(who, form.get("password", ""), now)
                if sid:
                    return go("/", **{"Set-Cookie": f"aw={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION}" + ("; Secure" if self.secure else "")})
                error = "Sai mật khẩu." if sid is None else "Thử sai quá nhiều lần. Hãy đợi năm phút."
                return 401 if sid is None else 429, {}, self.login_page(error)
            return go("/") if session else (200, {}, self.login_page())
        if not session:
            return go("/login")
        csrf = session["csrf"]
        if method == "POST":
            if not hmac.compare_digest(form.get("csrf", "").encode(), csrf.encode()):
                return 403, {}, self.page("Từ chối", "<h1>Từ chối</h1><p>Phiên đã đổi. Hãy tải lại trang rồi thử lại.</p>", csrf=csrf)
            return self.act(path, form, sid, csrf, go)
        page = {"/": lambda: self.home(query, csrf), "/blocks": lambda: self.blocked(csrf), "/audit": lambda: self.history(csrf)}.get(path)
        content = page() if page else self.incident(path[10:], csrf) if path.startswith("/incident/") else None
        if content is None:
            return 404, {}, self.page("Không tìm thấy", "<h1>Không tìm thấy</h1><p>Sự cố có thể đã được gộp vào sự cố khác, hoặc watch vừa khởi động lại. <a href=/>Về danh sách</a></p>", csrf=csrf)
        return 200, {}, self.page({"/": "Sự cố", "/blocks": "Đang chặn", "/audit": "Nhật ký"}.get(path, path[10:]), content, "/" if path.startswith("/incident/") else path, csrf)

    def act(self, path, form, sid, csrf, go):
        back = form.get("back", "/")
        back = back if back in ("/", "/blocks") or (back.startswith("/incident/AW-") and back[13:].isdigit()) else "/"          # never a way to another site
        try:
            if path == "/block":
                self.store.block(form.get("address", ""), "web", float(form["hours"]) if form.get("hours") else None, form.get("reason", ""))
            elif path == "/unblock":
                self.store.unblock(form.get("address", ""), "web")
            elif path == "/end-exemption":
                self.store.end_exemption(form.get("address", ""), "web")
            elif path in ("/pause", "/resume", "/clear"):
                getattr(self.store, path[1:])("web")
            elif path == "/logout":
                self.sessions.pop(sid, None)
                return go("/login", **{"Set-Cookie": "aw=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})
            else:
                return 404, {}, self.page("Không tìm thấy", "<h1>Không tìm thấy</h1>", csrf=csrf)
        except (Refused, ValueError) as error:
            text = str(error) if isinstance(error, Refused) else "Số giờ không hợp lệ."
            return 400, {}, self.page("Không thực hiện", f"<h1>Không thực hiện</h1><p>{e(text)}</p><p><a href='{back}'>Quay lại</a></p>", csrf=csrf)
        return go(back)

    def login_page(self, error=""):
        return self.page("Đăng nhập", f"<article class=login><h1>AgentWarden</h1>{f'<div class=note>{error}</div>' if error else ''}<form method=post action=/login><label for=p>Mật khẩu</label>"
                                      "<input id=p name=password type=password required autofocus autocomplete=current-password><button class=go>Đăng nhập</button></form></article>")


def load_password(folder):
    """AGENTWARDEN_PASSWORD, or the file dashboard-password in the state folder, made on first use. Returns (password, new)."""
    value = os.environ.get("AGENTWARDEN_PASSWORD")
    file = folder / "dashboard-password"
    new = False
    if not value:
        new = not file.exists()
        if new:
            write_atomic(file, secrets.token_urlsafe(18) + "\n", 0o600)
        value = file.read_text(encoding="utf-8").strip()
    if len(value) < 12:
        raise ValueError("mật khẩu dashboard phải có ít nhất 12 ký tự")
    return value, new


def make_server(board, host, port):
    proxies = Nets(["127.0.0.0/8", "::1/128"] if board.secure else [])           # whose word on the client's address counts, for the login limit

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version, timeout = "agentwarden", "", 15

        def _serve(self):
            try:
                size = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                size = -1
            if not 0 <= size <= MAX_BODY:
                status, headers, text = 413, {}, ""
            else:
                body = self.rfile.read(size).decode("utf-8", "replace") if size else ""
                try:
                    who = client_address(self.client_address[0], self.headers.get("X-Forwarded-For"), proxies)
                    status, headers, text = board.handle(who, self.command, self.path, body, self.headers.get("Cookie") or "",
                                                         self.headers.get("Origin") or "", self.headers.get("Host") or "")
                except (OSError, ValueError, KeyError) as error:             # a full disk or a damaged state file: say so, stay up
                    print(f"dashboard: {type(error).__name__}: {clean(str(error))}", file=sys.stderr, flush=True)
                    status, headers, text = 500, {}, board.page("Lỗi", "<h1>Không đọc hoặc ghi được thư mục trạng thái</h1><p>Xem chi tiết ở nơi chạy dashboard.</p>")
            data = text.encode()
            self.send_response(status)
            for k, v in {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin",
                         "Content-Security-Policy": "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
                         "Content-Length": str(len(data)), "Connection": "close", **headers}.items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
            self.close_connection = True

        do_GET = do_POST = do_HEAD = _serve

        def log_message(self, *args):
            pass

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        address_family = socket.AF_INET6 if ":" in host else socket.AF_INET

        def handle_error(self, request, client_address):
            pass

    return Server((host, port), Handler)


def serve(store, cfg, host, port, secure):
    if host not in ("127.0.0.1", "::1", "localhost") and not secure:
        raise ValueError("dashboard chỉ nghe ở loopback. Từ xa hãy dùng: ssh -L 8200:127.0.0.1:8200 máy-chủ, hoặc đặt sau reverse proxy HTTPS rồi thêm --behind-tls")
    password, new = load_password(store.dir)
    server = make_server(Dashboard(store, cfg, password, secure), host, port)
    print(f"dashboard: http://{'[' + host + ']' if ':' in host else host}:{server.server_address[1]}/", file=sys.stderr)
    print(f"mật khẩu {'mới tạo, ' if new else ''}ở {store.dir / 'dashboard-password'}" if not os.environ.get("AGENTWARDEN_PASSWORD") else "mật khẩu lấy từ AGENTWARDEN_PASSWORD", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
