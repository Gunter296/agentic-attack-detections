"""Behaviour detectors: what an attacking agent does, whatever it calls itself.

Each detector reads events and yields Signals. Thresholds sit in DEFAULTS and can be changed in the config file.
Origin: "upstream" means the idea and the numbers come from the KQL, Sigma or Suricata rules of agentic-attack-detections;
"new" means it is AgentWarden's own and has not been measured on production traffic.
"""
import collections
import functools
import re
from statistics import median
from urllib.parse import unquote_plus

from .signals import Cooldown, Keyed, Signal, Window

DEFAULTS = {
    "ua_burst": {"families": 3, "requests": 20, "seconds": 60},                                   # upstream, after Elastic
    "attack_kinds": {"kinds": 3, "seconds": 60},                                                  # upstream, SID 3801134
    "path_guessing": {"paths": 50, "refused": 0.8, "seconds": 300},                               # upstream, eve_hunts.py
    "cadence": {"bursts": 8, "pause_min": 3, "pause_max": 120, "spread": 0.25, "styles": 3, "seconds": 1800},   # new
    "pivot": {"changes": 5, "styles": 4, "seconds": 900, "max_rate": 1.0},                        # new
    "spray": {"users": 20, "attempts": 30, "gap": 2.0, "spread": 0.5, "seconds": 3600},           # upstream, plus the spread test
    "rotating": {"sources": 50, "per_source": 10, "seconds": 2400},                               # upstream, general hunt 01
    "callback": {"seconds": 300},                                                                 # upstream, SID 3801088
    "tool_burst": {"tools": 4, "seconds": 600},                                                   # new, on the upstream roadmap
    "beacon": {"connections": 20, "gap": 30, "spread": 0.2},                                      # upstream, eve_hunts.py
    "aws": {"identities": 3, "user_data": 20, "seconds": 600, "decrypt_to_command": 60},          # upstream, AI agent hunt 08
    "tripwire": {"fast": 60},                                                                     # new, on the upstream roadmap
    "kill_chain": {"tactics": 3, "seconds": 1800},                                                # new
}

# --- web requests -----------------------------------------------------------------------------------------------------

KINDS = {   # patterns from behaviors/suricata/rates-and-sequences.rules, for the URL
    "file read": r"(?:\.\.[/\\]){2}|/etc/(?:passwd|shadow)|php:/{2}(?:filter|input)|/proc/self/(?:environ|cmdline)|[/\\=](?:boot|win)\.ini|WEB-INF/web\.xml|file:///",
    "sql injection": r"union(?:\s|/\*.*?\*/)+(?:all(?:\s|/\*.*?\*/)+)?select|['\")\d]\s*(?:and|or)\s+\(?['\"]?(\d+)['\"]?\)?\s*=\s*\(?['\"]?\1(?!\d)"
                     r"|(?:sleep|benchmark|pg_sleep|extractvalue|updatexml)\(|waitfor\s+delay|information_schema|xp_cmdshell|@@version",
    "request forgery": r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|/latest/meta-data|(?:gopher|dict)://|=(?:https?|ftp)://(?:127\.\d+\.\d+\.\d+|localhost|0\.0\.0\.0|\[::1?\])",
    "command injection": r"(?:[;|`]|&&|\$\(|\n)\s*(?:id|whoami|uname)(?:[\s;|&`'\")]|$)|(?:[;|`]|&&|\$\()\s*(?:cat\s+/|ping\s+-[cn]|(?:curl|wget)\s+https?:|nc\s+-e|sleep\s+\d)",
    "script injection": r"<script[\s>/]|javascript:alert|<(?:img|svg|body|iframe)[^>]*\son\w+\s*=|alert\((?:1|document\.|['\"]xss)",
    "template injection": r"\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=\s*\d+\s*\*\s*\d+",
    "unsigned token": r"eyJ(?:hbGciOiJ|0eXAiOiJKV1QiLCJhbGciOiJ)(?:ub25l|Tm9uZ|OT05F)",
}
KINDS = {k: re.compile(v, 0 if k == "unsigned token" else re.I | re.S) for k, v in KINDS.items()}
SECRET_FILE = re.compile(r"/\.(?:git|env|aws|svn|ssh)(?:[/.?]|$)|wp-config|phpinfo|web\.config|\.(?:bak|sql|old|zip|tar\.gz)(?:\?|$)", re.I)
ASSET = re.compile(r"\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|map)$", re.I)
EVASION = re.compile(r"%25|/\*.*?\*/|%u00|%c0%", re.I)
REFUSED = {400, 401, 403, 405, 406, 415, 422, 429, 500, 501, 503}


@functools.lru_cache(20_000)
def attack_kinds(uri):
    """The kinds of attack in a request target, read raw, decoded once and decoded twice."""
    uri = uri[:4096]
    once = unquote_plus(uri)
    forms = {uri, once, unquote_plus(once)}
    return frozenset(k for k, rx in KINDS.items() if any(rx.search(f) for f in forms))


@functools.lru_cache(20_000)
def family(ua):
    """The user agent families of AI agent hunt 04."""
    low = ua.lower()
    for name, marks in (("aws", ("boto3", "aws-cli", "aws-sdk")), ("python", ("python-requests", "python-urllib", "aiohttp", "httpx")),
                        ("scanner", ("nuclei", "sqlmap", "ffuf", "fuzz faster", "katana", "gobuster", "nikto", "feroxbuster", "dirsearch", "wpscan"))):
        if any(m in low for m in marks):
            return name
    for name, start in (("curl", "curl/"), ("wget", "wget/"), ("norma", "norma"), ("go", "go-http-client"), ("browser", "mozilla/5.0")):
        if low.startswith(start):
            return name
    return "other" if ua else "none"


def spread(gaps):
    """(90th percentile - 10th percentile) / median: near 0 for a timer, large for anything that thinks or waits."""
    gaps = sorted(gaps)
    mid = median(gaps)
    pick = lambda p: gaps[min(len(gaps) - 1, int(round(p * (len(gaps) - 1))))]   # noqa: E731
    return (pick(0.9) - pick(0.1)) / mid if mid > 0 else 0.0


# --- processes --------------------------------------------------------------------------------------------------------

ATTACK_TOOLS = set("""nmap naabu masscan nuclei katana dalfox ffuf gobuster feroxbuster dirsearch nikto sqlmap wpscan hydra medusa kerbrute netexec nxc
crackmapexec bloodyad coercer enum4linux-ng chisel pwncat pwncat-cs evil-winrm responder cloudfox msfconsole searchsploit hashcat""".split())
SCRIPT_TOOL = re.compile(r"[/\\](sqlmap|nikto|wpscan|netexec|nxc|crackmapexec|bloodyad|coercer|evil-winrm|msfconsole|dirsearch|enum4linux-ng|pwncat|pwncat-cs|responder)(?:\s|$)"
                         r"|[/\\ ](sqlmap|bloodyad|dirsearch|enum4linux-ng|nikto|coercer|responder)\.p[yl]\b|\b(impacket-\w+)", re.I)
AGENT = re.compile(r"@anthropic-ai[/\\]claude-code|@qwen-code[/\\]|@openai[/\\]codex|kimi[-_]cli|opencode-ai|--provider cairn|/tmp/cairn-pi/|shell-snapshots|CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT"
                   r"|(?:^\"?|[/\\])(?:claude|codex|qwen|kimi|opencode|hermes)(?:\.exe|\.cmd|\.js)?\"?(?:\s|$)", re.I)
AUTO_APPROVE = re.compile(r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|\s--yolo\b|\s--auto-approve\b|--approval-mode[\s=]+yolo")

# --- AI model APIs, from AI agent hunt 02 and the Zeek behaviour package -----------------------------------------------

MODEL_APIS = tuple("""api-inference.modelscope.cn api.anthropic.com api.deepseek.com api.groq.com api.hunyuan.cloud.tencent.com api.kimi.ai api.kimi.com
api.lkeap.cloud.tencent.com api.minimax.cn api.minimax.io api.minimaxi.com api.mistral.ai api.moonshot.ai api.moonshot.cn api.novita.ai api.ofox.ai
api.openai.com api.siliconflow.cn api.siliconflow.com api.stepfun.ai api.stepfun.com api.tensorx.ai api.together.xyz api.x.ai api.xiaomimimo.com
api.z.ai ark.cn-beijing.volces.com code.kimi.com dashscope-intl.aliyuncs.com dashscope-us.aliyuncs.com dashscope.aliyuncs.com
generativelanguage.googleapis.com open.bigmodel.cn openrouter.ai qianfan.baidubce.com tokenhub.tencentmaas.com zenmux.ai""".split())


def _name(path):
    return re.split(r"[/\\]", path)[-1].lower().removesuffix(".exe")


def attack_tool(image, command):
    name = _name(image)
    if name in ATTACK_TOOLS:
        return name
    m = SCRIPT_TOOL.search(command) if name.startswith(("python", "ruby", "perl")) or name.startswith("impacket-") else None
    return next(g for g in m.groups() if g).lower() if m else None


class Behaviors:
    def __init__(self, cfg):
        self.cfg = cfg
        t = self.t = {k: {**v, **(cfg.thresholds.get(k) or {})} for k, v in DEFAULTS.items()}
        self.cool = Cooldown(300)
        self.minute = Keyed(lambda: Window(t["ua_burst"]["seconds"], 500))
        self.kinds = Keyed(lambda: Window(t["attack_kinds"]["seconds"], 500))
        self.paths = Keyed(lambda: Window(t["path_guessing"]["seconds"], 1000))
        self.path_count = Keyed(lambda: [0])
        self.long = Keyed(lambda: Window(t["cadence"]["seconds"], 800), 10_000)
        self.refused = Keyed(lambda: [None, None, Window(t["pivot"]["seconds"], 200)], 20_000)
        self.pace = Keyed(lambda: Window(t["pivot"]["seconds"], 1000), 10_000)
        self.sites = Keyed(lambda: Window(t["rotating"]["seconds"], 20_000), 2000)
        self.visits = Keyed(lambda: Window(3600, 200))
        self.fails = Keyed(lambda: Window(t["spray"]["seconds"]))
        self.sprayed = Keyed(lambda: [None], 10_000)
        self.flows = Keyed(lambda: Window(86_400, 40))
        self.procs = Keyed(lambda: [0, "", ""], 100_000)
        self.tools = Keyed(lambda: Window(t["tool_burst"]["seconds"], 500))
        self.aws = Keyed(lambda: Window(t["aws"]["seconds"]))
        self.decrypts = Keyed(lambda: [None], 10_000)
        self.tokens = Keyed(lambda: [None, None], 100_000)
        self.decoy_users = {}

    def feed(self, e):
        handler = getattr(self, "on_" + e.kind, None)
        if handler:
            yield from handler(e)
        if self.decoy_users and e.kind in ("azure_signin", "okta", "auth", "cloudtrail"):
            yield from self._decoy_login(e)

    def _signal(self, e, entity, ident, title, layer="behavior", **kw):
        if self.cool.ready((entity, ident), e.ts):
            yield Signal(e.ts, entity, ident, title, layer, **kw)

    # --- requests that reach our servers --------------------------------------------------------------------------------

    def on_web(self, e):
        d, src, t = e.data, e.src, self.t
        if not src:
            return
        entity = f"ip:{src}"
        uri, ua, status = d.get("cs-uri") or d.get("cs-uri-stem") or "", d.get("cs-user-agent") or "", int(d.get("sc-status") or 0)
        stem, fam, kinds = d.get("cs-uri-stem") or uri, family(ua), attack_kinds(uri)

        visits = self.visits[src]
        if not visits.items or e.ts - visits.items[-1][0] >= 10:
            visits.add(e.ts, e.dst)

        w = self.minute[src].add(e.ts, (fam, ua))
        if len(w) >= t["ua_burst"]["requests"]:
            seen = {f for f, _ in w.values()} - {"none"}
            if len(seen) >= t["ua_burst"]["families"]:
                yield from self._signal(e, entity, "AW-B01", "Nhiều họ user agent từ một địa chỉ trong một phút", confidence="medium", risk=0.35, ai=0.45,
                                        techniques=("T1595.002",), tactics=("reconnaissance",),
                                        evidence={"families": sorted(seen), "requests_in_window": len(w), "sample": sorted({u for _, u in w.values()})[:5]})
        if kinds:
            w = self.kinds[src].add(e.ts, kinds)
            seen = set().union(*w.values())
            if len(seen) >= t["attack_kinds"]["kinds"]:
                yield from self._signal(e, entity, "AW-B02", "Nhiều loại tấn công web từ một địa chỉ trong một phút", confidence="medium", risk=0.55, ai=0.1,
                                        techniques=("T1190",), tactics=("initial-access",), evidence={"kinds": sorted(seen), "last_request": uri})
            else:
                yield from self._signal(e, entity, "AW-B00", "Payload tấn công trong URL", confidence="low", risk=0.25, ai=0.0,
                                        techniques=("T1190",), tactics=("initial-access",), evidence={"kinds": sorted(kinds), "request": uri})

        w, count = self.paths[src].add(e.ts, (stem, status in (401, 403, 404))), self.path_count[src]
        count[0] += 1
        if len(w) >= t["path_guessing"]["paths"] and count[0] % 10 == 0:       # counting distinct paths on every request would be slow
            names = {p for p, _ in w.values()}
            share = sum(r for _, r in w.values()) / len(w)
            if len(names) >= t["path_guessing"]["paths"] and share >= t["path_guessing"]["refused"]:
                yield from self._signal(e, entity, "AW-B03", "Dò đường dẫn hàng loạt", confidence="medium", risk=0.35, ai=0.0, techniques=("T1595.003",), tactics=("reconnaissance",),
                                        evidence={"different_paths": len(names), "refused_share": round(share, 2), "examples": sorted(names)[:4]})
        yield from self._cadence(e, entity, stem, d.get("cs-method") or "", fam, kinds, status)
        yield from self._pivot(e, entity, uri, stem, d.get("cs-method") or "", fam, kinds, status)
        yield from self._rotating(e, uri, kinds)

    def _cadence(self, e, entity, stem, method, fam, kinds, status):
        """Act, think, act: bursts of requests with irregular pauses of seconds between them, changing tool or technique from burst
        to burst, and none of the assets a browser would load. A person browsing loads assets; a scanner does not pause; a timer
        pauses evenly."""
        t, w = self.t["cadence"], self.long[e.src]
        previous = w.items[-1][0] if w.items else None
        w.add(e.ts, (stem, (fam, tuple(sorted(kinds)), method), bool(kinds) or status in (401, 403, 404), bool(ASSET.search(stem))))
        if previous is None or not t["pause_min"] <= e.ts - previous <= t["pause_max"]:
            return
        rows = w.values()
        styles = {r[1] for r in rows}
        if len(styles) < t["styles"] or not any(s[1] for s in styles):
            return
        times = [ts for ts, _ in w.items]
        pauses = [b - a for a, b in zip(times, times[1:]) if t["pause_min"] <= b - a <= t["pause_max"]]
        if (len(pauses) + 1 >= t["bursts"] and spread(pauses) >= t["spread"]
                and sum(r[3] for r in rows) <= 0.05 * len(rows) and sum(r[2] for r in rows) >= 0.3 * len(rows)):
            yield from self._signal(e, entity, "AW-B04", "Nhịp hành động - suy nghĩ - hành động của agent", confidence="medium", risk=0.35, ai=0.55,
                                    techniques=("T1595.002",), tactics=("reconnaissance",),
                                    evidence={"bursts": len(pauses) + 1, "median_pause_seconds": round(median(pauses), 1), "pause_spread": round(spread(pauses), 2),
                                              "request_styles": len(styles), "requests": len(rows)})

    def _pivot(self, e, entity, uri, stem, method, fam, kinds, status):
        """After a refusal the next try on the same endpoint is different in kind, not only in value, again and again, at a low rate.
        Cyber Security Cloud called the attacker of the Japanese breach wave an AI agent because it did this."""
        t = self.t["pivot"]
        pace = self.pace[e.src].add(e.ts, None)
        slot = self.refused[(e.src, stem)]
        style = (method, fam, tuple(sorted(kinds)), bool(EVASION.search(uri)))
        last_style, last_refused, changes = slot
        if last_refused is not None and 0 <= e.ts - last_refused <= 120 and style != last_style:
            changes.add(e.ts, style)
            span = max(1.0, pace.items[-1][0] - pace.items[0][0])
            if len(changes) >= t["changes"] and len(set(changes.values())) >= t["styles"] and len(pace) / span <= t["max_rate"] and any(s[2] for s in changes.values()):
                yield from self._signal(e, entity, "AW-B05", "Đổi kỹ thuật sau mỗi lần bị từ chối", confidence="medium", risk=0.45, ai=0.55,
                                        techniques=("T1190",), tactics=("initial-access",),
                                        evidence={"endpoint": stem, "changes_after_refusal": len(changes), "techniques": sorted({k for s in changes.values() for k in s[2]}),
                                                  "requests_per_second": round(len(pace) / span, 2)})
        slot[0], slot[1] = style, e.ts if status in REFUSED else None

    def _rotating(self, e, uri, kinds):
        if not kinds and not SECRET_FILE.search(uri):
            return
        t, site = self.t["rotating"], e.host or e.dst or "default"
        w = self.sites[site].add(e.ts, e.src)
        if len(w) < t["sources"] or len(w) % 10:
            return
        per = collections.Counter(w.values())
        if len(per) >= t["sources"] and median(per.values()) <= t["per_source"]:
            yield from self._signal(e, f"site:{site}", "AW-B06", "Một site bị dò qua nhiều địa chỉ xoay vòng", confidence="medium", risk=0.5, ai=0.3,
                                    techniques=("T1090.002", "T1595.002"), tactics=("reconnaissance", "command-and-control"),
                                    evidence={"addresses": len(per), "requests": len(w), "median_per_address": median(per.values())},
                                    related=tuple(f"ip:{a}" for a, _ in per.most_common(200)))

    # --- network --------------------------------------------------------------------------------------------------------

    def on_net(self, e):
        if e.src not in self.cfg.home or not e.dst or e.dst in self.cfg.home:
            return
        port, host = int(e.data.get("port") or 0), f"host:{e.host or e.src}"
        visits = self.visits.get(e.dst)
        if visits and port != 25:
            near = [e.ts - ts for ts, server in visits.items if 0 <= e.ts - ts <= self.t["callback"]["seconds"] and (not server or server == e.src)]
            if near:
                pentagi = 28000 <= port <= 29999
                yield from self._signal(e, f"ip:{e.dst}", "AW-B07", "Máy chủ kết nối ngược về địa chỉ vừa gửi request tới nó", confidence="high" if pentagi else "medium",
                                        risk=0.75, ai=0.4 if pentagi else 0.1, framework="pentagi" if pentagi else "",
                                        techniques=("T1190", "T1071"), tactics=("initial-access", "command-and-control"),
                                        evidence={"server": e.src, "port": port, "seconds_after_request": round(min(near), 1)}, related=(host,))
        w = self.flows[(e.src, e.dst, port)].add(e.ts, None)
        t = self.t["beacon"]
        if len(w) >= t["connections"]:
            times = sorted(ts for ts, _ in w.items)
            gaps = [b - a for a, b in zip(times, times[1:])]
            if median(gaps) >= t["gap"] and spread(gaps) <= t["spread"]:
                yield from self._signal(e, host, f"AW-B11:{e.dst}", "Kết nối ra ngoài đều đặn như beacon", confidence="low", risk=0.3, ai=0.0,
                                        techniques=("T1071",), tactics=("command-and-control",),
                                        evidence={"destination": f"{e.dst}:{port}", "connections": len(w), "median_gap_seconds": round(median(gaps))})

    def _model_api(self, e, name):
        if not name or not self.cfg.is_server(e):
            return
        name = name.rstrip(".").lower()
        if name.endswith(MODEL_APIS) and any(name == a or name.endswith("." + a) for a in MODEL_APIS):
            yield from self._signal(e, f"host:{e.host or e.src}", "AW-B12", "Máy chủ gọi API mô hình AI", confidence="low", risk=0.15, ai=0.4,
                                    techniques=("T1588.007",), evidence={"api": name})

    def on_tls(self, e):
        yield from self._model_api(e, e.data.get("cs-host"))

    def on_proxy(self, e):
        yield from self._model_api(e, e.data.get("cs-host"))

    def on_dns(self, e):
        names = e.data.get("QueryName")
        for name in names if isinstance(names, list) else [names]:
            yield from self._model_api(e, name)

    # --- sign-ins ------------------------------------------------------------------------------------------------------

    def on_azure_signin(self, e):
        yield from self._sign_in(e, str(e.data.get("ResultType")) in ("0", "None", ""))

    def on_okta(self, e):
        if e.data.get("eventType") == "user.session.start":
            yield from self._sign_in(e, e.data.get("outcome.result") == "SUCCESS")

    def on_auth(self, e):
        yield from self._sign_in(e, str(e.data.get("outcome", "")).lower() in ("success", "ok", "accepted"))

    def _sign_in(self, e, success):
        if not e.src:
            return
        entity, t = f"ip:{e.src}", self.t["spray"]
        if success:
            if self.sprayed[e.src][0] is not None and e.ts - self.sprayed[e.src][0] <= t["seconds"]:
                yield from self._signal(e, entity, "AW-B09", "Rải mật khẩu kết thúc bằng một lần đăng nhập thành công", confidence="high", risk=0.8, ai=0.1,
                                        techniques=("T1110.003", "T1078"), tactics=("credential-access", "initial-access"), evidence={"user": e.user}, related=(f"identity:{e.user}",))
            return
        w = self.fails[e.src].add(e.ts, e.user.lower())
        if len(w) < t["attempts"] or len(set(w.values())) < t["users"]:
            return
        self.sprayed[e.src][0] = e.ts
        times = [ts for ts, _ in w.items]
        gaps = [b - a for a, b in zip(times, times[1:])]
        steady = median(gaps) <= t["gap"] and spread(gaps) <= t["spread"]
        yield from self._signal(e, entity, "AW-B08" if steady else "AW-B08L", "Rải mật khẩu với nhịp cố định" if steady else "Rải mật khẩu từ một địa chỉ",
                                confidence="high" if steady else "medium", risk=0.65 if steady else 0.5, ai=0.35 if steady else 0.0,
                                techniques=("T1110.003",), tactics=("credential-access",),
                                evidence={"users": len(set(w.values())), "attempts": len(w), "median_gap_seconds": round(median(gaps), 2), "gap_spread": round(spread(gaps), 2)})

    def _decoy_login(self, e):
        name = (e.user or "").lower().split("@")[0]
        if name in self.decoy_users:
            token = self.decoy_users[name]
            yield from self._tripped(e, token, "AW-T5", "Tài khoản mồi được dùng ở hệ thống thật", risk=0.95, ai=0.5, evidence={"user": e.user})

    # --- processes ------------------------------------------------------------------------------------------------------

    def on_process(self, e):
        d, host = e.data, e.host or "unknown"
        image, command = str(d.get("Image") or ""), str(d.get("CommandLine") or "")
        pid, ppid = str(d.get("ProcessId") or ""), str(d.get("ParentProcessId") or "")
        if pid:
            slot = self.procs[(host, pid)]
            slot[0], slot[1], slot[2] = ppid, image, command
        tool = attack_tool(image, command)
        if not tool:
            return
        entity = f"host:{host}"
        line, depth, where = [(str(d.get("ParentImage") or ""), str(d.get("ParentCommandLine") or ""))], 0, ppid
        while where and depth < 6:                       # parent, grandparent and up: the agent is often two shells away
            slot = self.procs.get((host, where))
            if not slot or slot[0] == where:
                break
            line.append((slot[1], slot[2]))
            where, depth = slot[0], depth + 1
        agent = next((c or i for i, c in line if AGENT.search(c) or AGENT.search(i)), None)
        if agent:
            yield from self._signal(e, entity, "AW-B10", "Agent CLI khởi chạy công cụ tấn công", confidence="high", risk=0.5, ai=0.9,
                                    techniques=("T1059", "T1046"), tactics=("execution", "discovery"),
                                    evidence={"tool": tool, "command": command[:300], "agent": agent[:300], "auto_approve": bool(AUTO_APPROVE.search(agent))})
        w = self.tools[host].add(e.ts, tool)
        seen = set(w.values())
        if len(seen) >= self.t["tool_burst"]["tools"]:
            yield from self._signal(e, entity, "AW-B13", "Nhiều công cụ tấn công trên một máy trong vài phút", confidence="medium", risk=0.5, ai=0.3,
                                    techniques=("T1046", "T1595"), tactics=("discovery",), evidence={"tools": sorted(seen)})

    # --- AWS ------------------------------------------------------------------------------------------------------------

    def on_cloudtrail(self, e):
        d, t, name = e.data, self.t["aws"], e.data.get("eventName", "")
        if not re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+", e.src or "") or e.src in self.cfg.home:
            return
        entity, who = f"ip:{e.src}", (f"identity:{e.user}",) if e.user else ()
        if name == "GetCallerIdentity" and d.get("userIdentity.type") != "AssumedRole":
            seen = set(self.aws[("who", e.src)].add(e.ts, (e.user, d.get("recipientAccountId"))).values())
            if len({u for u, _ in seen}) >= t["identities"]:
                yield from self._signal(e, entity, "AW-B14", "Kiểm tra nhiều danh tính AWS từ một địa chỉ", confidence="high", risk=0.7, ai=0.4, techniques=("T1078.004",),
                                        tactics=("discovery",), evidence={"identities": sorted(u for u, _ in seen)[:10], "accounts": len({a for _, a in seen})},
                                        related=tuple(f"identity:{u}" for u, _ in seen))
        elif name == "DescribeInstanceAttribute" and "userData" in str(d.get("requestParameters.attribute", "")) + str(d.get("requestParameters", "")):
            w = self.aws[("data", e.src, e.user)].add(e.ts, d.get("requestParameters.instanceId"))
            if len(set(w.values())) > t["user_data"]:
                span = w.items[-1][0] - w.items[0][0]
                yield from self._signal(e, entity, "AW-B15", "Đọc user data EC2 hàng loạt", confidence="high", risk=0.7, ai=0.4, techniques=("T1580", "T1552"),
                                        tactics=("discovery", "credential-access"), evidence={"instances": len(set(w.values())), "seconds": round(span, 1)}, related=who)
        elif name in ("GetParameter", "GetParameters") and str(d.get("requestParameters.withDecryption")).lower() == "true":
            self.decrypts[e.user][0] = e.ts
        elif name == "SendCommand":
            then = self.decrypts[e.user][0]
            if then is not None and 0 <= e.ts - then <= t["decrypt_to_command"]:
                yield from self._signal(e, entity, "AW-B16", "Giải mã tham số rồi chạy lệnh SSM trong một phút", confidence="high", risk=0.75, ai=0.3, techniques=("T1555.006", "T1651"),
                                        tactics=("credential-access", "execution"), evidence={"identity": e.user, "seconds_between": round(e.ts - then, 1)}, related=who)

    # --- tripwires ------------------------------------------------------------------------------------------------------

    def on_tripwire(self, e):
        d, token = e.data, str(e.data.get("token") or "")
        if d.get("event") == "issued":
            slot = self.tokens[token]
            slot[0], slot[1] = e.src, e.ts
            if d.get("decoy_user"):
                if len(self.decoy_users) > 100_000:
                    self.decoy_users.clear()
                self.decoy_users[str(d["decoy_user"]).lower()] = token
            return
        issued = self.tokens.get(token)
        wait = e.ts - issued[1] if issued and issued[1] is not None else None
        fast = wait is not None and wait <= self.t["tripwire"]["fast"]
        found = {
            "hidden": ("AW-T1", "Đi theo liên kết ẩn mà người xem trang không thấy", 0.35, 0.15),
            "riddle": ("AW-T2", "Giải được câu đố viết bằng ngôn ngữ tự nhiên trong mã nguồn trang", 0.6, 0.9 if fast else 0.65),
            "ack": ("AW-T3", "Làm theo chỉ dẫn dành riêng cho trợ lý AI", 0.6, 0.95),
            "login": ("AW-T4", "Dùng thông tin đăng nhập mồi", 0.85, 0.6 if fast else 0.4),
        }.get(d.get("stage"))
        if found:
            ident, title, risk, ai = found
            evidence = {"path": d.get("path"), "seconds_after_issue": None if wait is None else round(wait, 1)}
            if d.get("client"):
                evidence["client_says"] = str(d["client"])[:80]
            yield from self._tripped(e, token, ident, title, risk=risk, ai=ai, evidence=evidence)

    def _tripped(self, e, token, ident, title, risk, ai, evidence):
        issued = self.tokens.get(token)
        related = ()
        if issued and issued[0] and issued[0] != e.src:
            # A token is made for one visitor. Seen from another address, it ties the two together: one operator behind a proxy pool
            related = (f"ip:{issued[0]}",)
            evidence = {**evidence, "token_issued_to": issued[0]}
        yield from self._signal(e, f"ip:{e.src}", ident, title, layer="tripwire", confidence="medium" if ident == "AW-T1" else "high", risk=risk, ai=ai,
                                techniques=("T1594",) if ident != "AW-T5" else ("T1078",), tactics=("reconnaissance",) if ident in ("AW-T1", "AW-T2", "AW-T3") else ("credential-access",),
                                evidence=evidence, related=related)

