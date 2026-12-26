"""Log lines in, normalised events out.

One Event is one thing that happened. `data` uses the field names the Sigma rules use (cs-user-agent, CommandLine, ...),
so the same dictionary feeds the signature engine and the behaviour detectors.

Formats, found from the content: nginx/Apache combined, Suricata eve.json, Zeek JSON (http, dns, conn, ssl), Sysmon JSON,
ModSecurity audit log in JSON,
CloudTrail, Entra ID sign-ins, Okta, AI gateway requests, AgentWarden's own tripwire log, and already normalised JSON.
"""
import datetime as dt
import gzip
import heapq
import ipaddress
import json
import re
import sys
from dataclasses import dataclass, field

MAX_LINE = 1_000_000         # an attacker writes part of every web log line: never hold or parse an endless one


@dataclass
class Event:
    ts: float
    kind: str                # web proxy dns tls net process file registry cloudtrail azure_signin azure_activity okta llm alert tripwire
    src: str = ""
    dst: str = ""
    host: str = ""
    user: str = ""
    product: str = ""        # linux, windows or macos when known
    data: dict = field(default_factory=dict)


class Nets:
    """Membership in a list of networks, cached."""

    def __init__(self, nets):
        self.nets = [ipaddress.ip_network(str(n), strict=False) for n in nets]
        self.seen = {}

    def __contains__(self, address):
        hit = self.seen.get(address)
        if hit is None:
            try:
                ip = ipaddress.ip_address(address)
                hit = any(ip.version == n.version and ip in n for n in self.nets)
            except ValueError:
                hit = False
            if len(self.seen) > 100_000:
                self.seen.clear()
            self.seen[address] = hit
        return hit


def parse_time(value):
    """Seconds since 1970 from the timestamp styles the supported logs use. None when it cannot be read."""
    if isinstance(value, bool) or value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        seconds = value / 1000 if value > 1e11 else float(value)
        return seconds if 0 <= seconds < 1e11 else None              # also drops nan and inf
    text = str(value).strip()
    try:
        return parse_time(float(text))
    except ValueError:
        pass
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)                      # Azure writes seven decimals
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text).replace("Z", "+00:00")
    text = re.sub(r"\.(\d{1,5})(?=[+-]|$)", lambda m: "." + m.group(1).ljust(6, "0"), text)
    try:
        t = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    return (t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)).timestamp()


# --- web server access logs -------------------------------------------------------------------------------------------

Q = r'"((?:[^"\\]|\\.)*)"'
COMBINED = re.compile(r'^(?:(?P<vhost>[\w.\-]+(?::\d+)?) )?(?P<ip>[0-9a-fA-F:.]+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
                      + Q + r' (?P<status>\d{3}) (?P<size>\d+|-)(?: ' + Q + " " + Q + r')?(?: ' + Q + r')?')
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
CLF = re.compile(r"(\d+)/(\w{3})/(\d{4}):(\d+):(\d+):(\d+) ([+-])(\d\d)(\d\d)")


def _clf_time(text):
    m = CLF.match(text)
    if not m or m.group(2) not in MONTHS:
        return None
    d, mon, y, hh, mm, ss, sign, oh, om = m.groups()
    try:
        utc = dt.datetime(int(y), MONTHS[mon], int(d), int(hh), int(mm), int(ss), tzinfo=dt.timezone.utc).timestamp()
    except ValueError:
        return None
    return utc - (1 if sign == "+" else -1) * (int(oh) * 3600 + int(om) * 60)


def _unescape(text):
    """nginx writes a quote as \\x22 and Apache as \\". Read both."""
    if "\\" not in text:
        return text
    return re.sub(r"\\x([0-9A-Fa-f]{2})|\\([\"\\])", lambda m: chr(int(m.group(1), 16)) if m.group(1) else m.group(2), text)


def plain(address):
    """::ffff:192.0.2.1, as a server that listens on IPv6 logs an IPv4 client, is 192.0.2.1."""
    if address[:7].lower() != "::ffff:":
        return address
    try:
        return str(ipaddress.ip_address(address).ipv4_mapped or address)
    except ValueError:
        return address


def client_address(peer, forwarded, trusted):
    """The client behind trusted proxies. X-Forwarded-For is read from the right and only while the hop before it is
    trusted: several frameworks tell their agents to forge that header, so a value from anyone else is ignored."""
    address = plain(peer)
    for hop in reversed([h.strip() for h in (forwarded or "").split(",") if h.strip() and h.strip() != "-"]):
        if address not in trusted:
            break
        try:
            address = plain(str(ipaddress.ip_address(hop)))
        except ValueError:
            break
    return address


def web_event(ts, src, host, method, uri, status, ua, referer="", dst="", user="", size=0, kind="web", scheme="http"):
    ua = "" if ua in (None, "-") else ua
    if kind == "proxy":
        full = uri if "://" in uri else f"{scheme}://{host}{uri}"
        data = {"cs-method": method, "c-uri": full, "cs-host": host, "c-useragent": ua, "sc-status": status}
    else:
        stem, _, query = uri.partition("?")
        data = {"cs-method": method, "cs-uri-stem": stem, "cs-uri-query": query, "cs-uri": uri, "cs-host": host,
                "cs-user-agent": ua, "cs-referer": "" if referer in (None, "-") else referer, "sc-status": status, "sc-bytes": size}
    # For an outbound request the machine that acts is src; the Host header names where it went
    return Event(ts, kind, src=src, dst=dst, host=host if kind == "web" else "", user="" if user == "-" else user, data=data)


def parse_combined(line, cfg):
    m = COMBINED.match(line)
    if not m:
        return None
    ts = _clf_time(m.group("time"))
    if ts is None:
        return None
    request, referer, ua, forwarded = (_unescape(m.group(i) or "") for i in (5, 8, 9, 10))
    parts = request.split(" ")
    method, uri = (parts[0], " ".join(parts[1:-1]) if len(parts) > 2 else parts[1]) if len(parts) >= 2 else ("", request)
    size = m.group("size")
    return web_event(ts, client_address(m.group("ip"), forwarded, cfg.trusted), (m.group("vhost") or cfg.site).split(":")[0], method, uri,
                     int(m.group("status")), ua, referer, user=m.group("user"), size=int(size) if size.isdigit() else 0)


# --- JSON logs --------------------------------------------------------------------------------------------------------

def _text(value):
    return value if isinstance(value, str) else "" if value is None else str(value)


def _flat(obj, prefix="", out=None, depth=0):
    """{'a': {'b': 1}} -> {'a.b': '1'}, the names the cloud rules use. Keeps the first 400 values."""
    out = {} if out is None else out
    for k, v in obj.items():
        if len(out) >= 400:
            break
        name = prefix + str(k)
        if isinstance(v, dict) and depth < 6:
            _flat(v, name + ".", out, depth + 1)
            if depth:
                out[name] = json.dumps(v, ensure_ascii=False)
        elif isinstance(v, list):
            out[name] = json.dumps(v, ensure_ascii=False)
        elif v is not None:
            out[name] = str(v)
    return out


def _direction(src, dst, cfg):
    """web when a request reaches one of our servers, proxy when one of our hosts makes it."""
    return "proxy" if src in cfg.home and dst not in cfg.home else "web"


def parse_eve(o, cfg):
    ts, src, dst, what = parse_time(o.get("timestamp")), _text(o.get("src_ip")), _text(o.get("dest_ip")), o["event_type"]
    if ts is None:
        return None
    if what == "http":
        h = o.get("http") or {}
        return web_event(ts, client_address(src, h.get("xff"), cfg.trusted), _text(h.get("hostname")), _text(h.get("http_method")), _text(h.get("url")),
                         h.get("status") or 0, h.get("http_user_agent"), h.get("http_refer"), dst=dst, size=h.get("length") or 0, kind=_direction(src, dst, cfg))
    if what == "dns":
        d = o.get("dns") or {}
        if d.get("type") not in ("query", "request"):
            return None
        names = [d["rrname"]] if d.get("rrname") else [q.get("rrname", "") for q in d.get("queries") or []]
        return Event(ts, "dns", src=src, dst=dst, data={"QueryName": names[0] if len(names) == 1 else names}) if names else None
    if what == "tls":
        sni = _text((o.get("tls") or {}).get("sni"))
        return Event(ts, "tls", src=src, dst=dst, data={"cs-host": sni}) if sni else None
    if what == "flow":
        f = o.get("flow") or {}
        return Event(parse_time(f.get("start")) or ts, "net", src=src, dst=dst,
                     data={"port": o.get("dest_port") or 0, "proto": _text(o.get("proto")).lower(), "bytes_out": f.get("bytes_toserver") or 0})
    if what == "alert":
        a = o.get("alert") or {}
        meta = a.get("metadata") or {}
        return Event(ts, "alert", src=src, dst=dst, data={
            "signature": _text(a.get("signature")), "sid": _text(a.get("signature_id")), "confidence": _text((meta.get("confidence") or ["Low"])[0]).lower(),
            "techniques": [_text(t) for t in meta.get("mitre_technique_id") or []]})
    return None


def parse_zeek(o, cfg):
    ts, src, dst = parse_time(o.get("ts")), _text(o.get("id.orig_h")), _text(o.get("id.resp_h"))
    if ts is None:
        return None
    if "method" in o or "uri" in o:
        return web_event(ts, src, _text(o.get("host")), _text(o.get("method")), _text(o.get("uri")), o.get("status_code") or 0, o.get("user_agent"),
                         o.get("referrer"), dst=dst, size=o.get("response_body_len") or 0, kind=_direction(src, dst, cfg))
    if "query" in o:
        return Event(ts, "dns", src=src, dst=dst, data={"QueryName": _text(o["query"])})
    if o.get("server_name"):
        return Event(ts, "tls", src=src, dst=dst, data={"cs-host": _text(o["server_name"])})
    if "conn_state" in o:
        return Event(ts, "net", src=src, dst=dst, data={"port": o.get("id.resp_p") or 0, "proto": _text(o.get("proto")), "bytes_out": o.get("orig_bytes") or 0})
    return None


MODSEC_FIELD = re.compile(r'\[(id|msg|tag) "((?:[^"\\]|\\.)*)"\]')
CRS_NOISE = {911, 920, 921, 949, 950, 959, 980}      # protocol details, response leaks and the rules that only add up scores


def _modsec_time(text):
    """Version 3 writes 'Sat Dec 26 12:48:30 2026' in the server's own time zone and does not name it: run on the same machine."""
    m = re.fullmatch(r"\w{3} (\w{3}) +(\d+) (\d+):(\d+):(\d+) (\d{4})", text)
    if m and m.group(1) in MONTHS:
        return dt.datetime(int(m.group(6)), MONTHS[m.group(1)], *(int(m.group(i)) for i in (2, 3, 4, 5))).timestamp()
    return _clf_time(re.sub(r"\.\d+ ", " ", text))


def parse_modsec(o, cfg):
    """One audit log entry as one alert: the strongest rule that matched. Not a web event, because the web server writes the same request,
    refused ones included, to its access log. What that log shows as well counts as weak here, so one request is not two proofs."""
    t, rules = o["transaction"], []
    ts = _modsec_time(_text(t.get("time_stamp") or t.get("time")))
    if ts is None:
        return None
    if "audit_data" in o:                                            # version 2.9
        for message in o["audit_data"].get("messages") or []:
            found = MODSEC_FIELD.findall(message)
            rules.append((next((v for k, v in found if k == "id"), ""), next((v for k, v in found if k == "msg"), ""), [v for k, v in found if k == "tag"]))
    else:
        rules = [(_text(m["details"].get("ruleId")), _text(m.get("message")), m["details"].get("tags") or []) for m in t["messages"]]
    best = None
    for ident, text, tags in rules:
        tag = {k: v for k, _, v in (str(x).partition("/") for x in tags)}
        if "td-agentic" in tag:
            confidence = "low" if "td-in-access-log" in tag else tag.get("td-confidence", "low")
            found = (1 + ("low", "medium", "high").index(confidence), {"sid": "waf-" + tag["td-agentic"], "signature": "WAF: " + text, "confidence": confidence,
                                                                       "scope": tag.get("td-framework", "behaviors")})
        else:
            family = int(ident) // 1000 if ident.isdigit() else 0
            if "td-refused" in tag or family in CRS_NOISE or family < 1 or 200 <= family < 201:
                continue
            found = (0, {"sid": f"waf-{family if 900 <= family < 1000 else ident}", "signature": "WAF: " + (text or f"rule {ident}"), "confidence": "low"})
        if best is None or found[0] > best[0]:
            best = found
    if best is None:
        return None
    return Event(ts, "alert", src=_text(t.get("client_ip") or t.get("remote_address")), dst=_text(t.get("host_ip") or t.get("local_address")), data={**best[1], "techniques": []})


SYSMON = {1: "process", 3: "net", 11: "file", 13: "registry", 22: "dns"}


def parse_sysmon(o, cfg):
    win = o.get("winlog") or {}
    d = o.get("EventData") or win.get("event_data") or o
    try:
        kind = SYSMON[int(o.get("EventID") or win.get("event_id"))]
    except (KeyError, TypeError, ValueError):
        return None
    ts = parse_time(d.get("UtcTime") or o.get("@timestamp") or o.get("TimeCreated"))
    if ts is None:
        return None
    host = _text(o.get("Computer") or win.get("computer_name") or (o.get("host") or {}).get("name") if isinstance(o.get("host") or {}, dict) else o["host"])
    data = {k: _text(v) for k, v in d.items() if not isinstance(v, (dict, list))}
    image = data.get("Image", "")
    product = "windows" if "\\" in image else "linux" if image.startswith("/") else ""
    if kind == "net":
        return Event(ts, "net", src=data.get("SourceIp", ""), dst=data.get("DestinationIp", ""), host=host, data={**data, "port": int(data.get("DestinationPort") or 0)})
    return Event(ts, kind, host=host, user=data.get("User", ""), product=product, data=data)


def parse_cloudtrail(o, cfg):
    ts = parse_time(o.get("eventTime"))
    ident = o.get("userIdentity") or {}
    return None if ts is None else Event(ts, "cloudtrail", src=_text(o.get("sourceIPAddress")), user=_text(ident.get("arn")), data=_flat(o))


def parse_azure_signin(o, cfg):
    p = {**(o.get("properties") or {}), **o}
    ts = parse_time(p.get("TimeGenerated") or p.get("createdDateTime") or p.get("time"))
    if ts is None:
        return None
    data = _flat(p)
    data["ResultType"] = _text(p.get("ResultType") if p.get("ResultType") is not None else p.get("resultType"))
    data["userAgent"] = _text(p.get("UserAgent") or p.get("userAgent"))
    data["UserPrincipalName"] = user = _text(p.get("UserPrincipalName") or p.get("userPrincipalName"))
    data["IPAddress"] = src = _text(p.get("IPAddress") or p.get("ipAddress") or p.get("callerIpAddress"))
    return Event(ts, "azure_signin", src=src, user=user, data=data)


def parse_okta(o, cfg):
    ts = parse_time(o.get("published"))
    return None if ts is None else Event(ts, "okta", src=_text((o.get("client") or {}).get("ipAddress")), user=_text((o.get("actor") or {}).get("alternateId")), data=_flat(o))


def parse_native(o, cfg):
    """An event already in AgentWarden's shape: {"ts":..., "kind":..., "src":..., "host":..., "data"|other fields}."""
    ts = parse_time(o.get("ts") or o.get("timestamp"))
    if ts is None:
        return None
    top = ("ts", "timestamp", "kind", "src", "dst", "host", "user", "product", "data")
    data = {**{k: v for k, v in o.items() if k not in top}, **(o.get("data") if isinstance(o.get("data"), dict) else {})}
    if o["kind"] == "llm" and "messages" in data:
        data["text"] = json.dumps(data.pop("messages"), ensure_ascii=False)
    return Event(ts, str(o["kind"]), *(_text(o.get(k)) for k in ("src", "dst", "host", "user", "product")), data=data)


def parse_json(o, cfg):
    if not isinstance(o, dict):
        return None
    if isinstance(o.get("kind"), str):
        return parse_native(o, cfg)
    if "event_type" in o and "timestamp" in o:
        return parse_eve(o, cfg)
    if isinstance(o.get("transaction"), dict) and ("audit_data" in o or "messages" in o["transaction"]):
        return parse_modsec(o, cfg)
    if "id.orig_h" in o:
        return parse_zeek(o, cfg)
    if "eventSource" in o and "eventName" in o:
        return parse_cloudtrail(o, cfg)
    if "EventID" in o or (isinstance(o.get("winlog"), dict) and "event_id" in o["winlog"]):
        return parse_sysmon(o, cfg)
    if "published" in o and "eventType" in o:
        return parse_okta(o, cfg)
    if any(k in o for k in ("UserPrincipalName", "userPrincipalName")) or "UserPrincipalName" in (o.get("properties") or {}) or "userPrincipalName" in (o.get("properties") or {}):
        return parse_azure_signin(o, cfg)
    return None


NUMBERS = {"port", "bytes_out", "sc-status", "sc-bytes"}


def _plain(data):
    """Numbers where detectors count, lists of text where several values are normal, text everywhere else."""
    out = {}
    for k, v in data.items():
        if isinstance(v, str) and k not in NUMBERS:
            out[k] = v
        elif k in NUMBERS:
            out[k] = int(v or 0)
        elif k in ("QueryName", "techniques") and isinstance(v, list):
            out[k] = [_text(i) for i in v]
        elif v is not None:
            out[k] = json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else str(v)
    return out


def parse_line(line, cfg):
    """One line of any supported log as an Event, or None. Never raises on bad input: log lines are written by strangers."""
    line = line.strip()
    if not line or len(line) > MAX_LINE:
        return None
    try:
        if line[0] != "{":
            return parse_combined(line, cfg)
        event = parse_json(json.loads(line), cfg)
        if event:
            event.data, event.src, event.dst = _plain(event.data), plain(event.src), plain(event.dst)
        return event
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        return None


class Stats:
    def __init__(self):
        self.lines = self.events = 0

    @property
    def unread(self):
        return self.lines - self.events


def read_file(path, cfg, stats):
    """Events of one file (.gz as well, '-' for standard input), in file order. Reads JSON arrays and CloudTrail files too."""
    opener = gzip.open if str(path).endswith(".gz") else open
    f = sys.stdin if str(path) == "-" else opener(path, "rt", encoding="utf-8", errors="replace")
    with f:
        for number, line in enumerate(f):
            text = line.strip()
            if not text:
                continue
            if number == 0 and (text.startswith("[") or (text.startswith("{") and '"Records"' in text[:40]) or text == "{"):
                try:
                    whole = json.loads(line + f.read())
                    records = whole if isinstance(whole, list) else whole.get("Records", [whole])
                except (ValueError, RecursionError):
                    records = []
                for o in records:
                    stats.lines += 1
                    event = parse_line(json.dumps(o), cfg)
                    if event:
                        stats.events += 1
                        yield event
                return
            stats.lines += 1
            event = parse_line(text, cfg)
            if event:
                stats.events += 1
                yield event


def read_files(paths, cfg, stats):
    """All files merged by time, without loading them whole."""
    return heapq.merge(*(read_file(p, cfg, stats) for p in paths), key=lambda e: e.ts)
