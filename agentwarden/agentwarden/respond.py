"""Response: blocklists for nftables and nginx, and a webhook. Nothing here runs a command or touches a firewall: AgentWarden
writes files, and you decide what loads them.

An address is listed only when all of this holds:
- the incident's risk is at least response.min_risk;
- there are two independent findings above low confidence, or one signature or tripwire of high confidence;
- a reported address (IOC) is never the only reason: hosting addresses are reassigned;
- the address sent something itself, and is not only related to the incident;
- it is not in the allowlist, not inside home_nets and not private, loopback or link-local.
Every entry expires.
"""
import ipaddress
import json
import os
import tempfile
import time
import urllib.request
from pathlib import Path

from .incidents import SEVERITIES


def write_atomic(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def decide(incident, cfg):
    """(addresses to block, reason). An empty list comes with the reason why nothing is blocked."""
    r = cfg.response
    if incident.risk < r["min_risk"]:
        return [], f"risk {incident.risk} dưới ngưỡng {r['min_risk']}"
    if incident.ai < r["min_ai"]:
        return [], f"AI {incident.ai} dưới ngưỡng {r['min_ai']}"
    out = []
    for entity, count in incident.entities.items():
        kind, _, value = entity.partition(":")
        if kind != "ip" or not count:
            continue
        firm = [s for s in incident.signals if s.entity == entity and s.confidence != "low"]
        strong = any(s.confidence == "high" and s.layer in ("signature", "tripwire") for s in firm)
        beyond_address = [s for s in firm if not s.id.startswith(("IOC:ipv4", "IOC:ipv6"))]
        if not beyond_address or not (strong or len({s.id for s in firm}) >= 2):
            continue
        try:
            value = str(ipaddress.ip_address(value))
        except ValueError:
            continue
        if value in cfg.never or value in cfg.home or cfg.allowed(value):
            continue
        out.append(value)
    return sorted(out), "" if out else "không có địa chỉ nào đủ bằng chứng độc lập để chặn"


class Blocklist:
    def __init__(self, cfg, directory):
        self.cfg, self.dir, self.state = cfg, Path(directory), {}
        self.file = self.dir / "blocklist.json"
        if self.file.exists():
            self.state = {k: v for k, v in json.loads(self.file.read_text(encoding="utf-8")).items() if not cfg.allowed(k) and k not in cfg.home and k not in cfg.never}

    def update(self, incidents, now=None):
        now = time.time() if now is None else now
        ttl = float(self.cfg.response["ttl_hours"]) * 3600
        for i in incidents:
            if i.last + ttl <= now:                  # an old log must not block an address today
                continue
            for address in decide(i, self.cfg)[0]:
                self.state[address] = {"until": max(i.last + ttl, self.state.get(address, {}).get("until", 0)), "incident": i.id, "risk": i.risk, "verdict": i.verdict}
        self.state = {k: v for k, v in self.state.items() if v["until"] > now}
        if len(self.state) > self.cfg.response["max_entries"]:
            top = sorted(self.state.items(), key=lambda x: (-x[1]["risk"], -x[1]["until"]))
            self.state = dict(top[:self.cfg.response["max_entries"]])
        self.write(now)
        return self.state

    def write(self, now):
        rows = sorted(self.state.items())
        write_atomic(self.file, json.dumps(dict(rows), indent=1))
        write_atomic(self.dir / "blocklist.txt", "".join(f"{a}\n" for a, _ in rows))
        write_atomic(self.dir / "nginx-deny.conf", "# include trong khối http hoặc server, rồi nginx -s reload\n" + "".join(f"deny {a};\n" for a, _ in rows))
        lines = ["# nft -f nftables.nft : tạo bảng riêng, không đụng tới luật khác", "table inet agentwarden", "delete table inet agentwarden", "table inet agentwarden {"]
        for name, kind, version in (("blocked4", "ipv4_addr", 4), ("blocked6", "ipv6_addr", 6)):
            items = [f"{a} timeout {max(1, int(v['until'] - now))}s" for a, v in rows if ipaddress.ip_address(a).version == version]
            lines += [f"  set {name} {{", f"    type {kind}; flags timeout;"] + ([f"    elements = {{ {', '.join(items)} }}"] if items else []) + ["  }"]
        lines += ["  chain input {", "    type filter hook input priority -10; policy accept;", "    ip saddr @blocked4 counter drop", "    ip6 saddr @blocked6 counter drop", "  }", "}", ""]
        write_atomic(self.dir / "nftables.nft", "\n".join(lines))


def notify(incident, cfg, opener=urllib.request.urlopen):
    """Post one incident to the configured webhook. The `text` field is what Slack-compatible receivers show."""
    r = cfg.response
    if not r["webhook"] or SEVERITIES.index(incident.severity) < SEVERITIES.index(r["webhook_min_severity"]):
        return False
    from .report import VERDICTS, clean
    who = ", ".join(clean(e, 80) for e in incident.as_dict()["entities"][:5])
    body = {"text": f"[AgentWarden] {incident.id} {incident.severity.upper()} risk {incident.risk} / AI {incident.ai} - {VERDICTS[incident.verdict]} - {who}",
            "incident": {k: v for k, v in incident.as_dict().items() if k != "findings"},
            "findings": [{"id": k, "title": f["signal"].title, "count": f["count"]} for k, f in incident.findings.items()]}     # no request contents leave the machine
    request = urllib.request.Request(r["webhook"], data=json.dumps(body).encode(), headers={"Content-Type": "application/json", "User-Agent": "agentwarden"})
    with opener(request, timeout=10) as answer:
        return 200 <= answer.status < 300
