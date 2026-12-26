"""Response: who should be blocked, and a webhook. state.py keeps the list, and enforce.py loads it when the config says so.

An address is listed only when all of this holds:
- the incident's risk is at least response.min_risk;
- there are two independent findings above low confidence, or one signature or tripwire of high confidence;
- a reported address (IOC) is never the only reason: hosting addresses are reassigned;
- the address sent something itself, and is not only related to the incident;
- it is not in the allowlist, not a trusted proxy, not inside home_nets and not private, loopback or link-local.
Every entry expires.
"""
import ipaddress
import json
import os
import tempfile
import urllib.request
from pathlib import Path

from .incidents import SEVERITIES


def write_atomic(path, text, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, mode)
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
        if cfg.protected(value):
            continue
        out.append(value)
    return sorted(out), "" if out else "không có địa chỉ nào đủ bằng chứng độc lập để chặn"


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


def announce(text, cfg, opener=urllib.request.urlopen):
    """Post one line to the webhook, for news that is not an incident."""
    if not cfg.response["webhook"]:
        return False
    request = urllib.request.Request(cfg.response["webhook"], data=json.dumps({"text": f"[AgentWarden] {text}"}).encode(), headers={"Content-Type": "application/json", "User-Agent": "agentwarden"})
    with opener(request, timeout=10) as answer:
        return 200 <= answer.status < 300
