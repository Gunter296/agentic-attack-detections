"""Indicator matching, with the repository's own policy.

- Rows past their review date are dropped: hosting addresses are reassigned.
- Low confidence rows never raise a signal.
- A user agent shorter than 8 characters, or one that starts with Mozilla/, must be the whole user agent.
- A reported domain of two labels also matches the names under it; a longer one matches only as written.
"""
import collections
import datetime as dt
import ipaddress
import re

from .signals import Signal

MIN_STRING = 12        # a shorter command line or prompt string is too common to search for on its own


class Indicators:
    def __init__(self, rows, today=None):
        today = today or dt.date.today().isoformat()
        self.exact = collections.defaultdict(dict)       # type -> value -> row
        self.nets, self.agents, self.strings, self.uris = [], [], [], []
        for r in rows:
            if r["confidence"] == "low" or (r["review_by"] and r["review_by"] < today):
                continue
            kind, value = r["type"], r["value"].strip()
            if kind in ("ipv4", "ipv6"):
                net = ipaddress.ip_network(value, strict=False)
                if net.num_addresses == 1:
                    self.exact["ip"][str(net.network_address)] = r
                else:
                    self.nets.append((net, r))
            elif kind == "domain":
                self.exact["domain"][value.lower()] = r
            elif kind in ("md5", "sha256"):
                self.exact["hash"][value.lower()] = r
            elif kind == "user_agent":
                self.exact["ua"][value.lower()] = r
                if len(value) >= 8 and not value.startswith("Mozilla/"):
                    self.agents.append((value.lower(), r))
            elif kind == "uri_string" and len(value) >= 8 and r["confidence"] == "high":
                self.uris.append((value.lower(), r))
            elif kind == "string" and len(value) >= MIN_STRING and r["confidence"] == "high":
                self.strings.append((value.lower(), r))
        self.cache = {}

    def _agent(self, ua):
        low = ua.lower()
        return self.exact["ua"].get(low) or next((r for v, r in self.agents if v in low), None)

    def _ip(self, text):
        hit = self.exact["ip"].get(text)
        if hit or not self.nets:
            return hit
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            return None
        return next((r for net, r in self.nets if ip.version == net.version and ip in net), None)

    def _domain(self, name):
        name = name.rstrip(".").lower()
        table = self.exact["domain"]
        return table.get(name) or table.get(".".join(name.split(".")[-2:]))

    def _cached(self, what, value, find):
        key = (what, value)
        if key not in self.cache:
            if len(self.cache) > 100_000:
                self.cache.clear()
            self.cache[key] = find(value)
        return self.cache[key]

    def match(self, e, cfg):
        d, found = e.data, []
        inbound = e.kind in ("web", "azure_signin", "okta", "cloudtrail")
        ours = f"host:{e.host or e.src}"
        for address in (e.src, e.dst):
            row = self._cached("ip", address, self._ip) if address else None
            if row:
                # An outside address that reaches us is the entity. When one of our hosts goes to it, our host is
                entity = f"ip:{address}" if address == e.src else (f"host:{e.host or e.src}")
                found.append((entity, "ip", address, row))
        ua = d.get("cs-user-agent") or d.get("c-useragent") or d.get("userAgent") or d.get("client.userAgent.rawUserAgent")
        row = self._cached("ua", ua, self._agent) if ua else None
        if row:
            found.append((f"ip:{e.src}" if inbound else ours, "user agent", ua, row))
        names = d.get("QueryName") or (d.get("cs-host") if e.kind in ("proxy", "tls") else None)
        for name in names if isinstance(names, list) else [names] if names else []:
            row = self._cached("domain", name, self._domain)
            if row:
                found.append((ours, "domain", name, row))
        if e.kind == "web":
            low = d.get("cs-uri", "").lower()
            row = next((r for v, r in self.uris if v in low), None)
            if row:
                found.append((f"ip:{e.src}", "request", d["cs-uri"], row))
        text = d.get("text") if e.kind == "llm" else d.get("CommandLine") if e.kind == "process" else None
        if text:
            low = str(text).lower()
            for v, row in self.strings:
                if v in low:
                    found.append((ours, "string", v, row))
        for digest in re.findall(r"(?:MD5|SHA256)=([0-9A-Fa-f]{32,64})", str(d.get("Hashes", ""))):
            row = self.exact["hash"].get(digest.lower())
            if row:
                found.append((ours, "file hash", digest, row))
        for entity, what, seen, row in found:
            high = row["confidence"] == "high"
            named = what != "ip" and what != "domain"          # an address says who reported it, not what runs there today
            yield Signal(
                e.ts, entity, f"IOC:{row['type']}:{row['value'][:80]}", f"Khớp IOC ({what}) của {row['framework']}", "ioc", row["confidence"],
                risk=0.55 if high else 0.3, ai=(0.85 if high else 0.45) if named else (0.4 if high else 0.25),
                framework=row["framework"].split()[0] if named else "", tactics=("reconnaissance",) if what in ("ip", "user agent") else (),
                evidence={"seen": seen, "context": row["context"], "source": row["source"], "url": row["source_url"]})
