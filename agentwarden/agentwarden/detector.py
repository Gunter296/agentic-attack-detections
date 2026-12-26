"""Events in, signals out: signatures, correlations, indicators, IDS alerts and behaviours behind one call."""
import re
from collections import defaultdict

from .behaviors import Behaviors
from .iocs import Indicators
from .sigma import Engine
from .signals import Cooldown, Keyed, Signal, Window

RISK = {"critical": 0.8, "high": 0.6, "medium": 0.35, "low": 0.1, "informational": 0.05}
AI = {"critical": 0.9, "high": 0.9, "medium": 0.6, "low": 0.15, "informational": 0.05}      # for a rule that names a framework
CONFIDENCE = {"critical": "high", "high": "high", "medium": "medium"}
OUTSIDE = ("web", "cloudtrail", "azure_signin", "azure_activity", "azure_audit", "okta", "auth")      # the source address is the visitor
SPAN = re.compile(r"(\d+)([smhd])")


def _tags(rule):
    tags = [str(t)[7:] for t in rule.get("tags") or [] if str(t).startswith("attack.")]
    return tuple(t.upper() for t in tags if re.fullmatch(r"t\d{4}(\.\d{3})?", t)), tuple(t for t in tags if not re.match(r"[tgs]\d{4}", t))


class Correlations:
    """Sigma event_count and value_count rules over the base rules they name."""

    def __init__(self, rules):
        self.by_base, self.state = defaultdict(list), Keyed(lambda: Window(0))
        for r in rules:
            c = r["correlation"]
            if c["type"] not in ("event_count", "value_count") or set(c["condition"]) - {"gte", "field"}:
                raise ValueError(f"{r['path']}: correlation is not supported")
            n, unit = SPAN.fullmatch(c["timespan"]).groups()
            seconds = int(n) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
            for base in c["rules"]:
                self.by_base[base].append((r, c, seconds))

    def feed(self, e, base):
        for rule, c, seconds in self.by_base.get(base, ()):
            group = tuple(str(e.data.get(f) or (e.host if f == "Computer" else "")) for f in c.get("group-by", []))
            w = self.state[(rule["id"], group)]
            w.seconds = seconds
            w.add(e.ts, str(e.data.get(c["condition"].get("field"), "")))
            count = len(set(w.values())) if c["type"] == "value_count" else len(w)
            if count >= c["condition"]["gte"]:
                yield rule, {"count": count, "group": ", ".join(group)}


class Detector:
    def __init__(self, cfg, pack, today=None):
        self.cfg, self.sids = cfg, pack["sids"]
        self.engine = Engine(pack["rules"])
        self.correlations = Correlations(pack["correlations"])
        self.iocs = Indicators(pack["iocs"], today)
        self.behaviors = Behaviors(cfg)
        self.cool = Cooldown(60)
        self.suppressed = 0

    def process(self, e):
        out = []
        for s in (*self._signatures(e), *self.iocs.match(e, self.cfg), *self._alerts(e), *self.behaviors.feed(e)):
            kind, _, value = s.entity.partition(":")
            if not value or (kind == "ip" and self.cfg.allowed(value)):
                continue
            if self.cfg.suppressed(s):
                self.suppressed += 1
                continue
            s.source = e.kind
            out.append(s)
        return out

    def _entity(self, e):
        return f"ip:{e.src}" if e.kind in OUTSIDE and e.src else f"host:{e.host or e.src or 'unknown'}"

    def _signatures(self, e):
        for rule in self.engine.match(e.kind, e.data, e.product or None):
            if rule["id"] in self.correlations.by_base:              # a building block of a correlation is not a finding by itself
                for found, evidence in self.correlations.feed(e, rule["id"]):
                    yield from self._from_rule(e, found, evidence)
                continue
            yield from self._from_rule(e, rule, {})

    def _from_rule(self, e, rule, extra):
        entity = self._entity(e)
        if not self.cool.ready((entity, rule["id"]), e.ts):
            return
        level, scope = rule.get("level", "medium"), rule["scope"]
        techniques, tactics = _tags(rule)
        named = scope not in ("behaviors", "general")
        d = e.data
        seen = d.get("CommandLine") or d.get("TargetFilename") or d.get("TargetObject") or d.get("c-uri") or d.get("cs-uri") or d.get("QueryName") or d.get("eventName") or ""
        evidence = {"seen": str(seen)[:300], "user_agent": str(d.get("cs-user-agent") or d.get("c-useragent") or d.get("userAgent") or "")[:200],
                    "rule": rule["path"], "false_positives": "; ".join(map(str, rule.get("falsepositives") or [])), **extra}
        yield Signal(e.ts, entity, f"SIG:{rule['id']}", rule["title"], "signature", CONFIDENCE.get(level, "low"), risk=RISK.get(level, 0.1),
                     ai=AI.get(level, 0.1) if named else 0.4 * (level not in ("low", "informational")) if scope == "behaviors" else 0.0,
                     framework=scope if named else "", techniques=techniques, tactics=tactics, evidence={k: v for k, v in evidence.items() if v},
                     related=(f"identity:{e.user}",) if e.kind == "cloudtrail" and e.user else ())

    def _alerts(self, e):
        if e.kind != "alert":
            return
        d = e.data
        if not all(k in d for k in ("sid", "signature", "confidence", "techniques")):
            return
        scope, conf = self.sids.get(d["sid"]) or d.get("scope"), d["confidence"] if d["confidence"] in ("high", "medium") else "low"
        named = scope not in (None, "behaviors")
        entity = f"host:{e.src}" if e.src in self.cfg.home else f"ip:{e.src}"
        if self.cool.ready((entity, d["sid"]), e.ts):
            yield Signal(e.ts, entity, f"IDS:{d['sid']}", d["signature"], "alert", conf if scope else "low", risk={"high": 0.6, "medium": 0.35}.get(conf, 0.1) if scope else 0.15,
                         ai={"high": 0.85, "medium": 0.5}.get(conf, 0.1) if named else 0.0, framework=scope if named else "",
                         techniques=tuple(d["techniques"]), evidence={"destination": e.dst})
