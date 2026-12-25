"""Signals become incidents, and every incident gets two separate scores.

risk   how sure we are that this is hostile
ai     how sure we are that an AI agent drives it

They answer different questions. ffuf has a high risk and says nothing about AI; an employee's coding agent is certainly AI
and not hostile. Both use the same formula, 1 - (1-w1)(1-w2)..., over independent pieces of evidence:
- the same finding again adds nothing;
- signatures, indicators and IDS alerts that name one framework in one channel often see the same request: the strongest counts
  in full, the others at a quarter;
- low confidence findings together never add more than LOW_CAP.
"""
import collections
import itertools

from .signals import Signal

LOW_CAP = 0.30
REPEAT = 0.25
CHANNEL = {"web": "network", "proxy": "network", "tls": "network", "dns": "network", "net": "network", "alert": "network",
           "process": "host", "file": "host", "registry": "host"}
IDLE = 24 * 3600
SEVERITIES = ("low", "medium", "high", "critical")
MAX_ENTITIES = 500
MAX_INCIDENTS = 20_000
# Rules that see the same thing as a behaviour detector: one piece of evidence, not two
SAME_AS = {"SIG:88fc59b1-a5c1-5229-9753-e11f9a5c4fc0": "AW-B10"}


class Incident:
    def __init__(self, number, ts):
        self.number, self.first, self.last = number, ts, ts
        self.entities = {}                       # entity -> number of signals (0: only related)
        self.findings = {}                       # signal id -> {"signal", "count", "first", "last"}
        self.risk = self.ai = 0
        self.changed = True

    @property
    def id(self):
        return f"AW-{self.number:04d}"

    @property
    def signals(self):
        return [f["signal"] for f in self.findings.values()]

    @property
    def severity(self):
        return "critical" if self.risk >= 80 else "high" if self.risk >= 60 else "medium" if self.risk >= 35 else "low"

    @property
    def frameworks(self):
        """Frameworks named by a signature or indicator at medium confidence or better, strongest first."""
        best = collections.defaultdict(float)
        for s in self.signals:
            if s.framework and s.confidence != "low":
                best[s.framework] = max(best[s.framework], s.ai)
        return [f for f, _ in sorted(best.items(), key=lambda x: (-x[1], x[0]))]

    @property
    def verdict(self):
        if self.ai >= 80 and any(s.framework and s.confidence == "high" and s.ai >= 0.8 for s in self.signals):
            return "ai-identified"
        return "ai-very-likely" if self.ai >= 80 else "ai-suspected" if self.ai >= 50 else "automation-or-unknown"

    @property
    def tactics(self):
        return sorted({t for s in self.signals for t in s.tactics})

    @property
    def techniques(self):
        return sorted({t for s in self.signals for t in s.techniques})

    def add(self, s):
        self.first, self.last = min(self.first, s.ts), max(self.last, s.ts)
        self.entities[s.entity] = self.entities.get(s.entity, 0) + 1
        for r in s.related[:MAX_ENTITIES]:
            if len(self.entities) < MAX_ENTITIES:
                self.entities.setdefault(r, 0)
        f = self.findings.get(s.id)
        if f is None:
            self.findings[s.id] = {"signal": s, "count": 1, "first": s.ts, "last": s.ts}
        else:
            f["count"] += 1
            f["first"], f["last"] = min(f["first"], s.ts), max(f["last"], s.ts)
            if (s.risk, s.ai) > (f["signal"].risk, f["signal"].ai):
                f["signal"] = s
        self.rescore()

    def absorb(self, other):
        for entity, n in other.entities.items():
            self.entities[entity] = self.entities.get(entity, 0) + n
        for ident, f in other.findings.items():
            mine = self.findings.get(ident)
            if mine is None:
                self.findings[ident] = f
            else:
                mine["count"] += f["count"]
                mine["first"], mine["last"] = min(mine["first"], f["first"]), max(mine["last"], f["last"])
        self.first, self.last = min(self.first, other.first), max(self.last, other.last)
        self.rescore()

    def _combine(self, axis):
        groups = collections.defaultdict(list)
        for s in self.signals:
            named = s.framework and s.layer in ("signature", "ioc", "alert")
            groups[((s.framework, CHANNEL.get(s.source, s.source)) if named else SAME_AS.get(s.id, s.id), s.confidence == "low")].append(getattr(s, axis))
        firm = low = 1.0
        for (_, is_low), weights in groups.items():
            weights.sort(reverse=True)
            left = 1 - weights[0]
            for w in weights[1:]:
                left *= 1 - w * REPEAT
            if is_low:
                low *= left
            else:
                firm *= left
        return round(100 * (1 - firm * max(low, 1 - LOW_CAP)))

    def rescore(self):
        self.risk, self.ai, self.changed = self._combine("risk"), self._combine("ai"), True

    def as_dict(self):
        return {
            "id": self.id, "severity": self.severity, "risk": self.risk, "ai_likelihood": self.ai, "verdict": self.verdict, "frameworks": self.frameworks,
            "first": self.first, "last": self.last, "entities": [e for e, _ in sorted(self.entities.items(), key=lambda x: (-x[1], x[0]))],
            "tactics": self.tactics, "techniques": self.techniques,
            "findings": [{"id": k, "title": f["signal"].title, "layer": f["signal"].layer, "confidence": f["signal"].confidence, "count": f["count"], "first": f["first"],
                          "last": f["last"], "risk": f["signal"].risk, "ai": f["signal"].ai, "framework": f["signal"].framework, "entity": f["signal"].entity,
                          "techniques": list(f["signal"].techniques), "evidence": f["signal"].evidence}
                         for k, f in sorted(self.findings.items(), key=lambda x: x[1]["first"])]}


class Book:
    """Open incidents by entity. A signal that names related entities joins their incidents into one."""

    def __init__(self, thresholds=None):
        from .behaviors import DEFAULTS
        self.chain = {**DEFAULTS["kill_chain"], **((thresholds or {}).get("kill_chain") or {})}
        self.numbers, self.incidents, self.open = itertools.count(1), [], {}

    def add(self, s):
        found = []
        for entity in (s.entity, *s.related[:MAX_ENTITIES]):
            incident = self.open.get(entity)
            if incident and s.ts - incident.last > IDLE:
                self.open.pop(entity)
            elif incident and incident not in found:
                found.append(incident)
        if found:
            found.sort(key=lambda i: i.number)
            incident = found[0]
            for other in found[1:]:
                incident.absorb(other)
                self.incidents.remove(other)
                for entity in other.entities:
                    self.open[entity] = incident
        else:
            incident = Incident(next(self.numbers), s.ts)
            self.incidents.append(incident)
            if len(self.incidents) > MAX_INCIDENTS:                          # a long watch: let the least interesting tenth go
                keep = sorted(self.incidents, key=lambda i: (i.risk, i.last))[MAX_INCIDENTS // 10:]
                self.incidents = sorted(keep, key=lambda i: i.number)
                alive = {id(i) for i in self.incidents}
                self.open = {k: v for k, v in self.open.items() if id(v) in alive or v is incident}
                if id(incident) not in alive:
                    self.incidents.append(incident)
        incident.add(s)
        for entity in (s.entity, *s.related[:MAX_ENTITIES]):
            self.open[entity] = incident
        self._kill_chain(incident, s)
        return incident

    def _kill_chain(self, incident, s):
        """Several ATT&CK tactics from one actor inside half an hour: an operation at machine speed."""
        if "AW-K01" in incident.findings or not s.tactics:
            return
        near = [f["signal"] for f in incident.findings.values() if f["signal"].confidence != "low" and s.ts - f["last"] <= self.chain["seconds"]]
        recent = {t for signal in near for t in signal.tactics}
        if len(near) >= 3 and len(recent) >= self.chain["tactics"]:         # one finding can carry two tactics: that is not a chain
            incident.add(Signal(s.ts, s.entity, "AW-K01", "Nhiều giai đoạn tấn công trong thời gian ngắn", "behavior", "medium", risk=0.3, ai=0.25,
                                tactics=tuple(sorted(recent)), evidence={"tactics": sorted(recent)}))

    def ranked(self, min_risk=0, min_ai=0):
        return sorted((i for i in self.incidents if i.risk >= min_risk or (min_ai and i.ai >= min_ai)), key=lambda i: (-i.risk, -i.ai, i.first))
