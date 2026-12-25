"""One observation about one entity, and the bounded state the detectors keep."""
import collections
from dataclasses import dataclass, field


@dataclass
class Signal:
    ts: float
    entity: str                       # ip:203.0.113.5, host:web01, identity:arn:..., site:shop.example
    id: str                           # stable id: the same finding again does not add to the score
    title: str
    layer: str                        # signature, ioc, behavior, tripwire or alert
    confidence: str                   # high, medium or low
    risk: float                       # how much this alone says "hostile", 0 to 1
    ai: float                         # how much this alone says "driven by an AI agent", 0 to 1
    framework: str = ""
    techniques: tuple = ()
    tactics: tuple = ()
    evidence: dict = field(default_factory=dict)
    related: tuple = ()               # other entities that belong to the same incident
    source: str = ""                  # kind of event it came from, filled in by the detector


class Keyed:
    """State per key with a limit on the number of keys. The key unused for longest is dropped first, so an attacker with
    many addresses can push out old state but cannot use up the memory."""

    def __init__(self, make, limit=50_000):
        self.make, self.limit, self.items = make, limit, collections.OrderedDict()

    def __getitem__(self, key):
        if key in self.items:
            self.items.move_to_end(key)
            return self.items[key]
        value = self.items[key] = self.make()
        if len(self.items) > self.limit:
            self.items.popitem(last=False)
        return value

    def get(self, key):
        return self.items.get(key)

    def __len__(self):
        return len(self.items)


class Window:
    """The entries of the last `seconds`, at most `limit` of them."""

    def __init__(self, seconds, limit=5000):
        self.seconds, self.items = seconds, collections.deque(maxlen=limit)

    def add(self, ts, value):
        self.items.append((ts, value))
        while self.items and self.items[0][0] < ts - self.seconds:
            self.items.popleft()
        return self

    def values(self):
        return [v for _, v in self.items]

    def __len__(self):
        return len(self.items)


class Cooldown:
    """True once per key per `seconds` of event time."""

    def __init__(self, seconds=300):
        self.seconds, self.last = seconds, Keyed(lambda: [float("-inf")], 100_000)

    def ready(self, key, ts):
        slot = self.last[key]
        if ts - slot[0] < self.seconds:
            return False
        slot[0] = ts
        return True
