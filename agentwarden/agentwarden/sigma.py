"""A small Sigma evaluator, enough for every rule in the agentic-attack-detections repository.

Values are compiled once into "atoms" (field + modifiers + values). For an event, each field value is tested against the
atoms of that field and the answer is cached, because user agents and hosts repeat. Only rules that own at least one
matching atom are evaluated, so an ordinary log line costs a few dictionary lookups.

Anything the evaluator does not support raises Unsupported when the rule is loaded: a rule is never skipped in silence.
"""
import collections
import fnmatch
import ipaddress
import re

CACHE_SIZE = 50_000
DASHES = "-/\u2013\u2014\u2015"


class Unsupported(ValueError):
    pass


# --- values -----------------------------------------------------------------------------------------------------------

def _tokens(text):
    """Split a Sigma string into literal text and wildcards. A backslash escapes a wildcard or another backslash only."""
    out, buf, i = [], [], 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text) and text[i + 1] in "\\*?":
            buf.append(text[i + 1])
            i += 2
            continue
        if c in "*?":
            if buf:
                out.append("".join(buf))
                buf = []
            out.append(re.compile(".*") if c == "*" else re.compile("."))
        else:
            buf.append(c)
        i += 1
    if buf:
        out.append("".join(buf))
    return out


def _string_test(value, mode, cased):
    tokens = _tokens(value)
    if all(isinstance(t, str) for t in tokens):
        text = "".join(tokens)
        if not cased:
            text = text.lower()
        if mode == "contains":
            return lambda v, low: text in (v if cased else low)
        if mode == "startswith":
            return lambda v, low: (v if cased else low).startswith(text)
        if mode == "endswith":
            return lambda v, low: (v if cased else low).endswith(text)
        return lambda v, low: (v if cased else low) == text
    body = "".join(re.escape(t) if isinstance(t, str) else t.pattern for t in tokens)
    if mode in ("contains", "endswith"):
        body = ".*" + body
    if mode in ("contains", "startswith"):
        body += ".*"
    rx = re.compile(body, re.DOTALL | (0 if cased else re.IGNORECASE))
    return lambda v, low: rx.fullmatch(v) is not None


def _windash(value):
    """Every dash variant of a command-line flag, as Sigma's windash modifier defines it."""
    spots = [m.start() for m in re.finditer(r"\B[-/]\b", value)]
    out = {value}
    for spot in spots:
        out |= {v[:spot] + d + v[spot + 1:] for v in out for d in DASHES}
    return sorted(out)


def compile_atom(modifiers, raw):
    """One 'field|modifiers: value(s)' item as a function of the event's value (a string, or None when absent)."""
    mods = list(modifiers)
    values = raw if isinstance(raw, list) else [raw]
    need_all = "all" in mods
    cased = "cased" in mods
    mode = next((m for m in mods if m in ("contains", "startswith", "endswith", "re", "cidr", "exists")), "equals")
    unknown = set(mods) - {"all", "cased", "windash", "contains", "startswith", "endswith", "re", "cidr", "exists", "i", "m", "s"}
    if unknown:
        raise Unsupported(f"modifier {sorted(unknown)}")
    if mode == "exists":
        want = bool(values[0])
        return (lambda v: (v is not None) == want), not want
    tests, null = [], False
    for value in values:
        if value is None:
            null = True
        elif mode == "re":
            flags = sum(f for m, f in (("i", re.IGNORECASE), ("m", re.MULTILINE), ("s", re.DOTALL)) if m in mods)
            rx = re.compile(str(value), flags)
            tests.append(lambda v, low, rx=rx: rx.search(v) is not None)
        elif mode == "cidr":
            net = ipaddress.ip_network(str(value), strict=False)
            tests.append(lambda v, low, net=net: _in_net(v, net))
        elif isinstance(value, bool):
            tests.append(lambda v, low, want=str(value).lower(): low == want)
        elif isinstance(value, (int, float)):
            tests.append(lambda v, low, want=float(value): _number(v) == want)
        else:
            variants = _windash(str(value)) if "windash" in mods else [str(value)]
            group = [_string_test(x, mode, cased) for x in variants]
            tests.append(group[0] if len(group) == 1 else (lambda v, low, g=group: any(t(v, low) for t in g)))
    join = all if need_all else any

    def test(v):
        if v is None:
            return null
        low = v.lower()
        return join(t(v, low) for t in tests) if tests else False

    return test, null


def _in_net(text, net):
    try:
        return ipaddress.ip_address(text) in net
    except ValueError:
        return False


def _number(text):
    try:
        return float(text)
    except ValueError:
        return None


# --- conditions -------------------------------------------------------------------------------------------------------

TOKEN = re.compile(r"\(|\)|[^\s()]+")


def parse_condition(text, names):
    """'sel and not 1 of filter_*' as a tree of ('and'|'or'|'not'|'sel', ...)."""
    toks, pos = TOKEN.findall(text), 0

    def peek():
        return toks[pos].lower() if pos < len(toks) else None

    def take():
        nonlocal pos
        if pos >= len(toks):
            raise Unsupported(f"condition ends early: {text}")
        pos += 1
        return toks[pos - 1]

    def expr():
        items = [term()]
        while peek() == "or":
            take()
            items.append(term())
        return items[0] if len(items) == 1 else ("or", items)

    def term():
        items = [factor()]
        while peek() == "and":
            take()
            items.append(factor())
        return items[0] if len(items) == 1 else ("and", items)

    def factor():
        tok = take()
        low = tok.lower()
        if low == "not":
            return ("not", factor())
        if tok == "(":
            inner = expr()
            if take() != ")":
                raise Unsupported(f"unbalanced condition: {text}")
            return inner
        if low in ("1", "any", "all") and peek() == "of":
            take()
            pattern = take()
            chosen = [n for n in names if (not n.startswith("_") if pattern == "them" else fnmatch.fnmatchcase(n, pattern))]
            if not chosen:
                raise Unsupported(f"nothing matches '{pattern}' in: {text}")
            return ("and" if low == "all" else "or", [("sel", n) for n in chosen])
        if tok not in names:
            raise Unsupported(f"unknown selection '{tok}' in: {text}")
        return ("sel", tok)

    tree = expr()
    if pos != len(toks):
        raise Unsupported(f"cannot parse condition: {text}")
    return tree


# --- engine -----------------------------------------------------------------------------------------------------------

KINDS = {
    "process_creation": "process", "webserver": "web", "proxy": "proxy", "file_event": "file", "dns_query": "dns",
    "registry_set": "registry",
    ("aws", "cloudtrail"): "cloudtrail", ("azure", "signinlogs"): "azure_signin", ("azure", "auditlogs"): "azure_audit",
    ("azure", "activitylogs"): "azure_activity", ("okta", "okta"): "okta",
}


def rule_kind(logsource):
    kind = KINDS.get(logsource.get("category")) or KINDS.get((logsource.get("product"), logsource.get("service")))
    if not kind:
        raise Unsupported(f"log source {logsource}")
    return kind


def literals(modifiers, raw):
    """Lowercase texts of which at least one must be in the value for the atom to match, or None when there is no such list."""
    if set(modifiers) - {"contains", "startswith", "endswith", "all", "cased"}:
        return None
    out = []
    for value in raw if isinstance(raw, list) else [raw]:
        tokens = _tokens(value) if isinstance(value, str) else []
        if len(tokens) != 1 or not isinstance(tokens[0], str):
            return None
        out.append(tokens[0].lower())
    return out


class Engine:
    """Every rule of a pack, indexed by event kind and field."""

    def __init__(self, rules):
        self.rules = []
        self.fields = collections.defaultdict(lambda: collections.defaultdict(list))   # kind -> field -> [(atom id, test)]
        self.null_atoms = collections.defaultdict(list)                                # kind -> [(atom id, field)]
        self.owners = collections.defaultdict(set)                                     # atom id -> {rule index}
        self.cache = collections.OrderedDict()
        self._atoms, self._need = {}, {}
        for rule in rules:
            try:
                self._add(rule)
            except (Unsupported, re.error, ValueError) as e:
                raise Unsupported(f"{rule.get('path') or rule.get('title')}: {e}") from e
        # One search per field value decides whether any of its text atoms can match. For most log lines none can
        self.quick = {}
        for kind, fields in self.fields.items():
            for field, atoms in fields.items():
                texts = sorted({t for n, _ in atoms for t in self._need[n] or ()}, key=len)
                self.quick[(kind, field)] = (re.compile("|".join(map(re.escape, texts))) if texts else None, [a for a in atoms if self._need[a[0]] is None])

    def _atom(self, kind, key, value):
        field, *mods = key.split("|")
        ident = (kind, key, repr(value))
        if ident not in self._atoms:
            test, null = compile_atom(mods, value)
            n = len(self._atoms)
            self._atoms[ident] = n
            self._need[n] = literals(mods, value)
            self.fields[kind][field].append((n, test))
            if null:
                self.null_atoms[kind].append((n, field))
        return self._atoms[ident]

    def _selection(self, kind, body, used):
        if isinstance(body, dict):
            items = []
            for key, value in body.items():
                n = self._atom(kind, key, value)
                used.add(n)
                items.append(("atom", n))
            return ("and", items)
        if isinstance(body, list) and all(isinstance(x, dict) for x in body):
            return ("or", [self._selection(kind, x, used) for x in body])
        raise Unsupported("keyword search without a field")

    def _add(self, rule):
        kind = rule_kind(rule["logsource"])
        detection = {k: v for k, v in rule["detection"].items() if k not in ("condition", "timeframe")}
        used = set()
        sels = {name: self._selection(kind, body, used) for name, body in detection.items()}
        cond = rule["detection"]["condition"]
        if isinstance(cond, list):
            cond = " or ".join(f"({c})" for c in cond)
        tree = self._inline(parse_condition(cond, list(sels)), sels)
        index = len(self.rules)
        self.rules.append((rule, kind, tree, rule["logsource"].get("product") if kind in ("process", "file") else None))
        for n in used:
            self.owners[n].add(index)

    def _inline(self, node, sels):
        op = node[0]
        if op == "sel":
            return sels[node[1]]
        if op == "not":
            return ("not", self._inline(node[1], sels))
        return (op, [self._inline(x, sels) for x in node[1]])

    def _field_hits(self, kind, field, value):
        key = (kind, field, value)
        hit = self.cache.get(key)
        if hit is None:
            quick, rest = self.quick[(kind, field)]
            atoms = self.fields[kind][field] if quick and quick.search(value.lower()) else rest
            hit = frozenset(n for n, test in atoms if test(value))
            self.cache[key] = hit
            if len(self.cache) > CACHE_SIZE:
                self.cache.popitem(last=False)
        return hit

    def match(self, kind, data, product=None):
        """The rules that match one event. data uses the rules' own field names."""
        if kind not in self.fields:
            return []
        true = set()
        for field in self.fields[kind]:
            value = data.get(field)
            if value is None:
                continue
            for v in value if isinstance(value, (list, tuple)) else (value,):
                if v is not None:
                    true |= self._field_hits(kind, field, v if isinstance(v, str) else str(v))
        if not true:
            return []
        for n, field in self.null_atoms[kind]:
            if data.get(field) is None:
                true.add(n)
        out = []
        for i in sorted({i for n in true for i in self.owners[n]}):
            rule, _, tree, want = self.rules[i]
            if (want is None or product is None or want == product) and _eval(tree, true):
                out.append(rule)
        return out


def _eval(node, true):
    op, arg = node
    if op == "atom":
        return arg in true
    if op == "and":
        return all(_eval(x, true) for x in arg)
    if op == "or":
        return any(_eval(x, true) for x in arg)
    return not _eval(arg, true)
