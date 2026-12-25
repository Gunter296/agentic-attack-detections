"""The rule pack: every Sigma rule and indicator of agentic-attack-detections, in one compressed JSON file.

    agentwarden pack build --from /path/to/agentic-attack-detections
    agentwarden pack info

The pack carries the upstream commit, licence and each rule's path, so an alert can always be traced to its source.
"""
import collections
import csv
import datetime as dt
import gzip
import json
import re
import subprocess
from pathlib import Path

import yaml

DEFAULT = Path(__file__).resolve().parent / "data" / "pack.json.gz"
FORMAT = 2
KEEP = ("id", "title", "level", "logsource", "detection", "tags", "falsepositives", "description")


def _commit(root):
    try:
        out = subprocess.run(["git", "-C", str(root), "log", "-1", "--format=%H %cs"], capture_output=True, text=True, timeout=20)
        return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _rule_dirs(root):
    for d in sorted(root.glob("frameworks/*/sigma")):
        yield d, d.parent.name
    for scope in ("behaviors", "general"):
        if (root / scope / "sigma").is_dir():
            yield root / scope / "sigma", scope


def build(root, out=DEFAULT):
    root = Path(root)
    rules, correlations = [], []
    for folder, scope in _rule_dirs(root):
        for path in sorted(folder.rglob("*.yml")):
            for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
                if not doc:
                    continue
                entry = {k: doc[k] for k in KEEP if k in doc}
                entry.update(scope=scope, path=path.relative_to(root).as_posix())
                if "correlation" in doc:
                    entry["correlation"] = doc["correlation"]
                    correlations.append(entry)
                else:
                    rules.append(entry)
    source = root / "iocs" / "indicators.csv"
    if not rules or not source.exists():
        raise ValueError(f"{root} does not look like a checkout of agentic-attack-detections")
    with open(source, newline="", encoding="utf-8") as f:
        iocs = [{k: r[k] for k in ("type", "value", "confidence", "context", "source", "source_url", "review_by", "framework")}
                for r in csv.DictReader(f)]
    data = {"format": FORMAT,
            "meta": {"source": "https://github.com/ThreatDefence/agentic-attack-detections", "license": "MIT", "commit": _commit(root)},
            "rules": rules, "correlations": correlations, "iocs": iocs}
    sids = {}                                          # Suricata rule number -> framework, or behaviors
    for path in sorted([*root.glob("frameworks/*/suricata/*.rules"), *root.glob("behaviors/suricata/*.rules")]):
        for sid in re.findall(r"\bsid:\s*(\d+);", path.read_text(encoding="utf-8")):
            sids[sid] = path.relative_to(root).parts[-3]
    data["sids"] = sids
    from .sigma import Engine
    Engine(rules)      # fail now, not in production, when a rule cannot be evaluated
    body = json.dumps(data, ensure_ascii=False, separators=(",", ":"), default=str).encode()
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(gzip.compress(body, 9, mtime=0))
    return data


def load(path=None):
    path = Path(path or DEFAULT)
    data = json.loads(gzip.decompress(path.read_bytes()))
    if data.get("format") != FORMAT:
        raise ValueError(f"{path}: pack format {data.get('format')} is not supported, rebuild it with 'agentwarden pack build'")
    return data


def info(data, today=None):
    today = today or dt.date.today().isoformat()
    scopes = collections.Counter("framework" if r["scope"] not in ("behaviors", "general") else r["scope"] for r in data["rules"])
    expired = sum(1 for i in data["iocs"] if i["review_by"] and i["review_by"] < today)
    return {"commit": data["meta"]["commit"], "rules": len(data["rules"]), "rules_by_scope": dict(scopes),
            "correlations": len(data["correlations"]), "suricata_sids": len(data["sids"]), "indicators": len(data["iocs"]), "indicators_past_review": expired,
            "frameworks": len({r["scope"] for r in data["rules"]} - {"behaviors", "general"})}
