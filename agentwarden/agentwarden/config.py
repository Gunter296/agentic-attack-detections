"""Settings from a YAML file. Everything has a default, and an unknown key is an error, so a typo cannot switch a check off."""
import fnmatch
import ipaddress
from pathlib import Path

import yaml

from .events import Nets

# Addresses that are never blocked, whatever the config says. Python's is_private is not used: it also covers the
# documentation ranges.
NEVER_BLOCK = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
               "::/127", "fc00::/7", "fe80::/10", "ff00::/8"]
HOME = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
SCHEMA = {
    "home_nets": HOME, "servers": [], "trusted_proxies": [], "allowlist": [], "site": "",
    "thresholds": {}, "suppress": [], "pack": None,
    "response": {"min_risk": 60, "min_ai": 0, "ttl_hours": 24, "max_entries": 5000, "webhook": None, "webhook_min_severity": "high"},
    "state": None,
    "enforce": {"mode": "off", "backend": "nftables", "max_new_per_hour": 100},
}
MODES = {True: "on", False: "off", "on": "on", "off": "off", "dry-run": "dry-run"}       # YAML reads a bare on or off as a boolean


class ConfigError(ValueError):
    pass


class Config:
    def __init__(self, raw=None):
        raw = raw or {}
        if not isinstance(raw, dict):
            raise ConfigError("the config file must hold a mapping")
        self._known(raw, SCHEMA, "")
        self._known(raw.get("response") or {}, SCHEMA["response"], "response.")
        self._known(raw.get("enforce") or {}, SCHEMA["enforce"], "enforce.")
        from .behaviors import DEFAULTS
        self.thresholds = raw.get("thresholds") or {}
        self._known(self.thresholds, DEFAULTS, "thresholds.")
        for name, values in self.thresholds.items():
            self._known(values or {}, DEFAULTS[name], f"thresholds.{name}.")
        try:
            self.home = Nets(raw.get("home_nets") or HOME)
            self.trusted = Nets(raw.get("trusted_proxies") or [])
            self.allow = Nets(raw.get("allowlist") or [])
            self.never = Nets(NEVER_BLOCK)
        except ValueError as e:
            raise ConfigError(str(e)) from e
        nets, self.server_names = [], []
        for s in raw.get("servers") or []:
            try:
                ipaddress.ip_network(str(s), strict=False)
                nets.append(s)
            except ValueError:
                self.server_names.append(str(s).lower())
        self.server_nets = Nets(nets)
        self.site = str(raw.get("site") or "")
        self.pack = raw.get("pack")
        self.response = {**SCHEMA["response"], **(raw.get("response") or {})}
        self.state = raw.get("state")
        self.enforce = {**SCHEMA["enforce"], **(raw.get("enforce") or {})}
        if self.enforce["mode"] not in MODES or self.enforce["backend"] not in ("nftables", "nginx", "apache"):
            raise ConfigError("enforce.mode là off, dry-run hoặc on; enforce.backend là nftables, nginx hoặc apache")
        self.enforce["mode"] = MODES[self.enforce["mode"]]
        if self.enforce["mode"] == "on":
            # Behind a proxy that is not named here, every visitor carries the proxy's address, and blocking it closes the site
            missing = [k for k in ("trusted_proxies", "allowlist") if raw.get(k) is None]
            if missing:
                raise ConfigError(f"enforce.mode: on cần khai rõ {' và '.join(missing)} (ghi [] nếu không có), để không tự chặn proxy hay chính bạn")
        self.suppress = raw.get("suppress") or []
        for s in self.suppress:
            if not isinstance(s, dict) or not s.get("id") or not set(s) <= {"id", "entity", "reason"}:
                raise ConfigError("each suppress entry needs an id, and may have an entity and a reason")

    @staticmethod
    def _known(got, want, prefix):
        extra = set(got) - set(want)
        if extra:
            raise ConfigError(f"unknown setting: {', '.join(prefix + str(x) for x in sorted(extra, key=str))}")

    @classmethod
    def load(cls, path=None):
        if not path:
            return cls()
        try:
            return cls(yaml.safe_load(Path(path).read_text(encoding="utf-8")))
        except (OSError, yaml.YAMLError) as e:
            raise ConfigError(f"{path}: {e}") from e

    def is_server(self, e):
        return e.src in self.server_nets or (e.host or "").lower() in self.server_names

    def allowed(self, address):
        return address in self.allow

    def protected(self, address):
        """Why this address must never be blocked, or an empty string."""
        for nets, why in ((self.never, "là địa chỉ nội bộ hoặc đặc biệt"), (self.home, "nằm trong home_nets"), (self.allow, "nằm trong allowlist"),
                          (self.trusted, "nằm trong trusted_proxies")):
            if address in nets:
                return why
        return ""

    def suppressed(self, signal):
        value = signal.entity.split(":", 1)[1]
        for s in self.suppress:
            if not fnmatch.fnmatchcase(signal.id, str(s["id"])):
                continue
            who = str(s.get("entity") or "*")
            if fnmatch.fnmatchcase(value, who) or fnmatch.fnmatchcase(signal.entity, who):
                return True
            try:
                if ipaddress.ip_address(value) in ipaddress.ip_network(who, strict=False):
                    return True
            except ValueError:
                pass
        return False
