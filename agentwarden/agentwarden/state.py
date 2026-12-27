"""The state folder: who is blocked, who must not be, and who changed it. `watch`, the command line and the dashboard all work
on these files under one lock, so each sees what the others did, and the dashboard needs no right to touch the firewall.

  blocklist.json   address -> until, since, by, reason          blocklist.txt, nginx-deny.conf, apache-deny.conf, nftables.nft: the same, to load
  control.json     automation paused or not, and exemptions     audit.jsonl: every change
  status.json      written by watch: alive, mode, last error    incidents.json: written by watch, read by the dashboard
"""
import contextlib
import ipaddress
import json
import os
import time
from pathlib import Path

from .respond import decide, write_atomic

try:
    import fcntl
except ImportError:                      # Windows: one process at a time
    fcntl = None

ALIVE = 15                               # seconds without a heartbeat after which watch counts as stopped
AUDIT_KEEP = 5_000_000                   # bytes before audit.jsonl is moved to audit.jsonl.1


class Refused(ValueError):
    """A change that would be unsafe or makes no sense. The text is shown to the user."""


def canonical(text):
    """One spelling per address. ::ffff:192.0.2.1 is 192.0.2.1: kept apart, a mapped address would slip past every list."""
    try:
        ip = ipaddress.ip_address(str(text).strip())
    except ValueError:
        raise Refused(f"không phải địa chỉ IP: {str(text)[:60]!r}") from None
    if getattr(ip, "scope_id", None):
        raise Refused("không nhận địa chỉ IPv6 có zone")
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def render_nft(blocks, now):
    lines = ["# nft -f nftables.nft : tạo bảng riêng, không đụng tới luật khác", "table inet agentwarden", "delete table inet agentwarden", "table inet agentwarden {"]
    for name, kind, version in (("blocked4", "ipv4_addr", 4), ("blocked6", "ipv6_addr", 6)):
        items = [f"{a} timeout {max(1, int(b['until'] - now))}s" for a, b in sorted(blocks.items()) if ipaddress.ip_address(a).version == version]
        lines += [f"  set {name} {{", f"    type {kind}; flags timeout;"] + ([f"    elements = {{ {', '.join(items)} }}"] if items else []) + ["  }"]
    lines += ["  chain input {", "    type filter hook input priority -10; policy accept;", "    ip saddr @blocked4 counter drop", "    ip6 saddr @blocked6 counter drop", "  }"]
    lines += ["  chain forward {", "    type filter hook forward priority -10; policy accept;", "    ip saddr @blocked4 counter drop", "    ip6 saddr @blocked6 counter drop", "  }", "}", ""]
    return "\n".join(lines)


LOADED = ("blocklist.txt", "nginx-deny.conf", "apache-deny.conf", "nftables.nft")


def render_apache(blocks):
    """mod_rewrite, because a Require in an included file would replace the access rules the site already has."""
    rows = sorted(blocks)
    head = "# Include trong từng <VirtualHost>, trước các luật rewrite khác. Cần mod_rewrite\n"
    if not rows:                                                      # a rule without conditions would refuse everybody
        return head
    conditions = [f"RewriteCond %{{REMOTE_ADDR}} ={a}" for a in rows]
    return head + "RewriteEngine On\n" + " [OR]\n".join(conditions) + "\nRewriteRule ^ - [F]\n"


def no_follow(path, flags):
    """The folder may belong to a less trusted account than ours: do not write through a link it left there."""
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), 0o640)


class Store:
    def __init__(self, cfg, directory):
        self.cfg, self.dir = cfg, Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        # The address you are logged in from, when the shell tells us
        self.own = {(os.environ.get(k) or "").split(" ")[0] for k in ("SSH_CONNECTION", "SSH_CLIENT")} - {""}

    def _read(self, name, default):
        try:
            return json.loads((self.dir / name).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return default

    @contextlib.contextmanager
    def _change(self, now):
        """Read, let the caller edit, write back what differs. Everything happens under the lock."""
        with open(self.dir / ".lock", "a", encoding="utf-8", opener=no_follow) as lock:
            if fcntl:
                fcntl.flock(lock, fcntl.LOCK_EX)
            blocks, control = self.blocks(now), self.control(now)
            before = json.dumps([self._read("blocklist.json", None), self._read("control.json", None)], sort_keys=True)
            notes = []
            yield blocks, control, notes
            if json.dumps([blocks, control], sort_keys=True) != before or not all((self.dir / n).exists() for n in LOADED):
                rows = sorted(blocks)
                write_atomic(self.dir / "blocklist.txt", "".join(f"{a}\n" for a in rows))
                write_atomic(self.dir / "nginx-deny.conf", "# include trong khối http hoặc server, rồi nginx -s reload\n" + "".join(f"deny {a};\n" for a in rows))
                write_atomic(self.dir / "apache-deny.conf", render_apache(blocks))
                write_atomic(self.dir / "nftables.nft", render_nft(blocks, now))
                write_atomic(self.dir / "control.json", json.dumps(control, ensure_ascii=False, indent=1))
                write_atomic(self.dir / "blocklist.json", json.dumps(blocks, ensure_ascii=False, indent=1))
            if notes:
                log = self.dir / "audit.jsonl"
                if log.exists() and log.stat().st_size > AUDIT_KEEP:
                    os.replace(log, self.dir / "audit.jsonl.1")
                with open(log, "a", encoding="utf-8", opener=no_follow) as f:
                    f.writelines(json.dumps({"ts": round(now, 1), **n}, ensure_ascii=False) + "\n" for n in notes)
            self._hand_over()

    def prepare(self):
        """The web server includes a file from here and does not start without it, so the files exist from the first run on."""
        with self._change(time.time()):
            pass

    def _hand_over(self):
        """Files root makes in a service account's folder go to that account, or the service could not change them again."""
        owner = self.dir.stat()
        if getattr(os, "geteuid", lambda: 1)() == 0 and owner.st_uid:
            for file in self.dir.iterdir():
                with contextlib.suppress(OSError):
                    if file.lstat().st_uid == 0:
                        os.chown(file, owner.st_uid, owner.st_gid, follow_symlinks=False)

    # --- reading --------------------------------------------------------------------------------------------------------

    def blocks(self, now=None):
        """Entries still in force. An address allowlisted since it was blocked is let go here."""
        now = time.time() if now is None else now
        return {k: v for k, v in self._read("blocklist.json", {}).items() if v["until"] > now and not self.protected(k)}

    def control(self, now=None):
        now = time.time() if now is None else now
        c = {"paused": None, "exempt": {}, **self._read("control.json", {})}
        c["exempt"] = {k: v for k, v in c["exempt"].items() if v["until"] > now}
        return c

    def status(self, now=None):
        s = self._read("status.json", {})
        s["alive"] = bool(s) and not s.get("stopped") and abs((time.time() if now is None else now) - s.get("time", 0)) < ALIVE
        return s

    def incidents(self):
        return self._read("incidents.json", {"incidents": []})["incidents"]

    def audit(self, limit=200):
        """The newest entries first."""
        try:
            with open(self.dir / "audit.jsonl", "rb") as f:
                f.seek(max(0, f.seek(0, os.SEEK_END) - limit * 1000))
                lines = f.read().decode("utf-8", "replace").splitlines()
        except FileNotFoundError:
            return []
        out = []
        for line in reversed(lines[-limit:]):
            with contextlib.suppress(ValueError):                    # the first line may be cut in half
                out.append(json.loads(line))
        return out

    def stamp(self):
        """Changes when another process changed the list or paused the automation."""
        out = []
        for name in ("blocklist.json", "control.json"):
            with contextlib.suppress(OSError):
                s = os.stat(self.dir / name)
                out.append((s.st_mtime_ns, s.st_ino))
        return out

    def protected(self, address):
        """Why this address must never be blocked, or an empty string."""
        return "là địa chỉ bạn đang đăng nhập SSH" if address in self.own else self.cfg.protected(address)

    # --- changing -------------------------------------------------------------------------------------------------------

    def merge(self, incidents, now=None):
        """Add what the incidents call for. Returns the addresses that are new."""
        now, r, e = time.time() if now is None else now, self.cfg.response, self.cfg.enforce
        ttl, new = float(r["ttl_hours"]) * 3600, []
        with self._change(now) as (blocks, control, notes):
            if control["paused"]:
                return []
            recent = sum(b["by"] == "auto" and b["since"] > now - 3600 for b in blocks.values())
            for i in sorted(incidents, key=lambda i: -i.risk):
                until = min(i.last, now) + ttl
                if until <= now:                                     # an old log must not block an address today
                    continue
                for address in decide(i, self.cfg)[0]:
                    if address in control["exempt"] or self.protected(address):
                        continue
                    old = blocks.get(address)
                    if old:
                        if old["by"] == "auto" and until > old["until"]:
                            old["until"] = until
                        continue
                    if len(blocks) >= r["max_entries"]:
                        continue
                    if e["mode"] != "off" and recent >= e["max_new_per_hour"]:
                        why = f"tự động chặn hơn {e['max_new_per_hour']} địa chỉ trong một giờ"
                        control["paused"] = {"since": now, "by": "auto", "reason": why}
                        notes.append({"action": "pause", "by": "auto", "reason": why})
                        return new
                    top = sorted(i.findings.values(), key=lambda f: -f["signal"].risk)[:3]
                    reason = "; ".join(f["signal"].title for f in top)[:300]
                    blocks[address] = {"until": until, "since": now, "by": "auto", "reason": reason, "incident": i.id, "risk": i.risk, "ai": i.ai}
                    notes.append({"action": "block", "address": address, "by": "auto", "incident": i.id, "risk": i.risk, "ai": i.ai, "reason": reason})
                    recent += 1
                    new.append(address)
        return new

    def block(self, address, by, hours=None, reason="", now=None):
        now, address = time.time() if now is None else now, canonical(address)
        hours = float(self.cfg.response["ttl_hours"] if hours is None else hours)
        if not 0 < hours <= 24 * 365:
            raise Refused("số giờ phải lớn hơn 0 và không quá một năm")
        why = self.protected(address)
        if why:
            raise Refused(f"không chặn {address}: {why}")
        with self._change(now) as (blocks, control, notes):
            if address not in blocks and len(blocks) >= self.cfg.response["max_entries"]:
                raise Refused("danh sách chặn đã đầy (response.max_entries)")
            control["exempt"].pop(address, None)
            blocks[address] = {"until": now + hours * 3600, "since": now, "by": by, "reason": str(reason)[:300]}
            notes.append({"action": "block", "address": address, "by": by, "hours": hours, "reason": str(reason)[:300]})
        return address

    def unblock(self, address, by, hours=24.0, now=None):
        """Let an address go, and keep the automation from blocking it again for a while."""
        now, address = time.time() if now is None else now, canonical(address)
        with self._change(now) as (blocks, control, notes):
            known = blocks.pop(address, None) is not None
            control["exempt"][address] = {"until": now + hours * 3600, "by": by}
            notes.append({"action": "unblock", "address": address, "by": by, "hours": hours})
        return known

    def end_exemption(self, address, by, now=None):
        now, address = time.time() if now is None else now, canonical(address)
        with self._change(now) as (_, control, notes):
            if control["exempt"].pop(address, None):
                notes.append({"action": "end-exemption", "address": address, "by": by})

    def clear(self, by, now=None):
        """The emergency exit: nobody is blocked and the automation stays off until resume()."""
        now = time.time() if now is None else now
        with self._change(now) as (blocks, control, notes):
            count = len(blocks)
            blocks.clear()
            control["paused"] = {"since": now, "by": by, "reason": "gỡ toàn bộ"}
            notes.append({"action": "clear", "by": by, "count": count})
        return count

    def pause(self, by, now=None):
        now = time.time() if now is None else now
        with self._change(now) as (_, control, notes):
            if not control["paused"]:
                control["paused"] = {"since": now, "by": by, "reason": "tạm dừng bằng tay"}
                notes.append({"action": "pause", "by": by})

    def resume(self, by, now=None):
        now = time.time() if now is None else now
        with self._change(now) as (_, control, notes):
            if control["paused"]:
                control["paused"] = None
                notes.append({"action": "resume", "by": by})

    def note(self, now=None, **entry):
        with self._change(time.time() if now is None else now) as (_, _, notes):
            notes.append(entry)
