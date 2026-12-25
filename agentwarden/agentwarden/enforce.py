"""Loads the blocklist into nftables, nginx or Apache. Off unless the config turns it on.

  off       only the files are written
  dry-run   as off, and the audit log says what would have been loaded
  on        nftables: replaces the table inet agentwarden, in one transaction, and touches no other table
            nginx:    checks that nginx reads nginx-deny.conf and that its configuration is valid, then reloads it
            apache:   the same with apache-deny.conf

Commands are fixed argument lists. No shell is involved and nothing from a log reaches one: the files hold only addresses that
went through the ipaddress module.
"""
import os
import shutil
import subprocess
import time

SLACK = 600                              # seconds a moved expiry may lag in the kernel before the table is loaded again
CHECK = 60                               # seconds between checks that nobody flushed the table


PATH = os.environ.get("PATH", "") + ":/usr/sbin:/sbin:/usr/local/sbin"


class EnforceError(RuntimeError):
    pass


def run(*argv):
    path = shutil.which(argv[0], path=PATH)
    if not path:
        raise EnforceError(f"không tìm thấy lệnh {argv[0]}")
    try:
        done = subprocess.run([path, *argv[1:]], stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=30, env={**os.environ, "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired) as e:
        raise EnforceError(f"{argv[0]}: {type(e).__name__}") from e
    if done.returncode:
        raise EnforceError(f"{' '.join(argv[:2])}: {(done.stderr.strip() or 'mã lỗi ' + str(done.returncode))[-300:]}")
    return done.stdout


class Enforcer:
    def __init__(self, cfg, store, run=run):
        self.mode, self.backend, self.store, self.run = cfg.enforce["mode"], cfg.enforce["backend"], store, run
        self.applied, self.applied_at, self.checked, self.error, self.retry = None, None, 0.0, "", 0.0

    def _stale(self, blocks, now):
        if self.applied is None or set(blocks) != set(self.applied):
            return True
        if self.backend != "nftables":                               # web servers know no expiry: only the set of addresses matters
            return False
        return any(b["until"] - self.applied[a] > SLACK or self.applied[a] <= now or self.applied[a] - b["until"] > 1 for a, b in blocks.items())

    def _load(self, blocks, now):
        if self.backend == "nginx":
            target = str((self.store.dir / "nginx-deny.conf").resolve())
            if f"# configuration file {target}:" not in self.run("nginx", "-T"):         # -T also tests the configuration
                raise EnforceError(f"nginx chưa đọc file chặn, hãy thêm vào khối http: include {target};")
            self.run("nginx", "-s", "reload")
        elif self.backend == "apache":
            target, control = str((self.store.dir / "apache-deny.conf").resolve()), "apache2ctl" if shutil.which("apache2ctl", path=PATH) else "apachectl"
            self.run(control, "-t")
            if target not in self.run(control, "-t", "-D", "DUMP_INCLUDES"):
                raise EnforceError(f"Apache chưa đọc file chặn, hãy thêm vào từng <VirtualHost>: Include {target}")
            self.run(control, "graceful")
        else:
            from .state import render_nft
            from .respond import write_atomic
            write_atomic(self.store.dir / "nftables.nft", render_nft(blocks, now))       # fresh remaining times
            self.run("nft", "-f", str(self.store.dir / "nftables.nft"))

    def sync(self, now=None, strict=False):
        """Bring the firewall in line with the list. True when it loaded something. Errors are kept in self.error and retried."""
        now = time.time() if now is None else now
        if self.mode == "off" or (self.error and now < self.retry and not strict):
            return False
        blocks = self.store.blocks(now)
        try:
            if self.mode == "on" and self.backend == "nftables" and self.applied is not None and now - self.checked >= CHECK:
                self.checked = now
                try:
                    self.run("nft", "list", "chain", "inet", "agentwarden", "input")
                except EnforceError:
                    self.applied = None                              # a firewall restart flushed the table
            if not self._stale(blocks, now):
                return False
            if self.mode == "on":
                self._load(blocks, now)
            elif set(blocks) - set(self.applied or ()):
                self.store.note(now, action="dry-run", by="auto", reason=f"sẽ nạp {len(blocks)} địa chỉ vào {self.backend}")
            self.applied, self.applied_at, self.error, self.checked = {a: b["until"] for a, b in blocks.items()}, now, "", now
            return True
        except EnforceError as e:
            if str(e) != self.error:
                self.store.note(now, action="error", by="auto", reason=str(e))
            self.error, self.retry = str(e), now + 30
            if strict:
                raise
            return False
