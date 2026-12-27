#!/usr/bin/env python3
"""Run the WAF test requests through a real ModSecurity: nginx with libmodsecurity 3, Apache with ModSecurity 2.9.

    apt-get install libnginx-mod-http-modsecurity libapache2-mod-security2
    python3 tests/waf/run_modsecurity.py            # both engines, or name one: nginx apache

Sends every request of run_tests.py twice: with the switches off nothing may be refused and the audit log must name exactly
the expected groups, with td_block on exactly the block tier must be refused. Servers run on loopback in a temporary folder.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import run_tests as t

RULES = t.WAF / "modsecurity"
BLOCK = {g["id"] for g in t.SPEC["groups"] if g["tier"] == "block"}
MODULES = "/usr/lib/apache2/modules"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, engine, root, block):
        self.engine, self.root, self.port, self.log = engine, Path(root), free_port(), Path(root) / "audit.log"
        self.root.chmod(0o755)
        shutil.copytree(RULES, self.root / "td")
        setup = (RULES / "td-agentic-setup.conf").read_text()
        (self.root / "td" / "td-agentic-setup.conf").write_text(setup.replace("td_block=0", f"td_block={int(block)}"))
        (self.root / "modsec.conf").write_text(f"""SecRuleEngine On
SecRequestBodyAccess On
SecAuditEngine RelevantOnly
SecAuditLogFormat JSON
SecAuditLogType Serial
SecAuditLogParts ABHZ
SecAuditLog {self.log}
Include {self.root}/td/td-agentic-setup.conf
Include {self.root}/td/td-agentic.conf
""")
        if engine == "nginx":
            (self.root / "s.conf").write_text(f"""load_module /usr/lib/nginx/modules/ngx_http_modsecurity_module.so;
daemon off; pid {self.root}/pid; error_log {self.root}/error.log;
events {{}}
http {{ access_log off; set_real_ip_from 127.0.0.1; real_ip_header X-Test-Ip; client_body_temp_path {self.root}/b; proxy_temp_path {self.root}/p;
fastcgi_temp_path {self.root}/f; uwsgi_temp_path {self.root}/u; scgi_temp_path {self.root}/g; underscores_in_headers on;
modsecurity on; modsecurity_rules_file {self.root}/modsec.conf;
server {{ listen 127.0.0.1:{self.port}; location / {{ root {self.root}/none; error_page 405 =404 /none; }} }} }}
""")
            argv = ["nginx", "-c", f"{self.root}/s.conf"]
        else:
            mods = "".join(f"LoadModule {m}_module {MODULES}/mod_{f or m}.so\n" for m, f in (("mpm_event", ""), ("authz_core", ""), ("remoteip", ""), ("unique_id", ""), ("security2", "")))
            (self.root / "s.conf").write_text(f"""{mods}ServerName test
Listen 127.0.0.1:{self.port}
PidFile {self.root}/pid
DefaultRuntimeDir {self.root}
ErrorLog {self.root}/error.log
User www-data
Group www-data
DocumentRoot {self.root}
RemoteIPHeader X-Test-Ip
RemoteIPTrustedProxy 127.0.0.1
Include {self.root}/modsec.conf
""")
            argv = ["apache2", "-DFOREGROUND", "-f", f"{self.root}/s.conf"]
        self.process = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                return
            except OSError:
                if self.process.poll() is not None:
                    break
                time.sleep(0.05)
        error = self.process.stderr.read() if self.process.poll() is not None else "it does not listen"
        self.stop()
        sys.exit(f"{engine} did not start: {error}{(self.root / 'error.log').read_text() if (self.root / 'error.log').exists() else ''}")

    def stop(self):
        self.process.terminate()
        self.process.wait(10)
        self.process.stderr.close()

    def send(self, req):
        """The status of one request, sent byte for byte."""
        body = req["body"].encode("latin-1")
        keep = [(k, v) for k, v in req["headers"] if k.lower() not in ("content-length", "connection", "transfer-encoding", "expect")]
        if body and not any(k.lower() == "content-type" for k, _ in keep):
            keep.append(("Content-Type", "application/x-www-form-urlencoded"))
        keep += [("X-Test-Ip", req["ip"]), ("Connection", "close")] + ([("Content-Length", str(len(body)))] if body else [])
        target = req["path"] + ("?" + req["query"] if req["query"] else "")
        with socket.create_connection(("127.0.0.1", self.port), 5) as s:
            s.sendall(f"{req['method']} {target} HTTP/1.1\r\n{''.join(f'{k}: {v}{chr(13)}{chr(10)}' for k, v in keep)}\r\n".encode("latin-1") + body)
            answer = b""
            while chunk := s.recv(65536):
                answer += chunk
        return int(answer.split(b" ", 2)[1])

    def groups(self):
        """Test case number to the groups the audit log names for it."""
        out = []
        for line in self.log.read_text(errors="replace").splitlines() if self.log.exists() else ():
            o = json.loads(line)
            if self.engine == "nginx":
                tags = [x for m in o["transaction"]["messages"] for x in m["details"]["tags"]]
                headers = o["transaction"]["request"]["headers"]
            else:
                tags = [x.split('"]')[0] for m in o["audit_data"].get("messages", []) for x in m.split('[tag "')[1:]]
                headers = o["request"]["headers"]
            out.append((next(v for k, v in headers.items() if k.lower() == "x-case"), {x[11:] for x in tags if x.startswith("td-agentic/")}))
        return dict(out)


def run(engine, block):
    with tempfile.TemporaryDirectory() as root:
        server, wanted = Server(engine, root, block), []
        original = t.expect
        t.expect = lambda name, req, groups, skip=(): wanted.append((name, req, set(groups)))
        try:
            t.signature_cases()
            t.yaml_cases()
        finally:
            t.expect = original
        statuses = []
        try:
            for i, (_, req, _) in enumerate(wanted):
                statuses.append(server.send({**req, "headers": [*req["headers"], ("X-Case", str(i))]}))
            time.sleep(0.5)
        finally:
            server.stop()
        got = server.groups()
        for i, (name, _, groups) in enumerate(wanted):
            refused, seen = block and bool(groups & BLOCK), got.get(str(i), set())
            if seen != groups and not (refused and seen & BLOCK and seen < groups):      # refused on its headers: the body is not read
                t.fail(f"{name} [{engine}]: expected {sorted(groups)}, got {sorted(seen)}")
            if (statuses[i] == 403) != refused:
                t.fail(f"{name} [{engine}, td_block={int(block)}]: status {statuses[i]}")
        print(f"{engine}, td_block={int(block)}: {len(wanted)} requests, {statuses.count(403)} refused")


def main():
    if os.geteuid():
        print("note: Apache needs root to switch to www-data")
    for engine in sys.argv[1:] or ("nginx", "apache"):
        for block in (False, True):
            run(engine, block)
    if t.failures:
        sys.exit(f"{len(t.failures)} failures")
    print("all ModSecurity checks passed")


if __name__ == "__main__":
    main()
