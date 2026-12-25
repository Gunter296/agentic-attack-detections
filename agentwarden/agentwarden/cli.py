"""Command line."""
import argparse
import json
import os
import signal
import sys
import time
from pathlib import Path

from . import __version__, pack, report, simulate
from .config import Config, ConfigError
from .detector import Detector
from .events import Stats, parse_line, read_files
from .incidents import SEVERITIES, Book
from .enforce import EnforceError, Enforcer
from .respond import announce, notify, write_atomic
from .state import Refused, Store


def analyse(paths, cfg, rules):
    detector, book, stats = Detector(cfg, rules), Book(cfg.thresholds), Stats()
    for event in read_files(paths, cfg, stats):
        for s in detector.process(event):
            book.add(s)
    return book, stats


def write_reports(incidents, cfg, stats, args):
    if args.json:
        text = report.as_json(incidents, cfg, stats)
        print(text) if args.json == "-" else write_atomic(args.json, text)
    if args.html:
        write_atomic(args.html, report.as_html(incidents, cfg, stats))


def save_incidents(store, incidents, cfg, stats):
    write_atomic(store.dir / "incidents.json", report.as_json(incidents[:500], cfg, stats), 0o640)      # what the dashboard shows


def cmd_scan(args, cfg):
    book, stats = analyse(args.files, cfg, pack.load(cfg.pack))
    incidents = book.ranked(args.min_risk, args.min_ai)
    write_reports(incidents, cfg, stats, args)
    if args.json != "-":
        print(report.as_text(incidents, cfg, stats, verbose=args.verbose))
    if stats.lines and stats.unread > stats.lines / 2:
        print(f"cảnh báo: {stats.unread}/{stats.lines} dòng không đọc được, kiểm tra định dạng log", file=sys.stderr)
    folder = args.state                                      # a scan of an old log writes the list only when asked, and never loads it
    if folder:
        store = Store(cfg, folder)
        store.merge(incidents)
        save_incidents(store, incidents, cfg, stats)
    if args.fail_on and any(SEVERITIES.index(i.severity) >= SEVERITIES.index(args.fail_on) for i in incidents):
        return 3
    return 0


class Tail:
    """New lines of a growing file. Survives rotation and truncation."""

    def __init__(self, path, from_start):
        self.path, self.file, self.inode, self.rest = path, None, None, b""
        self._open(from_start)

    def _open(self, from_start):
        try:
            self.file = open(self.path, "rb")
        except OSError:
            self.file = None
            return
        self.inode, self.rest = os.fstat(self.file.fileno()).st_ino, b""
        if not from_start:
            self.file.seek(0, os.SEEK_END)

    def _read(self):
        while True:
            chunk = self.file.read(1 << 20)
            if not chunk:
                return
            *lines, self.rest = (self.rest + chunk).split(b"\n")
            if len(self.rest) > 1 << 21:                      # a line without an end is not a log line
                self.rest = b""
            for line in lines:
                yield line.decode("utf-8", "replace")

    def lines(self):
        if self.file is None:
            self._open(True)
            if self.file is None:
                return
        yield from self._read()
        try:
            now = os.stat(self.path)
        except OSError:
            return
        if now.st_ino != self.inode:
            yield from self._read()                           # what was written to the old file before the switch
            self.file.close()
            self._open(True)
            if self.file:
                yield from self._read()
        elif now.st_size < self.file.tell():
            self.file.seek(0)
            self.rest = b""
            yield from self._read()

    def close(self):
        if self.file:
            self.file.close()


def cmd_watch(args, cfg):
    folder = args.state or cfg.state
    if cfg.enforce["mode"] != "off" and not folder:
        raise ConfigError("enforce cần thư mục trạng thái: --state DIR hoặc mục state trong cấu hình")
    detector, book, stats = Detector(cfg, pack.load(cfg.pack)), Book(cfg.thresholds), Stats()
    store = Store(cfg, folder) if folder else None
    enforcer = Enforcer(cfg, store) if store else None
    if enforcer:
        store.prepare()
        enforcer.sync(strict=True)                            # a firewall that cannot be loaded should stop the start, not surprise you later
    tails, told, stop = [Tail(p, args.from_start) for p in args.files], {}, []
    for name in (signal.SIGINT, signal.SIGTERM):
        signal.signal(name, lambda *_: stop.append(1))
    say = lambda text: print(text, file=sys.stderr, flush=True)   # noqa: E731
    say(f"theo dõi {len(tails)} file, Ctrl+C để dừng" + (f"; chặn: {enforcer.mode} ({enforcer.backend})" if enforcer else ""))

    def tell(send, *what):
        try:
            send(*what)
        except (OSError, ValueError) as e:
            say(f"webhook lỗi: {type(e).__name__}")

    saved, stamp, error, paused = 0.0, None, "", bool(store and store.control()["paused"])
    while True:
        batch = []
        for tail in tails:
            for line in tail.lines():
                stats.lines += 1
                event = parse_line(line, cfg)
                if event:
                    stats.events += 1
                    batch.append(event)
        for event in sorted(batch, key=lambda e: e.ts):
            for s in detector.process(event):
                incident = book.add(s)
                level = SEVERITIES.index(incident.severity)
                if incident.risk >= args.min_risk and level > told.get(incident.number, -1):      # once per incident and severity
                    told[incident.number] = level
                    print(report.as_text([incident], cfg, stats).split("\n", 2)[2], flush=True)
                    tell(notify, incident, cfg)
        ending = bool(stop) or args.once
        due = ending or not saved or time.monotonic() - saved >= args.every
        if due:
            fresh = [i for i in book.incidents if i.changed]
            for i in fresh:
                i.changed = False
            if store:
                store.merge(book.incidents)
            if fresh or not saved:
                ranked = book.ranked(args.min_risk, args.min_ai)
                write_reports(ranked, cfg, stats, args)
                if store:
                    save_incidents(store, ranked, cfg, stats)
            saved = time.monotonic()
        if store and (due or store.stamp() != stamp):         # the command line and the dashboard edit the same list
            enforcer.sync()
            stamp, pause = store.stamp(), store.control()["paused"]
            if enforcer.error and enforcer.error != error:
                say(f"lỗi khi áp luật chặn: {enforcer.error}")
                tell(announce, f"lỗi khi áp luật chặn: {enforcer.error}", cfg)
            if pause and not paused and pause["by"] == "auto":
                say(f"đã tạm dừng tự động chặn: {pause['reason']}")
                tell(announce, f"đã tạm dừng tự động chặn: {pause['reason']}", cfg)
            error, paused = enforcer.error, bool(pause)
            write_atomic(store.dir / "status.json", json.dumps({
                "time": time.time(), "stopped": ending, "mode": enforcer.mode, "backend": enforcer.backend, "applied": sorted(enforcer.applied or ()) if enforcer.mode == "on" else [],
                "error": enforcer.error, "lines": stats.lines, "events": stats.events, "incidents": len(book.incidents)}, ensure_ascii=False))
        if ending:
            for tail in tails:
                tail.close()
            return 0
        time.sleep(0.5)


def open_store(args, cfg):
    folder = args.state or cfg.state
    if not folder:
        raise ConfigError("cần --state DIR hoặc mục state trong cấu hình")
    store = Store(cfg, folder)
    store.prepare()
    return store


def settle(store, cfg):
    """After a change by hand: leave the firewall to a running watch, or load it here."""
    if cfg.enforce["mode"] != "on":
        print("Chỉ cập nhật danh sách, vì enforce.mode không phải on.")
    elif store.status()["alive"]:
        print("watch đang chạy và sẽ áp dụng trong khoảng một giây.")
    else:
        Enforcer(cfg, store).sync(strict=True)
        print("Đã nạp vào " + cfg.enforce["backend"] + ".")


def cmd_block(args, cfg):
    store = open_store(args, cfg)
    print("Đã chặn " + store.block(args.address, "cli", args.hours, args.reason))
    settle(store, cfg)
    return 0


def cmd_unblock(args, cfg):
    store = open_store(args, cfg)
    if args.all == bool(args.address):
        raise ConfigError("cần một địa chỉ, hoặc --all")
    if args.all:
        print(f"Đã gỡ {store.clear('cli')} địa chỉ và tạm dừng tự động chặn. Bật lại bằng: agentwarden resume")
    else:
        known = store.unblock(args.address, "cli", args.hours)
        print(f"{'Đã gỡ chặn' if known else 'Địa chỉ không bị chặn'}; tự động sẽ không chặn {args.address} trong {args.hours:g} giờ.")
    settle(store, cfg)
    return 0


def cmd_pause(args, cfg):
    store = open_store(args, cfg)
    getattr(store, args.command)("cli")
    print("Đã tạm dừng tự động chặn. Các địa chỉ đang chặn vẫn giữ nguyên." if args.command == "pause" else "Đã bật lại tự động chặn.")
    return 0


def cmd_blocks(args, cfg):
    store = open_store(args, cfg)
    status, control, blocks = store.status(), store.control(), store.blocks()
    if status["alive"]:
        print(f"watch đang chạy, chặn: {status['mode']} ({status['backend']})" + (f", LỖI: {status['error']}" if status["error"] else ""))
    else:
        print("watch không chạy")
    if control["paused"]:
        print(f"tự động chặn đang tạm dừng: {control['paused']['reason']}")
    for a, b in sorted(blocks.items(), key=lambda x: x[1]["until"]):
        print(f"{a:<40} còn {(b['until'] - time.time()) / 3600:5.1f} giờ  {b['by']:<5} {report.clean(b['reason'], 90)}")
    print(f"{len(blocks)} địa chỉ đang chặn")
    return 0


def cmd_dashboard(args, cfg):
    from .dashboard import serve
    serve(open_store(args, cfg), cfg, args.host, args.port, args.behind_tls)
    return 0


def cmd_pack(args, cfg):
    if args.action == "build":
        if not args.source:
            raise ConfigError("cần --from <thư mục agentic-attack-detections>")
        pack.build(args.source, args.out or pack.DEFAULT)
    print(json.dumps(pack.info(pack.load(args.out or cfg.pack)), indent=1))
    return 0


def cmd_selftest(args, cfg):
    rules, bad = pack.load(cfg.pack), 0
    for r in simulate.selftest(lambda paths: analyse(paths, cfg, rules)[0].ranked()):
        bad += not r["ok"]
        print(f"{'OK  ' if r['ok'] else 'SAI '} {r['scenario']:<22} risk {r['risk']:>3}  AI {r['ai']:>3}   mong đợi {r['expected']}")
    return 1 if bad else 0


def cmd_simulate(args, cfg):
    for path in simulate.write(args.out, args.scenario):
        print(path)
    return 0


def cmd_tripwire(args, cfg):
    from .tripwire import serve
    serve(args.log, args.host, args.port, args.base, args.trusted_proxy or ["127.0.0.1/32", "::1/128"])
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="agentwarden", description="Phát hiện và ngăn chặn tấn công do AI agent điều khiển.")
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("-c", "--config", help="file cấu hình YAML")
    sub = ap.add_subparsers(dest="command", required=True)

    def state(p):
        p.add_argument("--state", "--block-dir", metavar="DIR", help="thư mục trạng thái: danh sách chặn, nhật ký, dữ liệu cho dashboard")

    def common(p):
        p.add_argument("files", nargs="+", help="file log (.gz được, - là stdin khi dùng scan); định dạng tự nhận")
        p.add_argument("--min-risk", type=int, default=35, help="chỉ báo sự cố có risk từ mức này (35)")
        p.add_argument("--min-ai", type=int, default=60, help="hoặc điểm AI từ mức này dù risk thấp (60; 0 để tắt)")
        p.add_argument("--json", metavar="FILE", help="ghi báo cáo JSON (- để in ra)")
        p.add_argument("--html", metavar="FILE", help="ghi báo cáo HTML")
        state(p)

    p = sub.add_parser("scan", help="phân tích log đã có")
    common(p)
    p.add_argument("-v", "--verbose", action="store_true", help="in cả bằng chứng")
    p.add_argument("--fail-on", choices=SEVERITIES, help="thoát với mã 3 khi có sự cố từ mức này")
    p.set_defaults(run=cmd_scan)
    p = sub.add_parser("watch", help="theo dõi log theo thời gian thực")
    common(p)
    p.add_argument("--from-start", action="store_true", help="đọc cả phần đã có trong file")
    p.add_argument("--every", type=float, default=5, help="số giây giữa hai lần ghi báo cáo và blocklist (5)")
    p.add_argument("--once", action="store_true", help=argparse.SUPPRESS)
    p.set_defaults(run=cmd_watch)
    p = sub.add_parser("dashboard", help="giao diện web để xem sự cố, chặn và gỡ chặn")
    state(p)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8200)
    p.add_argument("--behind-tls", action="store_true", help="đang đứng sau reverse proxy HTTPS (cookie chỉ gửi qua HTTPS)")
    p.set_defaults(run=cmd_dashboard)
    p = sub.add_parser("blocks", help="xem danh sách đang chặn")
    state(p)
    p.set_defaults(run=cmd_blocks)
    p = sub.add_parser("block", help="chặn một địa chỉ")
    p.add_argument("address")
    p.add_argument("--hours", type=float, help="mặc định response.ttl_hours")
    p.add_argument("--reason", default="")
    state(p)
    p.set_defaults(run=cmd_block)
    p = sub.add_parser("unblock", help="gỡ chặn một địa chỉ, hoặc gỡ tất cả")
    p.add_argument("address", nargs="?")
    p.add_argument("--all", action="store_true", help="khẩn cấp: gỡ hết và tạm dừng tự động chặn")
    p.add_argument("--hours", type=float, default=24, help="không tự động chặn lại trong số giờ này (24)")
    state(p)
    p.set_defaults(run=cmd_unblock)
    for name, text in (("pause", "tạm dừng tự động chặn, giữ các địa chỉ đang chặn"), ("resume", "bật lại tự động chặn")):
        p = sub.add_parser(name, help=text)
        state(p)
        p.set_defaults(run=cmd_pause)
    p = sub.add_parser("tripwire", help="chạy máy chủ bẫy")
    p.add_argument("--log", required=True, help="file JSONL ghi sự kiện, đưa file này cho scan hoặc watch")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8099)
    p.add_argument("--base", default="ops-portal", help="đoạn đường dẫn đầu của bẫy")
    p.add_argument("--trusted-proxy", action="append", help="mạng của reverse proxy được tin X-Forwarded-For (mặc định loopback)")
    p.set_defaults(run=cmd_tripwire)
    p = sub.add_parser("selftest", help="chạy kịch bản giả lập và kiểm tra kết quả")
    p.set_defaults(run=cmd_selftest)
    p = sub.add_parser("simulate", help="ghi log giả lập để thử pipeline, không gửi gói tin nào")
    p.add_argument("--out", required=True)
    p.add_argument("--scenario", action="append", choices=sorted(simulate.SCENARIOS))
    p.set_defaults(run=cmd_simulate)
    p = sub.add_parser("pack", help="xem hoặc dựng lại gói rule")
    p.add_argument("action", choices=("info", "build"))
    p.add_argument("--from", dest="source", metavar="DIR")
    p.add_argument("--out", metavar="FILE")
    p.set_defaults(run=cmd_pack)

    args = ap.parse_args(argv)
    try:
        return args.run(args, Config.load(args.config))
    except BrokenPipeError:                                   # "| head" closed the pipe
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except (ConfigError, Refused, EnforceError, ValueError, OSError) as e:
        print(f"lỗi: {e}", file=sys.stderr)
        return 2
