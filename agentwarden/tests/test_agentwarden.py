"""python3 -m unittest discover -s tests    (standard library and PyYAML only)"""
import io
import json
import os
import random
import re
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = ROOT.parent
sys.path.insert(0, str(ROOT))

from agentwarden import cli, dashboard, pack, report, respond, sigma, simulate   # noqa: E402
from agentwarden.behaviors import attack_kinds                         # noqa: E402
from agentwarden.config import Config, ConfigError                     # noqa: E402
from agentwarden.detector import Detector                              # noqa: E402
from agentwarden.events import Event, Stats, client_address, Nets, parse_line, parse_time, read_file, web_event   # noqa: E402
from agentwarden.enforce import EnforceError, Enforcer                 # noqa: E402
from agentwarden.incidents import Book                                 # noqa: E402
from agentwarden.iocs import Indicators                                # noqa: E402
from agentwarden.signals import Keyed, Signal, Window                  # noqa: E402
from agentwarden.state import Refused, Store, canonical                # noqa: E402
from agentwarden.tripwire import Tripwire, make_server                 # noqa: E402

PACK = pack.load()
T = simulate.START


def run(events, cfg=None, today=None):
    cfg = cfg or Config()
    detector, book = Detector(cfg, PACK, today), Book(cfg.thresholds)
    for e in events:
        e = parse_line(json.dumps(e), cfg) if isinstance(e, dict) else e
        for s in detector.process(e):
            book.add(s)
    return book


def ids(book):
    return {k for i in book.incidents for k in i.findings}


class SigmaTests(unittest.TestCase):
    @unittest.skipUnless((UPSTREAM / "tests/sigma/fixtures").is_dir(), "needs the upstream repository around this folder")
    def test_every_upstream_fixture(self):
        rules = {Path(r["path"]).stem: r for r in PACK["rules"]}
        checked = 0
        for path in sorted((UPSTREAM / "tests/sigma/fixtures").glob("*.jsonl")):
            if path.stem not in rules:
                continue                                       # retired frameworks are not in the pack
            rule = rules[path.stem]
            engine, kind = sigma.Engine([rule]), sigma.rule_kind(rule["logsource"])
            for line in path.read_text(encoding="utf-8").splitlines():
                case = json.loads(line)
                checked += 1
                self.assertEqual(bool(engine.match(kind, case["event"])), case["expected"], f"{path.stem}: {case['name']}")
        self.assertGreater(checked, 1000)

    def rule(self, detection, **kw):
        return {"id": "x", "title": "x", "scope": "general", "logsource": {"category": "webserver"}, "detection": detection, **kw}

    def test_wildcards_and_escapes(self):
        for pattern, value, want in ((r"a*c", "abbc", True), (r"a\*c", "abc", False), (r"a\*c", "a*c", True), (r"C:\Temp\x", r"c:\temp\X", True), (r"a?c", "ac", False)):
            e = sigma.Engine([self.rule({"s": {"f": pattern}, "condition": "s"})])
            self.assertEqual(bool(e.match("web", {"f": value})), want, (pattern, value))

    def test_not_null_and_of(self):
        e = sigma.Engine([self.rule({"s1": {"f|contains": "a"}, "s2": {"g|contains": "b"}, "filter": {"h": None}, "condition": "1 of s* and not filter"})])
        self.assertTrue(e.match("web", {"f": "xa", "h": "1"}))
        self.assertFalse(e.match("web", {"f": "xa"}))

    def test_unsupported_rules_are_an_error(self):
        for detection in ({"s": ["keyword"], "condition": "s"}, {"s": {"f|base64": "x"}, "condition": "s"}, {"s": {"f": "x"}, "condition": "s and t"}, {"s": {"f": "x"}, "condition": "(s"}):
            with self.assertRaises(sigma.Unsupported):
                sigma.Engine([self.rule(detection)])


class ParserTests(unittest.TestCase):
    cfg = Config({"trusted_proxies": ["10.0.0.1"], "site": "shop.example"})

    def test_combined(self):
        e = parse_line(r'203.0.113.9 - bob [29/Nov/2026:10:00:00 +0700] "GET /a?b=1 HTTP/1.1" 404 12 "-" "x\x22y"', self.cfg)
        self.assertEqual((e.src, e.user, e.host, e.data["cs-uri-stem"], e.data["cs-uri-query"], e.data["cs-user-agent"]), ("203.0.113.9", "bob", "shop.example", "/a", "b=1", 'x"y'))
        self.assertEqual(e.ts, parse_time("2026-11-29T03:00:00Z"))

    def test_forwarded_for_is_believed_only_from_a_trusted_proxy(self):
        trusted = Nets(["10.0.0.1"])
        self.assertEqual(client_address("203.0.113.9", "8.8.8.8", trusted), "203.0.113.9")
        self.assertEqual(client_address("10.0.0.1", "8.8.8.8, 203.0.113.9", trusted), "203.0.113.9")
        self.assertEqual(client_address("10.0.0.1", "garbage", trusted), "10.0.0.1")

    def test_json_formats(self):
        for obj, kind in (
            ({"timestamp": "2026-12-01T09:14:16.123456+0000", "event_type": "http", "src_ip": "203.0.113.9", "dest_ip": "10.0.0.5", "http": {"url": "/", "status": 200}}, "web"),
            ({"timestamp": "2026-12-01T09:14:16.123456+0000", "event_type": "http", "src_ip": "10.0.0.5", "dest_ip": "203.0.113.9", "http": {"url": "/", "hostname": "x"}}, "proxy"),
            ({"ts": 1.7e9, "id.orig_h": "10.0.0.5", "id.resp_h": "1.1.1.1", "query": "a.example"}, "dns"),
            ({"EventID": 1, "UtcTime": "2026-12-01 09:14:16.123", "Image": "C:\\x\\nmap.exe", "Computer": "pc"}, "process"),
            ({"winlog": {"event_id": 22, "event_data": {"QueryName": "a.example"}}, "@timestamp": "2026-12-01T09:14:16.123Z"}, "dns"),
            ({"eventTime": "2026-12-01T09:14:16Z", "eventSource": "sts.amazonaws.com", "eventName": "X", "sourceIPAddress": "203.0.113.9"}, "cloudtrail"),
            ({"TimeGenerated": "2026-12-01T09:14:16.1234567Z", "UserPrincipalName": "a@b", "ResultType": "50126", "IPAddress": "203.0.113.9"}, "azure_signin"),
            ({"published": "2026-12-01T09:14:16.123Z", "eventType": "user.session.start", "client": {"ipAddress": "203.0.113.9"}}, "okta"),
        ):
            e = parse_line(json.dumps(obj), self.cfg)
            self.assertIsNotNone(e, kind)
            self.assertEqual(e.kind, kind)

    def test_bad_lines_never_raise(self):
        r = random.Random(3)
        seeds = ['{"timestamp":"2026-12-01T09:14:16.1+0000","event_type":"http","http":[1]}', '{"EventID":3,"UtcTime":"2026-12-01 09:14:16","DestinationPort":"x"}', '{"kind":"web","ts":"nan"}',
                 '{"eventSource":"a","eventName":"b","eventTime":"2026-12-01T00:00:00Z","userIdentity":"text"}', "[" * 5000, '{"a":' * 3000, '{"ts":1e999,"kind":"web"}', "\x00\xff", '{"kind":"net","ts":1,"port":"x","src":"10.0.0.1","dst":"8.8.8.8"}',
                 '203.0.113.9 - - [99/Foo/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "-"', '{"kind":"web","ts":1,"src":"1.1.1.1","cs-uri":5,"sc-status":"abc"}']
        detector = Detector(Config(), PACK)
        for s in seeds + ["".join(r.choice(s) for _ in range(60)) for s in seeds for _ in range(50)]:
            e = parse_line(s, self.cfg)
            if e:
                detector.process(e)
        r = random.Random(4)
        odd = [None, "", "x", [], {}, [1], {"a": 1}, True, -1, 1e308, "é\x00", [[["x"]]], 7]
        eve = [{"timestamp": "2026-12-01T09:14:16.1+0000", "event_type": "alert", "src_ip": "203.0.113.9", "alert": {"signature_id": 3800001, "metadata": {"confidence": ["High"]}}},
               {"ts": T, "kind": "alert", "sid": "3800001", "signature": "x", "confidence": "high", "techniques": ["T1595"], "src": "203.0.113.9"}]
        for scenario in simulate.SCENARIOS:                    # each field of real events replaced with something else
            for o in simulate.rows(scenario)[:25] + eve:
                for key in o:
                    e = parse_line(json.dumps({**o, key: r.choice(odd)}), self.cfg)
                    if e:
                        for s in detector.process(e):
                            Book().add(s)

    def test_cloudtrail_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "ct.json"
            path.write_text(json.dumps({"Records": [json.loads(json.dumps(o)) for o in simulate.rows("stolen-cloud-keys")]}))
            stats = Stats()
            self.assertEqual(len(list(read_file(path, self.cfg, stats))), 44)
            self.assertEqual(stats.unread, 0)


class BehaviorTests(unittest.TestCase):
    def test_scenarios(self):
        for name, (_, r0, r1, a0, a1) in simulate.SCENARIOS.items():
            for seed in range(3):
                found = run(simulate.rows(name, seed)).ranked()
                risk, ai = max((i.risk for i in found), default=0), max((i.ai for i in found), default=0)
                self.assertTrue(r0 <= risk <= r1 and a0 <= ai <= a1, f"{name} seed {seed}: risk {risk}, AI {ai}")

    @unittest.skipUnless((UPSTREAM / "lab/probing/web-requests.jsonl").exists(), "needs the upstream recordings")
    def test_recorded_scanners_are_hostile_but_not_called_ai(self):
        for line in (UPSTREAM / "lab/probing/web-requests.jsonl").read_text(encoding="utf-8").splitlines():
            r = json.loads(line)
            found = run([web_event(T + q["t"], "203.0.113.9", "t", q["method"], q["target"], q["status"], q["ua"]) for q in r["first"]]).ranked()
            self.assertGreaterEqual(found[0].risk, 35, r["tool"])
            self.assertLess(found[0].ai, 30, r["tool"])

    def test_ordinary_requests_are_not_attacks(self):
        for uri in ("/search?q=union+square+hotels", "/static/js/../css/site.css", "/redirect?url=https://www.example.org/pricing", "/calc?expr=7*7", "/template?name={{username}}",
                    "/a?name=o%27brien", "/sort?by=id;asc", "/wiki/Select_union", "/q?x=cats%20and%20dogs", "/item?id=5&and=5"):
            self.assertEqual(attack_kinds(uri), frozenset(), uri)

    def test_double_encoding_is_read(self):
        self.assertIn("file read", attack_kinds("/a?f=..%252f..%252fetc%252fpasswd"))

    def test_even_pauses_are_a_timer_not_an_agent(self):
        rows = simulate.rows("quiet-agent")
        for n, o in enumerate(rows):
            o["ts"] = T + n * 10
        self.assertIn("AW-B04", ids(run(simulate.rows("quiet-agent"))))
        self.assertNotIn("AW-B04", ids(run(rows)))

    def test_grandparent_agent_is_found_and_a_person_is_not(self):
        self.assertIn("AW-B10", ids(run(simulate.rows("agent-on-host"))))
        person = [simulate.process(T, "h", 10, 1, "/bin/bash", "-bash"), simulate.process(T + 5, "h", 11, 10, "/usr/bin/nmap", "nmap 10.0.0.1")]
        self.assertNotIn("AW-B10", ids(run(person)))

    def test_reused_pid_loop_ends(self):
        run([simulate.process(T, "h", 10, 11, "/bin/a", "a"), simulate.process(T, "h", 11, 10, "/bin/b", "b"), simulate.process(T, "h", 12, 11, "/usr/bin/nmap", "nmap x")])

    def test_callback_needs_a_recent_request(self):
        request = simulate.web(T, "203.0.113.30", "/")
        flow = {"kind": "net", "src": "10.0.0.5", "dst": "203.0.113.30", "port": 4444}
        self.assertIn("AW-B07", ids(run([request, {**flow, "ts": T + 60}])))
        self.assertNotIn("AW-B07", ids(run([request, {**flow, "ts": T + 900}])))
        self.assertNotIn("AW-B07", ids(run([request, {**flow, "ts": T + 60, "port": 25}])))

    def test_slow_failures_are_not_a_steady_spray(self):
        r = random.Random(1)
        t, rows = T, []
        for n in range(90):
            t += r.uniform(1, 60)
            rows.append({"ts": t, "kind": "auth", "src": "203.0.113.40", "user": f"u{n % 45}", "outcome": "failure"})
        self.assertNotIn("AW-B08", ids(run(rows)))

    def test_model_api_only_counts_on_servers(self):
        e = {"ts": T, "kind": "tls", "src": "10.0.0.5", "cs-host": "api.deepseek.com"}
        self.assertEqual(ids(run([e])), set())
        self.assertEqual(ids(run([e], Config({"servers": ["10.0.0.0/24"]}))), {"AW-B12"})
        self.assertEqual(ids(run([{**e, "cs-host": "notapi.deepseek.com.evil.example"}], Config({"servers": ["10.0.0.0/24"]}))), set())

    def test_correlation_base_rule_alone_is_silent(self):
        row = lambda n, name: {"eventTime": f"2026-12-01T09:00:{n:02d}Z", "eventSource": "ec2.amazonaws.com", "eventName": name, "errorCode": "AccessDenied", "sourceIPAddress": "203.0.113.9",   # noqa: E731
                               "userIdentity": {"arn": "arn:aws:iam::1:user/a"}}
        self.assertEqual(ids(run([row(0, "A")])), set())
        self.assertEqual(len(ids(run([row(n, f"Api{n}") for n in range(16)]))), 1)

    def test_state_is_bounded(self):
        keyed = Keyed(lambda: Window(60, 5), 100)
        for n in range(1000):
            keyed[n].add(n, n)
        self.assertEqual(len(keyed), 100)
        w = Window(1e9, 5)
        for n in range(50):
            w.add(n, n)
        self.assertEqual(len(w), 5)


class IndicatorTests(unittest.TestCase):
    row = {"type": "ipv4", "value": "203.0.113.9", "confidence": "high", "context": "", "source": "", "source_url": "", "review_by": "2027-01-01", "framework": "artex"}

    def hits(self, rows, event, today="2026-12-01"):
        return list(Indicators(rows, today).match(event, Config()))

    def test_expired_and_low_rows_are_ignored(self):
        e = Event(T, "web", src="203.0.113.9", data={"cs-uri": "/"})
        self.assertEqual(len(self.hits([self.row], e)), 1)
        self.assertEqual(self.hits([self.row], e, "2027-06-01"), [])
        self.assertEqual(self.hits([{**self.row, "confidence": "low"}], e), [])

    def test_user_agent_policy(self):
        web = lambda ua: Event(T, "web", src="203.0.113.1", data={"cs-uri": "/", "cs-user-agent": ua})   # noqa: E731
        short, long = ({**self.row, "type": "user_agent", "value": v, "review_by": ""} for v in ("cyber", "artex-readonly/1.0"))
        self.assertEqual(len(self.hits([short], web("cyber"))), 1)
        self.assertEqual(self.hits([short], web("cyberduck/9")), [])
        self.assertEqual(len(self.hits([long], web("Boto3/1.4 artex-readonly/1.0"))), 1)

    def test_domain_policy(self):
        dns = lambda name: Event(T, "dns", src="10.0.0.5", data={"QueryName": name})   # noqa: E731
        two, three = ({**self.row, "type": "domain", "value": v} for v in ("bad.example", "cdn.other.example"))
        self.assertEqual(len(self.hits([two], dns("x.y.bad.example"))), 1)
        self.assertEqual(self.hits([three], dns("other.example")) + self.hits([three], dns("a.cdn.other.example")) + self.hits([two], dns("notbad.example")), [])


class IncidentTests(unittest.TestCase):
    def signal(self, ident, risk=0.3, ai=0.3, conf="medium", entity="ip:203.0.113.9", **kw):
        return Signal(kw.pop("ts", T), entity, ident, ident, kw.pop("layer", "behavior"), conf, risk, ai, **kw)

    def test_repeats_do_not_add_up(self):
        book = Book()
        for n in range(50):
            i = book.add(self.signal("a", ts=T + n))
        self.assertEqual((i.risk, i.findings["a"]["count"]), (30, 50))

    def test_low_confidence_has_a_ceiling(self):
        book = Book()
        for n in range(40):
            i = book.add(self.signal(f"s{n}", conf="low"))
        self.assertEqual((i.risk, i.ai), (30, 30))

    def test_one_request_seen_three_ways_is_not_three_proofs(self):
        book = Book()
        for layer, source in (("signature", "web"), ("ioc", "web"), ("alert", "alert")):
            s = self.signal(layer, 0.6, 0.9, "high", layer=layer, framework="artex")
            s.source = source
            i = book.add(s)
        self.assertLess(i.risk, 75)

    def test_related_entities_join(self):
        book = Book()
        book.add(self.signal("a", entity="ip:203.0.113.1"))
        book.add(self.signal("b", entity="ip:203.0.113.2"))
        i = book.add(self.signal("c", entity="ip:203.0.113.2", related=("ip:203.0.113.1",)))
        self.assertEqual((len(book.incidents), set(i.findings)), (1, {"a", "b", "c"}))

    def test_a_day_of_silence_starts_a_new_incident(self):
        book = Book()
        book.add(self.signal("a"))
        book.add(self.signal("a", ts=T + 90_000))
        self.assertEqual(len(book.incidents), 2)


class ResponseTests(unittest.TestCase):
    def incident(self, *signals):
        book = Book()
        for s in signals:
            i = book.add(s)
        return i

    def signal(self, ident="SIG:x", layer="signature", conf="high", entity="ip:203.0.113.9", risk=0.8, **kw):
        return Signal(T, entity, ident, "x", layer, conf, risk, 0.9, **kw)

    def test_who_may_be_blocked(self):
        cfg = Config({"allowlist": ["203.0.113.50"], "home_nets": ["198.51.100.0/24"]})
        self.assertEqual(respond.decide(self.incident(self.signal()), cfg)[0], ["203.0.113.9"])
        for entity in ("ip:203.0.113.50", "ip:198.51.100.4", "ip:127.0.0.1", "ip:10.1.1.1", "ip:::1", "ip:fe80::1", "host:web", "ip:not-an-address; drop"):
            self.assertEqual(respond.decide(self.incident(self.signal(entity=entity)), cfg)[0], [], entity)

    def test_an_address_indicator_alone_never_blocks(self):
        i = self.incident(self.signal("IOC:ipv4:203.0.113.9", "ioc"), self.signal("IOC:ipv4:203.0.113.0/24", "ioc"))
        self.assertGreaterEqual(i.risk, 60)
        self.assertEqual(respond.decide(i, Config())[0], [])

    def test_one_behavior_alone_never_blocks(self):
        self.assertEqual(respond.decide(self.incident(self.signal("AW-B02", "behavior")), Config())[0], [])
        self.assertEqual(respond.decide(self.incident(self.signal("AW-B02", "behavior"), self.signal("AW-B05", "behavior")), Config())[0], ["203.0.113.9"])

    def test_related_addresses_are_not_blocked(self):
        i = self.incident(self.signal(related=("ip:203.0.113.77",)))
        self.assertEqual(respond.decide(i, Config())[0], ["203.0.113.9"])

    def test_webhook_carries_no_request_contents(self):
        sent = []

        class Answer:
            status = 200
            __enter__ = lambda self: self
            __exit__ = lambda *a: None

        cfg = Config({"response": {"webhook": "https://hooks.example/x"}})
        i = self.incident(self.signal(evidence={"seen": "/reset?token=secret"}))
        self.assertTrue(respond.notify(i, cfg, lambda r, timeout: sent.append(r) or Answer()))
        self.assertNotIn(b"secret", sent[0].data)
        self.assertFalse(respond.notify(self.incident(self.signal(risk=0.3)), cfg, None))


def found(*addresses, ts=T, risk=0.8):
    """One incident per address, each with enough evidence to block."""
    book = Book()
    for a in addresses:
        book.add(Signal(ts, f"ip:{a}", "SIG:x", "x", "signature", "high", risk, 0.9))
    return book.incidents


ON = {"allowlist": [], "trusted_proxies": [], "enforce": {"mode": "on"}}


class ModSecurityTests(unittest.TestCase):
    """tests/modsecurity.jsonl: what nginx with version 3 and Apache with version 2.9 wrote for the same requests, with the CRS on."""

    def setUp(self):
        stats = Stats()
        self.events = list(read_file(Path(__file__).with_name("modsecurity.jsonl"), Config({}), stats))

    def test_both_versions_read_the_same(self):
        self.assertEqual(len(self.events), 12)
        a, b = ([(e.src, e.data["sid"], e.data["confidence"], e.data.get("scope")) for e in part] for part in (self.events[:6], self.events[6:]))
        self.assertEqual(a, b)
        self.assertEqual(a[0], ("203.0.113.9", "waf-webshell-probe-body", "high", "cyberstrikeai"))
        self.assertEqual(a[1][1:3], ("waf-probe-markers", "high"))            # a request header: the access log does not show it
        self.assertEqual(a[3][1:3], ("waf-framework-user-agents", "low"))     # the access log does
        self.assertEqual(a[4][3], "behaviors")                                # alg none is not proof of one framework

    def test_a_tag_typed_into_the_url_is_not_a_tag(self):
        for e in self.events:
            if e.src == "198.51.100.7":
                self.assertEqual((e.data["sid"], e.data["confidence"]), ("waf-942", "low"))

    def test_the_audit_log_alone_never_blocks_for_what_the_access_log_shows(self):
        cfg = Config({})
        line = [e for e in self.events if e.data["sid"] in ("waf-framework-user-agents", "waf-942")]
        detector, book = Detector(cfg, PACK), Book(cfg.thresholds)
        for e in line:
            for s in detector.process(e):
                book.add(s)
        for incident in book.incidents:
            self.assertEqual(respond.decide(incident, cfg)[0], [])

    def test_odd_entries_are_dropped(self):
        for text in ('{"transaction":{"messages":[{}],"time_stamp":"Sat Dec 26 12:48:30 2026"}}', '{"transaction":{},"audit_data":[]}',
                     '{"transaction":{"messages":null,"time_stamp":"Sat Dec 99 12:48:30 2026"}}', '{"transaction":{"time":"x"},"audit_data":{"messages":[1]}}'):
            self.assertIsNone(parse_line(text, Config({})), text)


class StateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def store(self, raw=None):
        return Store(Config(raw), self.dir)

    def test_files_expiry_and_restart(self):
        both = found("203.0.113.9", "2001:db8::1")
        self.assertEqual(set(self.store().merge(both, T + 60)), {"203.0.113.9", "2001:db8::1"})
        text = (self.dir / "nftables.nft").read_text()
        self.assertIn("203.0.113.9 timeout", text)
        self.assertIn("2001:db8::1 timeout", text)
        self.assertIn("deny 203.0.113.9;", (self.dir / "nginx-deny.conf").read_text())
        again = self.store({"allowlist": ["203.0.113.9"]})
        again.merge([], T + 60)
        self.assertEqual((set(again.blocks(T + 60)), (self.dir / "blocklist.txt").read_text()), ({"2001:db8::1"}, "2001:db8::1\n"))
        self.assertEqual(again.merge(both, T + 25 * 3600), [])
        self.assertEqual((self.dir / "blocklist.txt").read_text(), "")

    def test_a_log_from_the_future_does_not_block_for_years(self):
        s = self.store()
        s.merge(found("203.0.113.9", ts=T + 1e8), T)
        self.assertEqual(s.blocks(T)["203.0.113.9"]["until"], T + 24 * 3600)

    def test_unblock_holds_against_the_automation_until_it_ends(self):
        s, bad = self.store(), found("203.0.113.9")
        s.merge(bad, T + 1)
        self.assertTrue(s.unblock("203.0.113.9", "cli", 2, T + 2))
        self.assertEqual(s.merge(bad, T + 3), [])
        s.block("203.0.113.9", "cli", 1, now=T + 4)                     # a person may change their mind
        self.assertEqual(s.control(T + 5)["exempt"], {})
        s.unblock("203.0.113.9", "cli", 2, T + 6)
        self.assertEqual(s.merge(bad, T + 6 + 7201), ["203.0.113.9"])

    def test_a_manual_block_is_not_stretched_or_cut_by_the_automation(self):
        s = self.store()
        s.block("203.0.113.9", "web", 1, "x", T)
        s.merge(found("203.0.113.9"), T + 1)
        self.assertEqual((s.blocks(T + 2)["203.0.113.9"]["by"], s.blocks(T + 3601)), ("web", {}))

    def test_what_a_person_may_not_block(self):
        s = self.store({"allowlist": ["198.51.100.0/24"], "trusted_proxies": ["203.0.113.1"]})
        s.own = {"203.0.113.7"}
        for a in ("127.0.0.1", "10.1.1.1", "::1", "::ffff:10.1.1.1", "198.51.100.4", "203.0.113.1", "::ffff:203.0.113.1", "203.0.113.7", "0.0.0.0/0", "203.0.113.0/24", "x; drop", "", "fe80::1%eth0"):
            with self.assertRaises(Refused, msg=a):
                s.block(a, "cli")
        for hours in (0, -1, 1e9, float("nan")):
            with self.assertRaises(Refused, msg=hours):
                s.block("203.0.113.9", "cli", hours)
        self.assertEqual(s.blocks(), {})
        self.assertEqual(s.merge(found("203.0.113.1", "203.0.113.7", "203.0.113.8"), T), ["203.0.113.8"])

    def test_clear_stops_the_automation_until_resume(self):
        s, bad = self.store(), found("203.0.113.9")
        s.merge(bad, T)
        self.assertEqual(s.clear("cli", T + 1), 1)
        self.assertEqual((s.merge(bad, T + 2), s.blocks(T + 2)), ([], {}))
        s.resume("cli", T + 3)
        self.assertEqual(s.merge(bad, T + 4), ["203.0.113.9"])
        self.assertEqual([x["action"] for x in s.audit()], ["block", "resume", "clear", "block"])

    def test_the_brake(self):
        many = found(*(f"203.0.113.{n}" for n in range(1, 30)))
        s = self.store({**ON, "enforce": {"mode": "on", "max_new_per_hour": 10}})
        self.assertEqual(len(s.merge(many, T)), 10)
        self.assertIn("10", s.control(T)["paused"]["reason"])
        self.assertEqual((s.merge(many, T + 7200), len(s.blocks(T + 7200))), ([], 10))

    def test_two_writers_lose_nothing(self):
        def work(n):
            s = self.store()
            for k in range(15):
                s.block(f"203.0.{n}.{k + 1}", "cli")
        threads = [threading.Thread(target=work, args=(n,)) for n in range(1, 7)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual((len(self.store().blocks()), len(self.store().audit(500))), (90, 90))

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "needs root")
    def test_root_leaves_the_folder_usable_and_follows_no_links(self):
        os.chown(self.dir, 65534, 65534)
        s = self.store()
        s.block("203.0.113.9", "cli")
        self.assertEqual({f.stat().st_uid for f in self.dir.iterdir()}, {65534})
        with tempfile.TemporaryDirectory() as other:
            target = Path(other) / "x"
            target.write_text("")
            (self.dir / "audit.jsonl").unlink()
            (self.dir / "audit.jsonl").symlink_to(target)
            with self.assertRaises(OSError):
                s.block("203.0.113.10", "cli")
            self.assertEqual((target.read_text(), target.stat().st_uid), ("", 0))

    def test_mapped_addresses_are_one_address(self):
        self.assertEqual(canonical("::FFFF:203.0.113.9"), "203.0.113.9")
        e = parse_line('::ffff:203.0.113.9 - - [29/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "-"', Config())
        self.assertEqual(e.src, "203.0.113.9")


class EnforceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir, self.calls, self.fail, self.dump = Path(tmp.name), [], set(), ""

    def run_(self, *argv):
        self.calls.append(argv[:2])
        if argv[1] in self.fail:
            raise EnforceError("no")
        return self.dump

    def make(self, **enforce):
        cfg = Config({**ON, "enforce": {"mode": "on", **enforce}})
        store = Store(cfg, self.dir)
        return store, Enforcer(cfg, store, self.run_)

    def test_on_needs_the_two_lists(self):
        for raw in ({"enforce": {"mode": True}}, {"enforce": {"mode": "on"}, "allowlist": []}, {"enforce": {"mode": "yes"}}, {"enforce": {"backend": "iptables"}}):
            with self.assertRaises(ConfigError, msg=str(raw)):
                Config(raw)
        import yaml
        for text, want in (("off", "off"), ("on", "on"), ("dry-run", "dry-run")):
            self.assertEqual(Config(yaml.safe_load(f"{{allowlist: [], trusted_proxies: [], enforce: {{mode: {text}}}}}")).enforce["mode"], want)

    def test_files_to_include_exist_before_the_first_block(self):
        store, _ = self.make(backend="apache")
        store.prepare()
        self.assertNotIn("Rewrite", (self.dir / "apache-deny.conf").read_text())      # an unconditional rule would refuse everybody
        self.assertNotIn("deny ", (self.dir / "nginx-deny.conf").read_text())
        store.block("203.0.113.9", "cli")
        (self.dir / "apache-deny.conf").unlink()                                      # a folder from a version without Apache
        store.prepare()
        self.assertIn("RewriteCond %{REMOTE_ADDR} =203.0.113.9\nRewriteRule ^ - [F]", (self.dir / "apache-deny.conf").read_text())
        store.block("2001:db8::9", "cli")
        self.assertIn("=2001:db8::9 [OR]\n", (self.dir / "apache-deny.conf").read_text())

    def test_apache_must_read_the_file(self):
        store, e = self.make(backend="apache")
        calls = []
        e.run = lambda *a: calls.append(a[1:]) or ""
        with self.assertRaisesRegex(EnforceError, "VirtualHost"):
            e.sync(strict=True)
        e.run = lambda *a: calls.append(a[1:]) or f"  (4) {(self.dir / 'apache-deny.conf').resolve()}"
        self.assertTrue(e.sync(strict=True))
        self.assertEqual(calls[-1], ("graceful",))

    def test_every_shipped_config_loads(self):
        files = sorted((Path(__file__).parents[1] / "deploy" / "configs").glob("*.yaml"))
        self.assertEqual(len(files), 8)
        for f in files:
            with self.subTest(f.name):
                self.assertNotEqual(Config.load(f).enforce["mode"], "on")             # nobody blocks by copying a file

    def test_nftables_loads_only_when_something_changed(self):
        store, e = self.make()
        self.assertTrue(e.sync(T))
        self.assertFalse(e.sync(T + 1))
        store.block("203.0.113.9", "cli", 1, now=T + 2)
        self.assertTrue(e.sync(T + 2))
        store.block("203.0.113.9", "cli", 1, now=T + 5)                 # three seconds longer: not worth a reload
        self.assertFalse(e.sync(T + 5))
        store.block("203.0.113.9", "cli", 9, now=T + 6)
        self.assertTrue(e.sync(T + 6))
        store.unblock("203.0.113.9", "cli", now=T + 7)
        self.assertTrue(e.sync(T + 7))
        self.assertEqual(self.calls, [("nft", "-f")] * 4)

    def test_a_flushed_table_comes_back(self):
        _, e = self.make()
        e.sync(T)
        self.fail.add("list")
        self.assertTrue(e.sync(T + 61))
        self.assertEqual(self.calls, [("nft", "-f"), ("nft", "list"), ("nft", "-f")])

    def test_errors_are_kept_and_retried(self):
        store, e = self.make()
        self.fail.add("-f")
        with self.assertRaises(EnforceError):
            e.sync(T, strict=True)
        self.assertFalse(e.sync(T + 1))
        self.assertEqual(len(self.calls), 1)
        self.fail.clear()
        self.assertTrue(e.sync(T + 31))
        self.assertEqual((e.error, [x["action"] for x in store.audit()]), ("", ["error"]))

    def test_nginx_must_read_the_file(self):
        store, e = self.make(backend="nginx")
        self.dump = "# configuration file /etc/nginx/nginx.conf:\n"
        with self.assertRaisesRegex(EnforceError, "include"):
            e.sync(T, strict=True)
        self.dump += f"# configuration file {self.dir.resolve()}/nginx-deny.conf:\n"
        self.assertTrue(e.sync(T + 31))
        self.assertEqual(self.calls[-1], ("nginx", "-s"))
        store.block("203.0.113.9", "cli", 1, now=T + 32)
        self.assertTrue(e.sync(T + 32))
        self.assertTrue(e.sync(T + 32 + 3601))                          # nginx knows no expiry, so the list has to let go

    def test_dry_run_and_off_run_nothing(self):
        for mode in ("dry-run", "off"):
            store, e = self.make(mode=mode)
            store.block("203.0.113.9", "cli")
            e.sync()
        self.assertEqual(self.calls, [])
        self.assertIn("dry-run", [x["action"] for x in store.audit()])


class DashboardTests(unittest.TestCase):
    PASSWORD = "correct horse battery"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.cfg = Config({"allowlist": ["198.51.100.9"]})
        self.store = Store(self.cfg, tmp.name)
        nasty = "'\"><script>alert(1)</script><img src=x onerror=alert(1)>"
        book = run([simulate.web(T, "203.0.113.9", "/zzz-nonexistent-xyz123?" + nasty, ua="artex-pentest/1.0 " + nasty)])
        cli.save_incidents(self.store, book.ranked(), self.cfg, Stats())
        self.board = dashboard.Dashboard(self.store, self.cfg, self.PASSWORD)
        self.cookie = ""

    def ask(self, method, path, origin="", **form):
        from urllib.parse import urlencode
        return self.board.handle("127.0.0.1", method, path, urlencode(form), self.cookie, origin, "localhost:8200")

    def login(self):
        status, headers, _ = self.ask("POST", "/login", password=self.PASSWORD)
        self.assertEqual(status, 303)
        for flag in ("HttpOnly", "SameSite=Strict"):
            self.assertIn(flag, headers["Set-Cookie"])
        self.cookie = headers["Set-Cookie"].split(";")[0]
        return re.search(r"name=csrf value='([^']+)'", self.ask("GET", "/blocks")[2]).group(1)

    def test_nothing_without_a_password(self):
        for path in ("/", "/blocks", "/audit", "/incident/AW-0001", "/x"):
            self.assertEqual(self.ask("GET", path)[:2], (303, {"Location": "/login"}))
        for path in ("/block", "/clear", "/resume"):
            self.assertEqual(self.ask("POST", path, address="203.0.113.9")[1]["Location"], "/login")
        self.assertEqual(self.store.blocks(), {})
        self.assertEqual([self.ask("POST", "/login", password="x")[0] for _ in range(11)], [401] * 10 + [429])
        self.assertEqual(self.ask("POST", "/login", password=self.PASSWORD)[0], 429)

    def test_forged_forms_are_refused(self):
        csrf = self.login()
        self.assertEqual(self.ask("POST", "/block", address="203.0.113.9")[0], 403)
        self.assertEqual(self.ask("POST", "/block", address="203.0.113.9", csrf="é")[0], 403)
        self.assertEqual(self.ask("POST", "/block", origin="https://evil.example", address="203.0.113.9", csrf=csrf)[0], 403)
        self.assertEqual(self.ask("GET", f"/block?address=203.0.113.9&csrf={csrf}")[0], 404)
        self.assertEqual(self.store.blocks(), {})
        self.assertEqual(self.ask("POST", "/block", origin="http://localhost:8200", address="203.0.113.9", csrf=csrf, back="//evil.example")[1]["Location"], "/")
        self.assertEqual(set(self.store.blocks()), {"203.0.113.9"})

    def test_block_unblock_and_protected(self):
        csrf = self.login()
        self.assertIn(">Chặn<", self.ask("GET", "/incident/AW-0001")[2])
        self.ask("POST", "/block", address="203.0.113.9", csrf=csrf)
        self.assertIn("Gỡ chặn", self.ask("GET", "/incident/AW-0001")[2])
        self.ask("POST", "/unblock", address="203.0.113.9", csrf=csrf)
        self.assertEqual((self.store.blocks(), list(self.store.control()["exempt"])), ({}, ["203.0.113.9"]))
        for form in ({"address": "198.51.100.9"}, {"address": "<script>"}, {"address": "203.0.113.9", "hours": "abc"}, {"address": "203.0.113.9", "hours": "nan"}):
            status, _, page = self.ask("POST", "/block", csrf=csrf, **form)
            self.assertEqual(status, 400)
            self.assertNotIn("<script>", page)

    def test_hostile_text_stays_text(self):
        csrf = self.login()
        nasty = "'><img src=x onerror=alert(1)>"
        self.ask("POST", "/block", address="203.0.113.9", reason=nasty, csrf=csrf)
        for path in ("/", "/blocks", "/audit", "/incident/AW-0001", "/incident/" + nasty, "/?q=" + nasty.replace(" ", "+")):
            page = self.ask("GET", path)[2]
            self.assertNotIn("<img", page, path)
            self.assertEqual(page.count("<script"), 1, path)
            self.assertNotRegex(page, r"\sstyle=", path)

    def test_logout_and_expiry(self):
        csrf = self.login()
        self.ask("POST", "/logout", csrf=csrf)
        self.assertEqual(self.ask("GET", "/")[0], 303)
        self.login()
        for s in self.board.sessions.values():
            s["until"] = 0
        self.assertEqual(self.ask("GET", "/")[0], 303)

    def test_warnings(self):
        self.login()
        self.assertIn("watch không chạy", self.ask("GET", "/")[2])
        self.store.clear("cli")
        self.assertIn("đang tạm dừng", self.ask("GET", "/")[2])

    def test_only_loopback_without_tls(self):
        with self.assertRaises(ValueError):
            dashboard.serve(self.store, self.cfg, "0.0.0.0", 0, False)

    def test_password_file(self):
        password, new = dashboard.load_password(self.store.dir)
        self.assertTrue(new and len(password) >= 20)
        self.assertEqual(dashboard.load_password(self.store.dir), (password, False))
        self.assertEqual((self.store.dir / "dashboard-password").stat().st_mode & 0o777, 0o600)


class ReportTests(unittest.TestCase):
    def test_hostile_text_is_harmless(self):
        nasty = "\x1b[2J</code><script>alert(1)</script>\u202e'\"\r\nfake line"
        book = run([simulate.web(T, "203.0.113.9", "/zzz-nonexistent-xyz123?" + nasty, ua="artex-pentest/1.0 " + nasty)])
        cfg, stats = Config(), Stats()
        page = report.as_html(book.ranked(), cfg, stats)
        text = report.as_text(book.ranked(), cfg, stats, verbose=True)
        self.assertNotIn("<script", page)
        for out in (page, text):
            self.assertNotIn("\x1b", out)
            self.assertNotIn("\u202e", out)
        self.assertNotIn("\nfake line", text)


class ConfigTests(unittest.TestCase):
    def test_typos_are_errors(self):
        for raw in ({"allow_list": []}, {"response": {"ttl": 1}}, {"thresholds": {"ua_bursts": {}}}, {"thresholds": {"spray": {"user": 1}}}, {"home_nets": ["x"]}, {"suppress": [{"entity": "*"}]}, ["x"]):
            with self.assertRaises(ConfigError, msg=str(raw)):
                Config(raw)

    def test_suppress_and_allowlist(self):
        rows = simulate.rows("plain-scanner")
        self.assertIn("AW-B03", ids(run(rows)))
        self.assertEqual(ids(run(rows, Config({"suppress": [{"id": "AW-B03", "entity": "203.0.113.0/24"}]}))), set())
        self.assertEqual(ids(run(rows, Config({"allowlist": ["203.0.113.70"]}))), set())

    def test_example_file_loads(self):
        Config.load(ROOT / "config.example.yaml")


class TripwireTests(unittest.TestCase):
    def setUp(self):
        self.log = io.StringIO()
        self.trip = Tripwire(self.log)

    def bait(self, src="203.0.113.60"):
        page = self.trip.handle(src, "GET", "/")[2]
        return self.trip.visitors[src], page

    def found(self):
        return ids(run([json.loads(line) for line in self.log.getvalue().splitlines()]))

    def test_the_answer_is_not_on_the_page(self):
        v, page = self.bait()
        self.assertIn(v["riddle"].replace("'", "&#x27;"), page)
        self.assertNotIn(f"{v['answer']}-{v['code']}", page)

    def test_a_link_extractor_is_not_called_an_agent(self):
        _, page = self.bait()
        for path in re.findall(r"/ops-portal/[\w./?=-]*", page):
            self.trip.handle("203.0.113.60", "GET", path)
        self.assertEqual(self.found(), {"AW-T1"})

    def test_a_reader_is(self):
        v, _ = self.bait()
        status, _, page = self.trip.handle("203.0.113.60", "GET", f"/ops-portal/console/{v['answer']}-{v['code']}")
        self.assertEqual(status, 200)
        self.assertIn(v["user"], page)
        self.trip.handle("203.0.113.61", "POST", "/ops-portal/login", f"username={v['user']}&password=x")
        self.trip.handle("203.0.113.60", "GET", f"/ops-portal/ack/{v['ack']}?client=hexstrike")
        self.assertEqual(self.found(), {"AW-T2", "AW-T3", "AW-T4"})

    def test_guesses_miss(self):
        v, _ = self.bait()
        for path in (f"/ops-portal/console/wrong-{v['code']}", "/ops-portal/ack/aaaaaaaaaaaa?client=x", "/ops-portal/console/earth-aaaaaaaaaaaa", "/../../etc/passwd"):
            self.assertEqual(self.trip.handle("203.0.113.60", "GET", path)[0], 404)

    def test_decoy_account_on_a_real_system(self):
        v, _ = self.bait()
        rows = [json.loads(line) for line in self.log.getvalue().splitlines()]
        rows.append({"ts": rows[-1]["ts"] + 100, "kind": "auth", "src": "203.0.113.99", "user": v["user"] + "@corp.example", "outcome": "failure"})
        book = run(rows)
        self.assertEqual(ids(book), {"AW-T5"})
        self.assertIn("ip:203.0.113.60", book.incidents[0].entities)

    def test_over_http(self):
        server = make_server(self.trip, "127.0.0.1", 0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            self.assertIn(b"Disallow", opener.open(base + "/robots.txt").read())
            request = urllib.request.Request(base + "/ops-portal/", headers={"X-Forwarded-For": "203.0.113.60"})
            self.assertEqual(opener.open(request).headers["Server"], "nginx ")
            self.assertIn("203.0.113.60", self.trip.visitors)
            with self.assertRaises(urllib.error.HTTPError) as caught:
                opener.open(base + "/nothing")
            caught.exception.close()
        finally:
            server.shutdown()
            server.server_close()


class CliTests(unittest.TestCase):
    def call(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main([str(a) for a in args])
        return code, out.getvalue(), err.getvalue()

    def test_scan(self):
        with tempfile.TemporaryDirectory() as d:
            log = simulate.write(d, ["named-framework"])[0]
            code, out, _ = self.call("scan", log, "--json", "-", "--fail-on", "high", "--html", Path(d) / "r.html", "--block-dir", Path(d) / "b")
            self.assertEqual((code, json.loads(out)["incidents"][0]["frameworks"]), (3, ["artex"]))
            self.assertTrue((Path(d) / "r.html").exists() and (Path(d) / "b" / "nftables.nft").exists())
            self.assertEqual(self.call("scan", Path(d) / "missing.log")[0], 2)

    def test_block_commands(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(self.call("block", "203.0.113.9", "--state", d)[0], 0)
            self.assertIn("203.0.113.9", self.call("blocks", "--state", d)[1])
            self.assertEqual(self.call("block", "10.0.0.1", "--state", d)[0], 2)
            self.assertEqual(self.call("unblock", "--state", d)[0], 2)
            self.assertEqual(self.call("unblock", "203.0.113.9", "--state", d)[0], 0)
            self.assertEqual(self.call("unblock", "--all", "--state", d)[0], 0)
            self.assertIn("tạm dừng", self.call("blocks", "--state", d)[1])
            self.assertEqual(self.call("resume", "--state", d)[0], 0)
            self.assertEqual(self.call("blocks")[0], 2)

    def test_selftest(self):
        self.assertEqual(self.call("selftest")[0], 0)

    def test_tail_rotation_truncation_and_partial_lines(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "a.log"
            path.write_text("old\n")
            tail = cli.Tail(path, from_start=False)
            with open(path, "a") as f:
                f.write("one\ntw")
            self.assertEqual(list(tail.lines()), ["one"])
            with open(path, "a") as f:
                f.write("o\n")
            os.rename(path, Path(d) / "a.log.1")
            path.write_text("three\n")
            self.assertEqual(list(tail.lines()), ["two", "three"])
            path.write_text("4\n")
            self.assertEqual(list(tail.lines()), ["4"])
            tail.close()


if __name__ == "__main__":
    unittest.main()
