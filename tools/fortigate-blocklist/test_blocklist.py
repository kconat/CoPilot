import ipaddress
import json
import math
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest import mock

import blocklist as b

TOKEN = "t" * 32


def payload(iocs=(("45.155.205.233", "malicious"),), actions="", **report):
    report = {
        "review_verdict": "up",
        "review_rejected": False,
        "recommended_actions": actions,
        "iocs": [{"value": v, "type": "ip", "verdict": verdict, "truncated": False} for v, verdict in iocs],
        **report,
    }
    return {"schema": b.SCHEMA, "customer_code": "acme", "alert_id": 7, "ai_report": report}


def chosen(data, never=()):
    return [str(ip) for ip in b.ips_to_block(data, ["acme"], [ipaddress.ip_network(n) for n in never])[0]]


class Choosing(unittest.TestCase):
    def test_a_malicious_ip_of_an_approved_report(self):
        self.assertEqual(chosen(payload()), ["45.155.205.233"])

    def test_nothing_without_approval(self):
        for report in ({"review_verdict": "down"}, {"review_verdict": None}, {"review_rejected": True}, {"review_rejected": None}):
            self.assertEqual(chosen(payload(**report)), [], report)
        for change in ({"customer_code": "other"}, {"ai_report": None}, {"schema": "x"}):
            self.assertEqual(chosen({**payload(), **change}), [], change)
        self.assertEqual(chosen([]), [])
        customer_route = payload(review_verdict=None, review_rejected=None)
        self.assertIn("internal", b.ips_to_block(customer_route, ["acme"], [])[1])
        self.assertIn("thumbs-down", b.ips_to_block(payload(review_verdict="down", review_rejected=True), ["acme"], [])[1])

    def test_never_private_documentation_or_protected(self):
        iocs = [
            (ip, "malicious")
            for ip in ("10.0.0.1", "203.0.113.7", "127.0.0.1", "224.0.0.1", "::ffff:10.0.0.1", "8.8.8.8", "x", "1.2.3.0/8")
        ]
        self.assertEqual(chosen(payload(iocs), ["8.8.8.0/24"]), [])

    def test_a_recommended_ip_needs_a_plain_sentence_and_an_ioc(self):
        unknown = (("45.155.205.233", "unknown"),)
        for text in (
            "Block 45.155.205.233 at the firewall.",
            "- Check the host\n- Blockieren: 45.155.205[.]233",
            "IP 45.155.205.233 sperren",
        ):
            self.assertEqual(chosen(payload(unknown, text)), ["45.155.205.233"], text)
        for text in (
            "Do not block 45.155.205.233",
            "Block 45.155.205.23",
            "Block it if 45.155.205.233 returns",
            "Monitor 45.155.205.233",
            None,
        ):
            self.assertEqual(chosen(payload(unknown, text)), [], text)
        self.assertEqual(chosen(payload((), "Block 45.155.205.233")), [])
        self.assertEqual(chosen(payload((("45.155.205.233", "clean"),), "Block 45.155.205.233")), [])

    def test_approval_alone_when_asked_for(self):
        iocs = (("45.74.28.172", "unknown"), ("45.0.0.1", "clean"), ("10.0.0.1", "unknown"), ("8.8.8.8", "unknown"))
        text = "Check whether 45.74.28.172 appears in other logs. Consider blocking it at the edge if it keeps probing."
        never = [ipaddress.ip_network("8.8.8.8")]
        self.assertEqual(b.ips_to_block(payload(iocs, text), ["acme"], never)[0], [])
        self.assertEqual(b.ips_to_block(payload(iocs, text), ["acme"], never, True)[0], [b.parse_ip("45.74.28.172")])
        down = payload(iocs, text, review_verdict="down", review_rejected=True)
        self.assertEqual(b.ips_to_block(down, ["acme"], never, True)[0], [])


class Listing(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.list = b.Blocklist(folder.name, ttl=86400, max_entries=2)

    def test_format_expiry_limit_and_removal(self):
        self.assertEqual(self.list.add(["45.0.0.10", "45.0.0.9", "45.0.0.8"], "a"), ["45.0.0.10", "45.0.0.9"])
        self.assertEqual(self.list.add(["45.0.0.9"], "b"), [])
        self.assertEqual(self.list.render(), "45.0.0.9\n45.0.0.10\n")
        self.assertTrue(self.list.remove("45.0.0.9"))
        self.assertEqual(self.list.render(), "45.0.0.10\n")
        with mock.patch.object(b.time, "time", return_value=time.time() + 90000):
            self.assertEqual(self.list.render(), "")
        self.list.never_block = [ipaddress.ip_network("45.0.0.0/8")]
        self.assertEqual(self.list.render(), "")

    def test_durations(self):
        cases = {"12h": 43200, "7d": 604800, "7": 604800, "forever": math.inf, "0": None, "-1": None, "x": None, "7w": None, "": None}
        for text, seconds in cases.items():
            self.assertEqual(b.parse_duration(text), seconds, text)

        def left():
            return self.list.entries()[0][3] - time.time()

        self.list.add(["45.0.0.1"], "manual", 3600)
        self.assertAlmostEqual(left(), 3600, delta=5)
        self.list.add(["45.0.0.1"], "report")
        self.assertAlmostEqual(left(), 86400, delta=5)
        self.list.add(["45.0.0.1"], "manual", math.inf)
        self.assertEqual(self.list.add(["45.0.0.1"], "report"), [])
        self.assertEqual(self.list.entries()[0][1:], ("manual", mock.ANY, math.inf))
        with mock.patch.object(b.time, "time", return_value=time.time() + 1e9):
            self.assertEqual(self.list.render(), "45.0.0.1\n")
        self.list.add(["45.0.0.1"], "manual", 3600)
        self.assertAlmostEqual(left(), 3600, delta=5)

    def test_networks_a_person_adds(self):
        self.assertEqual(str(b.parse_target("45.74.28.172/24")), "45.74.28.0/24")
        self.assertEqual(str(b.parse_target("45.74.28.172/32")), "45.74.28.172")
        for text in ("45.74.28.0/33", "x/24", "45.74.28.0/24root@soc01"):
            self.assertIsNone(b.parse_target(text), text)
        net = b.parse_target("45.74.28.0/24")
        self.assertIsNone(b.refusal(net, []))
        for text in ("45.0.0.0/8", "0.0.0.0/0", "10.0.0.0/24", "192.168.0.0/16", "203.0.0.0/16", "224.1.0.0/24", "2a00::/32"):
            self.assertIsNotNone(b.refusal(b.parse_target(text), []), text)
        self.assertIsNotNone(b.refusal(net, [ipaddress.ip_network("45.74.28.9/32")]))

        self.list.add(["45.74.28.172", net], "manual")
        self.assertEqual(self.list.render(), "45.74.28.0/24\n45.74.28.172\n")
        self.assertTrue(self.list.remove("45.74.28.172"))
        self.assertEqual(self.list.covering("45.74.28.172"), ["45.74.28.0/24"])
        self.assertEqual(self.list.covering(net), [])
        self.list.never_block = [ipaddress.ip_network("45.74.28.9/32")]
        self.assertEqual(self.list.render(), "")

    def test_webhook_to_upload_with_a_failed_first_try(self):
        wake, sent = threading.Event(), []

        def send(path):
            text = path.read_text()
            if text and not sent:
                sent.append("failed")
                raise subprocess.CalledProcessError(255, "sftp", stderr="no route")
            sent.append(text)

        server = ThreadingHTTPServer(("127.0.0.1", 0), b.make_handler(self.list, TOKEN, ["acme"], wake))
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()

        def post(token, body):
            url = f"http://127.0.0.1:{server.server_port}/"
            return urllib.request.urlopen(urllib.request.Request(url, body, {"Authorization": f"Bearer {token}"}), timeout=5)

        with self.assertRaises(urllib.error.HTTPError) as refused:
            post("wrong", b"{}")
        self.assertEqual(refused.exception.code, 401)
        refused.exception.close()
        with post(TOKEN, json.dumps(payload()).encode()) as answer:
            self.assertEqual(json.load(answer), {"added": ["45.155.205.233"]})
        with self.assertLogs("blocklist", "ERROR"):
            threading.Thread(target=b.publish_forever, args=(self.list, send, wake, 0.05), daemon=True).start()
            deadline = time.time() + 5
            while len(sent) < 2 and time.time() < deadline:
                time.sleep(0.02)
        self.assertEqual(sent, ["failed", "45.155.205.233\n"])


class Automatic(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.list = b.Blocklist(folder.name, never_block=[ipaddress.ip_network("8.8.8.8/32")])
        self.asked, self.facts = [], (100, 121, False)

    def auto(self, mode="block", **limits):
        def ask(ip):
            self.asked.append(str(ip))
            return self.facts

        return b.AutoBlock(self.list, ask, mode, **limits)

    def alert(self, ip="45.74.28.172", customer="acme"):
        return {"schema": b.AUTO_SCHEMA, "customer_code": customer, "alert_id": 7, "source_ip": ip}

    def test_blocks_for_the_lists_time_and_asks_once(self):
        auto = self.auto()
        self.assertEqual(auto.handle(self.alert(), ["acme"]), (["45.74.28.172"], None))
        row = self.list.entries()[0]
        self.assertAlmostEqual(row[3] - time.time(), 30 * 86400, delta=5)
        self.assertIn("score 100", row[1])
        self.assertEqual(auto.handle(self.alert(), ["acme"])[0], [])
        self.list.add(["45.74.29.0/24"], "manual")
        self.assertEqual(auto.handle(self.alert("45.74.29.5"), ["acme"])[0], [])
        self.assertEqual(self.asked, ["45.74.28.172"])

    def test_observe_only_records(self):
        added, why = self.auto("observe").handle(self.alert(), ["acme"])
        self.assertEqual((added, self.list.render()), ([], ""))
        self.assertIn("would block", why)
        self.assertEqual([row[1:] for row in self.list.decisions()], [("45.74.28.172", mock.ANY, "would block")])

    def test_what_is_never_blocked(self):
        auto = self.auto()
        for alert in (self.alert("10.0.0.5"), self.alert("8.8.8.8"), self.alert(""), self.alert(None), self.alert(customer="other")):
            self.assertEqual(auto.handle(alert, ["acme"])[0], [], alert)
        self.assertEqual(self.auto("off").handle(self.alert(), ["acme"])[0], [])
        self.assertEqual(self.asked, [])
        for self.facts in ((89, 121, False), (100, 9, False), (100, 121, True)):
            self.assertEqual(auto.handle(self.alert(), ["acme"])[0], [], self.facts)
        self.assertEqual(self.list.render(), "")

    def test_the_hourly_limit(self):
        auto = self.auto(max_per_hour=1)
        self.assertEqual(len(auto.handle(self.alert(), ["acme"])[0]), 1)
        with self.assertLogs("blocklist", "ERROR"):
            self.assertEqual(auto.handle(self.alert("45.0.0.1"), ["acme"])[0], [])
        with mock.patch.object(b.time, "time", return_value=time.time() + 3700):
            self.assertEqual(len(auto.handle(self.alert("45.0.0.1"), ["acme"])[0]), 1)

    def test_over_http_an_unreachable_abuseipdb_is_asked_again(self):
        auto, wake = self.auto(), threading.Event()
        server = ThreadingHTTPServer(("127.0.0.1", 0), b.make_handler(self.list, TOKEN, ["acme"], wake, auto=auto))
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        request = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}/", json.dumps(self.alert()).encode(), {"Authorization": f"Bearer {TOKEN}"}
        )
        with mock.patch.object(auto, "ask", side_effect=OSError("down")), self.assertLogs("blocklist", "ERROR"):
            with self.assertRaises(urllib.error.HTTPError) as failed:
                urllib.request.urlopen(request, timeout=5)
        self.assertEqual(failed.exception.code, 503)
        failed.exception.close()
        with urllib.request.urlopen(request, timeout=5) as answer:
            self.assertEqual(json.load(answer), {"added": ["45.74.28.172"]})
        self.assertTrue(wake.is_set())


if __name__ == "__main__":
    unittest.main()
