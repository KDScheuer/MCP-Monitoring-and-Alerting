"""Run with: python3 -m unittest discover services/log-receiver"""
import http.client
import ipaddress
import json
import struct
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from log_receiver import BadInput, ExportParser, Loki, Stats, handler, to_loki


def field(name, value):
    """One field in the export format, written the binary way if it has to be."""
    value = value.encode() if isinstance(value, str) else value
    if b"\n" in value or not value.isascii():
        return name.encode() + b"\n" + struct.pack("<Q", len(value)) + value + b"\n"
    return name.encode() + b"=" + value + b"\n"


def entry(message="hello", host="diun", t=1797827247637725, **extra):
    fields = {"__CURSOR": f"s=1;i={t}", "__REALTIME_TIMESTAMP": str(t), "_HOSTNAME": host, "PRIORITY": "6",
              "_SYSTEMD_UNIT": "ssh.service", "SYSLOG_IDENTIFIER": "sshd", "MESSAGE": message, **extra}
    return b"".join(field(k, v) for k, v in fields.items() if v is not None) + b"\n"


class Parsing(unittest.TestCase):
    def test_text_and_binary_fields_in_any_pieces(self):
        data = entry("plain") + entry("two\nlines") + entry(b"\xff not utf-8") + entry("a=b=c")
        for size in (1, 7, 64, len(data)):
            parser, got = ExportParser(), []
            for i in range(0, len(data), size):
                got += parser.feed(data[i:i + size])
            got += parser.finish()
            self.assertEqual([e["MESSAGE"] for e in got], [b"plain", b"two\nlines", b"\xff not utf-8", b"a=b=c"], size)

    def test_last_entry_without_empty_line(self):
        parser = ExportParser()
        self.assertEqual(parser.feed(entry("one")[:-1]), [])
        self.assertEqual([e["MESSAGE"] for e in parser.finish()], [b"one"])

    def test_broken_binary_field(self):
        bad = b"MESSAGE\n" + struct.pack("<Q", 3) + b"abcX"
        with self.assertRaises(BadInput):
            ExportParser().feed(bad)
        with self.assertRaises(BadInput):
            ExportParser().feed(b"MESSAGE\n" + struct.pack("<Q", 2**40))


class Labels(unittest.TestCase):
    def labels(self, **extra):
        e = ExportParser().feed(entry(**extra))[0]
        return to_loki(e)

    def test_plain_service(self):
        labels, ts, line = self.labels()
        self.assertEqual(labels, {"source": "journal", "host": "diun", "service_name": "ssh", "level": "info"})
        self.assertEqual((ts, line), ("1797827247637725000", "hello"))

    def test_container(self):
        labels, _, line = self.labels(message="\x1b[90mSun\x1b[0m \x1b[32mINF\x1b[0m ready", CONTAINER_NAME="immich-server-1",
                                      _SYSTEMD_UNIT="docker.service", PRIORITY="3")
        self.assertEqual((labels["service_name"], labels["container"], labels["level"]), ("immich-server", "immich-server-1", "error"))
        self.assertEqual(line, "Sun INF ready")

    def test_ssh_logins_are_one_service(self):
        self.assertEqual(self.labels(_SYSTEMD_UNIT="session-c25.scope")[0]["service_name"], "session")

    def test_no_unit_uses_the_program_name(self):
        self.assertEqual(self.labels(_SYSTEMD_UNIT=None, SYSLOG_IDENTIFIER="kernel")[0]["service_name"], "kernel")
        self.assertEqual(self.labels(_SYSTEMD_UNIT=None, SYSLOG_IDENTIFIER=None)[0]["service_name"], "unknown")

    def test_odd_priority_and_no_message(self):
        self.assertEqual(self.labels(PRIORITY="x")[0]["level"], "unknown")
        self.assertIsNone(to_loki(ExportParser().feed(entry(message=None))[0]))

    def test_long_lines_are_cut(self):
        self.assertEqual(len(self.labels(message="x" * 100_000)[2]), 64 * 1024)


class FakeLoki:
    """Stands in for Loki: stores pushes, or answers with an error code."""

    def __init__(self):
        self.answer, self.streams = 204, []
        test = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if test.answer < 300:
                    test.streams += body["streams"]
                self.send_response(test.answer)
                self.send_header("Content-Length", "6")
                self.end_headers()
                self.wfile.write(b"answer")

            def log_message(self, *a):
                pass
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def lines(self):
        return [(s["stream"]["host"], v[1]) for s in self.streams for v in s["values"]]


class Receiving(unittest.TestCase):
    def setUp(self):
        self.loki, self.stats = FakeLoki(), Stats()
        self.start(["127.0.0.0/8"])

    def start(self, allowed):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler(Loki(self.loki.url, self.stats), self.stats,
                                                                    [ipaddress.ip_network(a) for a in allowed]))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.loki.server.shutdown()
        self.loki.server.server_close()

    def upload(self, body, conn=None):
        """POST the way systemd-journal-upload does: chunked, on a connection that stays open."""
        if conn is None:
            conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
            self.addCleanup(conn.close)
        conn.request("POST", "/upload", body=iter([body[i:i + 1000] for i in range(0, len(body), 1000)]),
                     headers={"Content-Type": "application/vnd.fdo.journal"}, encode_chunked=True)
        r = conn.getresponse()
        r.read()
        return r.status, conn

    def test_stores_then_answers_ok_on_a_kept_open_connection(self):
        code, conn = self.upload(entry("one") + entry("two", host="node1"))
        self.assertEqual(code, 200)
        code, _ = self.upload(entry("three"), conn)
        self.assertEqual(code, 200)
        self.assertEqual(sorted(self.loki.lines()), [("diun", "one"), ("diun", "three"), ("node1", "two")])
        self.assertIn('log_receiver_lines_total{host="diun"} 2', self.stats.render())

    def test_big_upload_goes_in_several_pushes(self):
        code, _ = self.upload(b"".join(entry(f"line {i}", t=1797827247637725 + i) for i in range(4500)))
        self.assertEqual(code, 200)
        self.assertEqual(len(self.loki.lines()), 4500)

    def test_loki_down_means_try_again(self):
        self.loki.answer = 503
        self.assertEqual(self.upload(entry())[0], 503)
        self.loki.server.shutdown()
        self.loki.server.server_close()
        self.assertEqual(self.upload(entry())[0], 503)
        self.assertIn("log_receiver_loki_errors_total 2", self.stats.render())

    def test_lines_loki_refuses_are_not_sent_again(self):
        self.loki.answer = 400
        self.assertEqual(self.upload(entry())[0], 200)
        self.assertIn("log_receiver_refused_total 1", self.stats.render())
        self.assertNotIn("log_receiver_lines_total{", self.stats.render())

    def test_not_the_export_format(self):
        self.assertEqual(self.upload(b"MESSAGE\n" + struct.pack("<Q", 3) + b"abcX\n\n")[0], 400)

    def test_only_allowed_addresses(self):
        self.server.shutdown()
        self.server.server_close()
        self.start(["192.168.0.0/24"])
        self.assertEqual(self.upload(entry())[0], 403)
        self.assertEqual(self.loki.lines(), [])

    def test_health_and_metrics(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        self.addCleanup(conn.close)
        for path, want in (("/health", "ok"), ("/metrics", "log_receiver_bad_requests_total 0")):
            conn.request("GET", path)
            r = conn.getresponse()
            self.assertEqual(r.status, 200)
            self.assertIn(want, r.read().decode())


if __name__ == "__main__":
    unittest.main()
