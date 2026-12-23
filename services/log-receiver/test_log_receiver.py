"""Run with: python3 -m unittest discover services/log-receiver"""
import collections
import http.client
import io
import socket
import time
import ipaddress
import json
import struct
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from log_receiver import (BadInput, ExportParser, Loki, Stats, SyslogQueue, from_syslog, handler, mask, problems,
                          syslog_frames, syslog_servers, to_loki)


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


class Masking(unittest.TestCase):
    """The secrets and details here are made up."""

    def check(self, line, want, rules=()):
        found = collections.Counter()
        self.assertEqual(mask(line, found), want)
        self.assertEqual(sorted(found), sorted(rules))

    def test_contact_form_in_a_web_server_line(self):
        self.check('1.2.3.4 - - [14/Dec/2026:18:52:55 +0000] "GET /contact.html?firstName=Jane&lastName=Doe&email=jane%40example.com'
                   '&phone=208-555-0100&message=Hi%2C+call+me HTTP/1.1" 200 22116',
                   '1.2.3.4 - - [14/Dec/2026:18:52:55 +0000] "GET /contact.html?firstName=<hidden>&lastName=<hidden>&email=<hidden>'
                   '&phone=<hidden>&message=<hidden> HTTP/1.1" 200 22116', ["query"])

    def test_named_fields(self):
        self.check('login failed password=hunter2 user=bob', "login failed password=<hidden> user=bob", ["named-field"])
        self.check('  "apiKey": "abc123def",', '  "apiKey": "<hidden>",', ["named-field"])
        self.check("SMTP_PASSWORD: s3cret!", "SMTP_PASSWORD: <hidden>", ["named-field"])
        self.check('var="GF_SECURITY_ADMIN_PASSWORD=hunter2"', 'var="GF_SECURITY_ADMIN_PASSWORD=<hidden>"', ["named-field"])
        self.check("token = 'abc'", "token = '<hidden>'", ["named-field"])
        self.check('{"client_secret":"a\\"b","x":1}', '{"client_secret":"<hidden>","x":1}', ["named-field"])

    def test_headers_and_bearer(self):
        self.check("Authorization: Basic dXNlcjpwYXNz", "Authorization: <hidden>", ["header"])
        self.check("cookie: session=abc; theme=dark", "cookie: <hidden>", ["header"])
        self.check("calling api with Bearer abcdefghijklmnop.qrs", "calling api with Bearer <hidden>", ["bearer"])

    def test_token_shapes_anywhere(self):
        # Made-up tokens, put together here so the repo's secret scanner doesn't mistake them for real ones
        jwt = ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"])
        self.check(f"got {jwt} from login", "got <hidden> from login", ["token"])
        self.check("tunnel run eyJhIjoiMTIzNDU2Nzg5MCIsInQiOiJhYmMifQ==", "tunnel run <hidden>", ["token"])
        self.check("ghp_" + "a" * 36 + " and tk_" + "b" * 29 + " and " + "AKIA" + "ABCDEFGHIJKLMNOP",
                   "<hidden> and <hidden> and <hidden>", ["token"])
        self.check("key sk-ant-api03-" + "c" * 40, "key <hidden>", ["token"])

    def test_url_password_and_private_key(self):
        self.check("connecting to postgres://immich:pa55word@db:5432/immich", "connecting to postgres://immich:<hidden>@db:5432/immich",
                   ["url-password"])
        self.check("key:\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn\n-----END OPENSSH PRIVATE KEY-----\ndone",
                   "key:\n<hidden>\ndone", ["private-key"])

    def test_emails_keep_their_domain(self):
        self.check("Username or password is incorrect. Username: jane.doe@example.com",
                   "Username or password is incorrect. Username: <hidden>@example.com", ["email"])

    def test_real_lines_that_are_not_secrets(self):
        for line in [
            "Started user@0.service - User Manager for UID 0.",
            "Started container-getty@1.service - Container Getty on /dev/tty1.",
            "root :  PWD=/root ; USER=root ; COMMAND=/usr/bin/apt-get update",
            "systemd-journal-upload.service: Main process exited, code=exited, status=1/FAILURE",
            'INF precheck component="Cloudflare API" details="API is reachable" status=pass',
            "LOG [Microservices:SessionService] Deleted 0 expired session tokens",
            "[AUTH] INFO: Login by token. IP=192.168.0.120",
            "Closed systemd-ask-password-wall.path - Forward Password Requests to Wall Directory Watch.",
            'msg="Migration successfully executed" id="add lease_token column to secret_keeper" duration=594µs',
            'LOG [Api:RouterExplorer] Mapped {/api/api-keys, DELETE} route',
            '    "SMTP_PASSWORD": null,',
            '    "LDAP_QUERY_PASSWORD": "",',
            '  "seededApiKey": "",',
            'logger=bleve-backend msg="Storing index in cache" key="{Namespace:default Group:folder.grafana.app}"',
            'GET /.htpasswd HTTP/1.1" 404 154 "-" "Mozilla/5.0" "1.2.3.4"',
            "status=sent (delivered to mailbox) relay=local",
            'var="GF_SECURITY_ADMIN_PASSWORD=*********"',
            '  "authSecretKey": "*****",',
            "INF Registered tunnel connection location=sea07 protocol=quic signature_algorithm=ECDSA_WITH_SHA256",
            '    "PASSWORD_RESET_TOKEN_TIME": 48,',
            '    "REVERSE_PROXY_AUTH_SECRET_HEADER": "X-Mealie-Reverse-Proxy-Secret",',
            'id="Add scope to alert.notifications.receivers:read and alert.notifications.receivers.secrets:read"',
            "9AF3D1E1: to=<root@ntfy.localdomain>, orig_to=<root>, relay=local, status=sent",
            "systemd-udev-load-credentials.service: Deactivated successfully.",
        ]:
            self.check(line, line)


class Problems(unittest.TestCase):
    """Real lines from the homelab, and the kinds of problem they should count as."""

    def kinds(self, line, level="info", container=None):
        labels = {"level": level, **({"container": container} if container else {})}
        return problems(labels, line)

    def test_real_problem_lines(self):
        for line, want in [
            ('[error] dnsproxy: exchange failed upstream=tls://dns.adguard-dns.com:853 duration=12.05s err="i/o timeout"',
             ["error", "timeout"]),
            ("control: map response long-poll timed out!", ["timeout"]),
            ("Error: Connection refused, code=ECONNREFUSED, POST http://0.0.0.0:8266/api, timeout=30000", ["error", "refused"]),
            ("dial tcp: lookup db on 127.0.0.11:53: no such host", ["dns"]),
            ("Out of memory: Killed process 1234 (immich) total-vm:123kB", ["memory"]),
            ("write /data/x: no space left on device", ["disk"]),
            ("Failed password for root from 1.2.3.4 port 22 ssh2", ["error", "permission"]),
            ('1.2.3.4 - - [21/Dec/2026:09:00:00 +0000] "GET / HTTP/1.1" 502 157 "-" "curl"', ["http_5xx"]),
            ('INFO:     192.168.0.146:5652 - "POST /submit HTTP/1.1" 500 Internal Server Error', ["error", "http_5xx"]),
        ]:
            self.assertEqual(self.kinds(line, container="x"), want, line)

    def test_not_problems(self):
        for line in [
            "Started user@0.service - User Manager for UID 0.",
            "request timeout=30s retries=3",
            '  "timeout": 30000,',
            '1.2.3.4 - - [21/Dec/2026:09:00:00 +0000] "GET / HTTP/1.1" 200 5023 "-" "curl"',
            '1.2.3.4 - - [21/Dec/2026:09:00:00 +0000] "GET /x HTTP/1.1" 404 157 "-" "curl"',
        ]:
            self.assertEqual(self.kinds(line), [], line)

    def test_system_log_level_counts_but_docker_stderr_does_not(self):
        self.assertEqual(self.kinds("kernel: something broke", level="error"), ["error"])
        self.assertEqual(self.kinds("Listening on port 8080", level="error", container="app-1"), [])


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


class SyslogParsing(unittest.TestCase):
    NOW = 1797872400.0  # 2026-12-21 10:00 in Boise

    def test_rfc5424_with_structured_data(self):
        labels, ts, line = from_syslog(b'<14>1 2026-12-21T09:59:58-07:00 KS-NAS Connection 123 - [meta x="a\\]b"] '
                                       b'\xef\xbb\xbfUser [admin] logged in from [192.168.0.31] via [DSM].', "192.168.0.201", now=self.NOW)
        self.assertEqual(labels, {"source": "syslog", "host": "ks-nas", "service_name": "connection", "level": "info"})
        self.assertEqual((ts, line), ("1797872398000000000", "User [admin] logged in from [192.168.0.31] via [DSM]."))

    def test_rfc5424_with_a_wrong_clock_uses_the_time_it_arrived(self):
        _, ts, _ = from_syslog(b"<11>1 2019-01-01T00:00:00Z NAS System - - - disk 3 is failing", "x", now=self.NOW)
        self.assertEqual(ts, "1797872400000000000")

    def test_rfc3164(self):
        labels, ts, line = from_syslog(b"<11>Dec 21 09:59:58 KS-NAS synoscgi[4321]: login failed password=abc\n", "x", now=self.NOW)
        self.assertEqual(labels, {"source": "syslog", "host": "ks-nas", "service_name": "synoscgi", "level": "error"})
        self.assertEqual((ts, line), ("1797872400000000000", "login failed password=<hidden>"))
        labels, _, line = from_syslog(b"<13>Dec  1 09:59:58 kernel: md2: resync done", "192.168.0.201", now=self.NOW)
        self.assertEqual((labels["host"], labels["service_name"], line), ("192.168.0.201", "kernel", "md2: resync done"))

    def test_odd_messages(self):
        labels, _, line = from_syslog(b"<30>just some text", "192.168.0.201", now=self.NOW)
        self.assertEqual((labels["service_name"], labels["level"], line), ("unknown", "info", "just some text"))
        self.assertEqual(from_syslog(b"no header at all", "nas", now=self.NOW)[2], "no header at all")
        self.assertIsNone(from_syslog(b"<14>1 2026-12-21T09:59:58Z NAS app - - -", "x", now=self.NOW))
        self.assertEqual(from_syslog(b"<999>text", "x", now=self.NOW)[0]["level"], "unknown")

    def test_tcp_framing(self):
        two = b"<14>two\nok\n"  # a message with a newline in it, so only its length says where it ends
        stream = io.BufferedReader(io.BytesIO(b"<14>one\n" + str(len(two)).encode() + b" " + two + b"<14>three\r\n\n2026 starts with a number\n"
                                              + b"<14>" + b"x" * 70000 + b"\n<14>after\n"))
        got = list(syslog_frames(stream))
        self.assertEqual([g[:20] for g in got], [b"<14>one\n", b"<14>two\nok\n", b"<14>three\r\n",
                                                 b"2026 starts with a n", b"<14>" + b"x" * 16, b"<14>after\n"])


class Syslog(unittest.TestCase):
    def setUp(self):
        self.loki, self.stats = FakeLoki(), Stats()
        self.queue = SyslogQueue(Loki(self.loki.url, self.stats), self.stats, limit=5)
        self.tcp, self.udp = syslog_servers(0, [ipaddress.ip_network("127.0.0.0/8")], self.queue, self.stats)
        for server in (self.tcp, self.udp):
            threading.Thread(target=server.serve_forever, daemon=True).start()

    def tearDown(self):
        for server in (self.tcp, self.udp, self.loki.server):
            server.shutdown()
            server.server_close()

    def wait_for(self, n):
        for _ in range(100):
            if len(self.queue.waiting) >= n:
                return
            time.sleep(0.02)
        self.fail(f"only {len(self.queue.waiting)} lines arrived")

    def test_tcp_and_udp_reach_loki(self):
        with socket.create_connection(self.tcp.server_address, timeout=5) as c:
            counted = b"<14>Dec 21 10:00:00 nas app: x"
            c.sendall(b"<14>Dec 21 10:00:00 nas app: over tcp\n" + str(len(counted)).encode() + b" " + counted)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.sendto(b"<14>Dec 21 10:00:00 nas app: over udp with token=abc", self.udp.server_address)
        self.wait_for(3)
        self.assertTrue(self.queue.flush())
        self.assertEqual(sorted(line for _, line in self.loki.lines()), ["over tcp", "over udp with token=<hidden>", "x"])
        self.assertIn('log_receiver_lines_total{host="nas"} 3', self.stats.render())
        self.assertIn('log_receiver_hidden_lines_total{rule="named-field"} 1', self.stats.render())

    def test_lines_wait_while_loki_is_down(self):
        for i in range(7):
            self.queue.add(f"<14>Dec 21 10:00:00 nas app: line {i}".encode(), "127.0.0.1")
        self.loki.answer = 503
        self.assertFalse(self.queue.flush())
        self.assertEqual(len(self.queue.waiting), 5)  # the limit is 5 here, so the 2 oldest were dropped
        self.loki.answer = 204
        self.assertTrue(self.queue.flush())
        self.assertEqual(sorted(line for _, line in self.loki.lines()), [f"line {i}" for i in range(2, 7)])
        metrics = self.stats.render()
        self.assertIn("log_receiver_syslog_dropped_total 2", metrics)
        self.assertIn("log_receiver_loki_errors_total 1", metrics)

    def test_only_allowed_senders(self):
        tcp, udp = syslog_servers(0, [ipaddress.ip_network("192.168.0.201/32")], self.queue, self.stats)
        threading.Thread(target=udp.serve_forever, daemon=True).start()
        self.addCleanup(udp.server_close)
        self.addCleanup(udp.shutdown)
        tcp.server_close()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.sendto(b"<14>nope", udp.server_address)
        for _ in range(100):
            if "log_receiver_turned_away_total 1" in self.stats.render():
                break
            time.sleep(0.02)
        self.assertIn("log_receiver_turned_away_total 1", self.stats.render())
        self.assertEqual(len(self.queue.waiting), 0)


CUT = "connection closed before the answer could be read"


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
        """POST the way systemd-journal-upload does: chunked, on a connection that stays open.

        The status, or CUT when the server answered and closed before the whole body was sent. It does that
        on purpose when it refuses (403, 400), so the end of the body can meet a closed connection.
        """
        if conn is None:
            conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
            self.addCleanup(conn.close)
        try:
            conn.request("POST", "/upload", body=iter([body[i:i + 1000] for i in range(0, len(body), 1000)]),
                         headers={"Content-Type": "application/vnd.fdo.journal"}, encode_chunked=True)
        except (BrokenPipeError, ConnectionResetError):
            pass  # the answer may still be waiting to be read
        try:
            r = conn.getresponse()
            r.read()
        except (ConnectionResetError, http.client.RemoteDisconnected):
            return CUT, conn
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

    def test_secrets_are_hidden_before_loki_sees_them(self):
        code, _ = self.upload(entry("login password=hunter2 for jane@example.com") + entry("GET /?token=abc HTTP/1.1"))
        self.assertEqual(code, 200)
        self.assertEqual(self.loki.lines(), [("diun", "login password=<hidden> for <hidden>@example.com"),
                                             ("diun", "GET /?token=<hidden> HTTP/1.1")])
        metrics = self.stats.render()
        for rule, n in (("named-field", 1), ("email", 1), ("query", 1), ("token", 0)):
            self.assertIn(f'log_receiver_hidden_lines_total{{rule="{rule}"}} {n}', metrics)

    def test_counts_by_service_and_problem(self):
        code, _ = self.upload(entry("upstream i/o timeout", CONTAINER_NAME="adguard-adguard-1") + entry("fine")
                              + entry("disk: no space left on device", PRIORITY="3"))
        self.assertEqual(code, 200)
        metrics = self.stats.render()
        for want in ['log_receiver_service_lines_total{host="diun",service="adguard-adguard",level="info"} 1',
                     'log_receiver_service_lines_total{host="diun",service="ssh",level="info"} 1',
                     'log_receiver_service_lines_total{host="diun",service="ssh",level="error"} 1',
                     'log_receiver_problem_lines_total{host="diun",service="adguard-adguard",kind="timeout"} 1',
                     'log_receiver_problem_lines_total{host="diun",service="ssh",kind="error"} 1',
                     'log_receiver_problem_lines_total{host="diun",service="ssh",kind="disk"} 1']:
            self.assertIn(want, metrics)
        self.assertEqual(metrics.count("log_receiver_problem_lines_total{"), 3)

    def test_too_many_services_fold_into_other(self):
        import log_receiver
        self.addCleanup(setattr, log_receiver, "MAX_SERIES", log_receiver.MAX_SERIES)
        log_receiver.MAX_SERIES = 2
        self.assertEqual(self.upload(b"".join(entry(f"line {i}", SYSLOG_IDENTIFIER=f"p{i}", _SYSTEMD_UNIT=None)
                                              for i in range(4)))[0], 200)
        metrics = self.stats.render()
        self.assertIn('log_receiver_service_lines_total{host="diun",service="other",level="info"} 2', metrics)
        self.assertEqual(metrics.count("log_receiver_service_lines_total{"), 3)

    def test_not_the_export_format(self):
        self.assertIn(self.upload(b"MESSAGE\n" + struct.pack("<Q", 3) + b"abcX\n\n")[0], (400, CUT))
        self.assertEqual(self.loki.lines(), [])

    def test_only_allowed_addresses(self):
        self.server.shutdown()
        self.server.server_close()
        self.start(["192.168.0.0/24"])
        self.assertIn(self.upload(entry())[0], (403, CUT))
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
