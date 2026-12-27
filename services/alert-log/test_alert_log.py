"""Run with: python3 -m unittest discover services/alert-log"""
import datetime
import http.client
import ipaddress
import json
import sqlite3
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from zoneinfo import ZoneInfo

from alert_log import DAY, HOUR, Log, due, handler, parse_time, scheduler, summary

TZ = ZoneInfo("America/Boise")
NOW = datetime.datetime(2026, 12, 21, 8, 0, tzinfo=TZ).timestamp()  # a Monday at 8am


def iso(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def alert(status="firing", fp="aaa", start=NOW - HOUR, end=None, severity="critical", text="Disk 3 is too hot", name="NAS disk too hot"):
    labels = {"alertname": name, "area": "NAS", "grafana_folder": "Homelab"}
    if severity:
        labels["severity"] = severity
    return {"status": status, "fingerprint": fp, "labels": labels,
            "annotations": {"summary": text, "description": "It's at 56 °C"},
            "startsAt": iso(start), "endsAt": iso(end) if end else "0001-01-01T00:00:00Z"}


def message(*alerts):
    return {"receiver": "alert-log", "status": "firing", "alerts": list(alerts)}


class Saving(unittest.TestCase):
    def setUp(self):
        self.log = Log(":memory:")

    def rows(self):
        return self.log.recent(0, NOW)

    def test_times(self):
        self.assertEqual(parse_time("2026-12-21T15:00:00.123456789Z"), datetime.datetime(2026, 12, 21, 8, 0, 0, 123456, tzinfo=TZ).timestamp())
        self.assertIsNone(parse_time("0001-01-01T00:00:00Z"))

    def test_fires_then_clears(self):
        self.log.add_grafana(message(alert()), NOW - HOUR)
        self.assertEqual([(r["cleared"], r["active"]) for r in self.rows()], [(None, 1)])
        self.log.add_grafana(message(alert("resolved", end=NOW - 600, text="Disk 3 is fine")), NOW)
        [r] = self.rows()
        self.assertEqual((r["cleared"], r["active"], r["summary"]), (NOW - 600, 0, "Disk 3 is too hot"))

    def test_hourly_repeat_is_not_a_new_alert(self):
        self.log.add_grafana(message(alert(text="It's at 56")), NOW - 2 * HOUR)
        self.log.add_grafana(message(alert(text="It's at 58")), NOW - HOUR)
        [r] = self.rows()
        self.assertEqual((r["last_seen"], r["summary"]), (NOW - HOUR, "It's at 58"))

    def test_clear_without_the_start_still_counts(self):
        # The log was down when it fired
        self.log.add_grafana(message(alert("resolved", end=NOW - 60)), NOW)
        self.assertEqual([r["cleared"] for r in self.rows()], [NOW - 60])

    def test_not_a_grafana_message(self):
        for bad in ({}, [], {"alerts": "x"}, "text"):
            with self.assertRaises(ValueError):
                self.log.add_grafana(bad, NOW)

    def test_old_entries_are_deleted(self):
        self.log.add_grafana(message(alert("resolved", fp="old", start=NOW - 91 * DAY, end=NOW - 91 * DAY + 60)), NOW - 91 * DAY)
        self.log.add_grafana(message(alert(fp="new")), NOW)
        self.assertEqual(self.log.prune(NOW, 90), 1)
        self.assertEqual([r["key"] for r in self.rows()], ["new"])

    def test_an_older_database_gets_the_new_columns(self):
        # In memory and shared, since sre-deploy runs the tests with no writable folder at all
        path = "file:old-alerts?mode=memory&cache=shared"
        old = sqlite3.connect(path, uri=True)
        self.addCleanup(old.close)  # the database lasts while one connection to it is open
        old.executescript("""CREATE TABLE alerts (id INTEGER PRIMARY KEY, source TEXT NOT NULL, key TEXT NOT NULL,
            started REAL NOT NULL, cleared REAL, last_seen REAL NOT NULL, severity TEXT NOT NULL, name TEXT NOT NULL,
            area TEXT NOT NULL, summary TEXT NOT NULL, description TEXT NOT NULL, labels TEXT NOT NULL,
            UNIQUE (source, key, started));
            INSERT INTO alerts VALUES (1, 'grafana', 'k', 1, NULL, 1, 'warning', 'n', 'a', 's', 'd', '{}');""")
        old.commit()
        log = Log(path)
        self.assertTrue(log.mark_handled(1, "known", NOW))
        [r] = log.recent(0, NOW)
        self.assertEqual((r["summary"], r["handled"], r["handled_note"], r["finding"]), ("s", NOW, "known", None))
        Log(path)  # opening it again changes nothing

    def test_handled_and_findings_need_a_real_alert(self):
        self.log.add_grafana(message(alert()), NOW)
        [r] = self.rows()
        self.assertTrue(self.log.save_finding(r["id"], {"cause": "c"}, NOW))
        self.assertFalse(self.log.mark_handled(r["id"] + 1, "x", NOW))
        self.assertFalse(self.log.save_finding(r["id"] + 1, {"cause": "c"}, NOW))

    def test_no_news_for_hours_is_not_active(self):
        self.log.add_grafana(message(alert(start=NOW - 10 * HOUR)), NOW - 10 * HOUR)
        [r] = self.rows()
        self.assertEqual(r["active"], 0)
        # and after a day without news it drops out of the summary
        self.assertEqual(self.log.recent(NOW + DAY - DAY, NOW + DAY), [])


class Summary(unittest.TestCase):
    def make(self, *steps):
        log = Log(":memory:")
        for at, a in steps:
            log.add_grafana(message(a), at)
        return summary(log.recent(NOW - DAY, NOW), NOW, TZ)

    def test_quiet_day(self):
        self.assertEqual(self.make(), ("Last 24 hours: all quiet", "No alerts in the last 24 hours.", 2))

    def test_order_counts_and_states(self):
        title, text, priority = self.make(
            (NOW - 20 * HOUR, alert(fp="b", severity="warning", text="blog has no good backup", start=NOW - 20 * HOUR)),
            (NOW - HOUR, alert(fp="b", severity="warning", text="blog has no good backup", start=NOW - 20 * HOUR)),  # the hourly repeat
            (NOW - 6 * HOUR, alert(fp="q", severity="warning", text="Never heard from again", start=NOW - 6 * HOUR)),
            (NOW - 10 * HOUR, alert(fp="h", start=NOW - 10 * HOUR)),
            (NOW - 9 * HOUR, alert("resolved", fp="h", start=NOW - 10 * HOUR, end=NOW - 9 * HOUR)),
            (NOW - 3 * HOUR, alert(fp="h", start=NOW - 3 * HOUR)),
            (NOW - 2 * HOUR, alert("resolved", fp="h", start=NOW - 3 * HOUR, end=NOW - 2 * HOUR)),
            (NOW - 30 * 60, alert(fp="n", text="node2 is down", start=NOW - 30 * 60)),
            (NOW - 5 * HOUR, alert(fp="m", severity=None, text="A rule with no severity", start=NOW - 5 * HOUR)),
            (NOW - 4 * HOUR, alert("resolved", fp="m", severity=None, text="A rule with no severity", start=NOW - 5 * HOUR, end=NOW - 4 * HOUR)),
        )
        self.assertEqual(title, "Last 24 hours: 3 urgent, 2 warnings (2 still active)")
        self.assertEqual(priority, 3)
        self.assertEqual(text, "\n".join([
            "Urgent:",
            "- node2 is down (still active since 07:30)",
            "- Disk 3 is too hot (2 times, last cleared 06:00)",
            "- A rule with no severity (03:00 to 04:00)",
            "",
            "Warnings:",
            "- blog has no good backup (still active since yesterday 12:00)",
            "- Never heard from again (no news since 02:00)",
        ]))

    def test_older_than_a_day_is_left_out_unless_still_active(self):
        title, text, _ = self.make(
            (NOW - 30 * HOUR, alert(fp="old", start=NOW - 30 * HOUR)),
            (NOW - 25 * HOUR, alert("resolved", fp="old", start=NOW - 30 * HOUR, end=NOW - 25 * HOUR)),
            (NOW - HOUR, alert(fp="long", severity="warning", text="Still going", start=NOW - 3 * DAY)),
        )
        self.assertEqual(title, "Last 24 hours: 1 warning (1 still active)")
        self.assertIn("Still going (still active since Dec 18 08:00)", text)
        self.assertNotIn("Disk 3", text)

    def test_handled_alerts_are_left_out_until_they_fire_again(self):
        log = Log(":memory:")
        log.add_grafana(message(alert(fp="known", severity="warning", text="blog has no good backup", start=NOW - 5 * HOUR)), NOW - 5 * HOUR)
        log.add_grafana(message(alert(fp="flap", text="node2 is down", start=NOW - 4 * HOUR)), NOW - 4 * HOUR)
        log.add_grafana(message(alert("resolved", fp="flap", start=NOW - 4 * HOUR, end=NOW - 3 * HOUR)), NOW - 3 * HOUR)
        for r in log.recent(0, NOW):
            log.mark_handled(r["id"], "I know", NOW - 2 * HOUR)
        self.assertEqual(summary(log.recent(NOW - DAY, NOW), NOW, TZ),
                         ("Last 24 hours: all quiet", "No alerts in the last 24 hours.\n2 marked handled, left out.", 2))
        # node2 goes down again: a new entry, so it's back, and only the backup warning is still left out
        log.add_grafana(message(alert(fp="flap", text="node2 is down", start=NOW - HOUR)), NOW - HOUR)
        title, text, _ = summary(log.recent(NOW - DAY, NOW), NOW, TZ)
        self.assertEqual(title, "Last 24 hours: 1 urgent (1 still active)")
        self.assertEqual(text, "Urgent:\n- node2 is down (still active since 07:00)\n\n1 marked handled, left out.")

    def test_findings_show_under_their_alert(self):
        log = Log(":memory:")
        log.add_grafana(message(alert(fp="nas", severity="warning", text="NAS stopped sending logs", start=NOW - 5 * HOUR)), NOW - 5 * HOUR)
        log.add_grafana(message(alert(fp="n", text="node2 is down", start=NOW - HOUR)), NOW - HOUR)
        nas = next(r for r in log.recent(0, NOW) if r["key"] == "nas")
        log.save_finding(nas["id"], {"cause": "Log Center sends\nto the wrong port. It has done so for weeks.",
                                     "evidence": "Loki has 1 line", "fix": "Set the port to 1514! Then send a test.",
                                     "confidence": "medium"}, NOW - 2 * HOUR)
        _, text, _ = summary(log.recent(NOW - DAY, NOW), NOW, TZ)
        self.assertEqual(text, "\n".join([
            "Urgent:",
            "- node2 is down (still active since 07:00)",
            "",
            "Warnings:",
            "- NAS stopped sending logs (no news since 03:00)",
            "  Found (medium confidence): Log Center sends to the wrong port. Fix: Set the port to 1514!",
        ]))
        self.assertNotIn("Loki has 1 line", text)  # the evidence, and each one's later sentences, stay in the log

    def test_findings_are_short_and_the_newest_one_counts(self):
        log = Log(":memory:")
        log.add_grafana(message(alert(fp="h", start=NOW - 10 * HOUR)), NOW - 10 * HOUR)
        log.add_grafana(message(alert("resolved", fp="h", start=NOW - 10 * HOUR, end=NOW - 9 * HOUR)), NOW - 9 * HOUR)
        log.add_grafana(message(alert(fp="h", start=NOW - 3 * HOUR)), NOW - 3 * HOUR)
        first, second = log.recent(0, NOW)
        log.save_finding(first["id"], {"cause": "old", "fix": "", "confidence": "high"}, NOW - 8 * HOUR)
        log.save_finding(second["id"], {"cause": "Probably nothing to do. " + "y" * 400 + ". More.", "fix": "", "confidence": "sure"}, NOW - HOUR)
        _, text, _ = summary(log.recent(NOW - DAY, NOW), NOW, TZ)
        found = text.splitlines()[2]
        self.assertTrue(found.startswith("  Found (unknown confidence): Probably nothing to do. yyy"))
        self.assertTrue(found.endswith("y…"))
        self.assertNotIn("Fix:", found)
        self.assertNotIn("old", text)
        self.assertLess(len(found), 240)

    def test_a_broken_finding_is_left_out(self):
        log = Log(":memory:")
        log.add_grafana(message(alert(start=NOW - HOUR)), NOW - HOUR)
        [r] = log.recent(0, NOW)
        for broken in ("not json", "[1, 2]", json.dumps({"fix": "no cause"})):
            log.db.execute("UPDATE alerts SET finding = ? WHERE id = ?", (broken, r["id"]))
            _, text, _ = summary(log.recent(NOW - DAY, NOW), NOW, TZ)
            self.assertEqual(text, "Urgent:\n- Disk 3 is too hot (still active since 07:00)")

    def test_long_lists_are_cut(self):
        title, text, _ = self.make(*[(NOW - HOUR, alert(fp=str(i), text="x" * 100, severity="warning")) for i in range(60)])
        self.assertLessEqual(len(text), 3500)
        self.assertTrue(text.endswith("more."))
        self.assertIn("60 warnings", title)


class Timing(unittest.TestCase):
    at = datetime.time(8, 0)

    def test_due(self):
        before = NOW - 60
        self.assertIsNone(due(before, TZ, self.at, "2026-12-20"))
        self.assertEqual(due(NOW, TZ, self.at, "2026-12-20"), "2026-12-21")
        self.assertIsNone(due(NOW + 5 * HOUR, TZ, self.at, "2026-12-21"))
        # a restart after 8am still sends it, late
        self.assertEqual(due(NOW + 5 * HOUR, TZ, self.at, "2026-12-20"), "2026-12-21")

    def test_first_start_waits_for_the_next_morning(self):
        for start, wanted in ((NOW + HOUR, "2026-12-21"), (NOW - HOUR, "")):
            log = Log(":memory:")
            stop = RuntimeError("stop")

            def sleep(_):
                raise stop
            with self.assertRaises(RuntimeError):
                scheduler(log, {"at": self.at, "keep_days": 90}, TZ, clock=lambda: start, sleep=sleep)
            self.assertEqual(log.get("last_summary"), wanted)

    def test_a_sent_summary_pings_uptime_kuma(self):
        import alert_log
        sent, pinged = [], []
        self.addCleanup(setattr, alert_log, "send", alert_log.send)
        self.addCleanup(setattr, alert_log, "ping", alert_log.ping)
        alert_log.ping = pinged.append

        def sleep(_):
            raise RuntimeError("stop")
        for fails in (False, True):
            def send(config, *message):
                if fails:
                    raise OSError("ntfy is down")
                sent.append(message)
            alert_log.send = send
            log = Log(":memory:")
            log.set("last_summary", "2026-12-20")
            with self.assertRaises(RuntimeError):
                scheduler(log, {"at": self.at, "keep_days": 90, "push_url": "http://kuma.example/api/push/x"}, TZ,
                          clock=lambda: NOW + 60, sleep=sleep)
        self.assertEqual(len(sent), 1)
        self.assertEqual(pinged, ["http://kuma.example/api/push/x"])  # only after a summary that went out

    def test_ping(self):
        import alert_log
        got = []

        class Kuma(BaseHTTPRequestHandler):
            def do_POST(self):
                got.append(self.path)
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), Kuma)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        alert_log.ping(f"http://127.0.0.1:{server.server_port}/api/push/abc?status=up&msg=OK")
        self.assertEqual(got, ["/api/push/abc?status=up&msg=OK"])
        alert_log.ping("")  # not set up: nothing happens
        alert_log.ping("http://127.0.0.1:1/api/push/abc")  # unreachable: printed, not raised
        self.assertEqual(got, ["/api/push/abc?status=up&msg=OK"])


class Api(unittest.TestCase):
    allowed = [ipaddress.ip_network("127.0.0.0/8")]

    def setUp(self):
        self.log = Log(":memory:")
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler(self.log, "w-token", "r-token", 90, clock=lambda: NOW,
                                                                    update_token="u-token", allowed=self.allowed))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def call(self, path, token=None, body=None):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        data = json.dumps(body).encode() if body is not None else None
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url + path, data=data, headers=headers), timeout=5) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    def test_tokens(self):
        sent = message(alert())
        self.assertEqual(self.call("/grafana", None, sent)[0], 401)
        self.assertEqual(self.call("/grafana", "r-token", sent)[0], 401)
        self.assertEqual(self.call("/alerts", "w-token")[0], 401)
        self.assertEqual(self.call("/grafana", "w-token", sent), (200, {"saved": 1}))
        code, data = self.call("/alerts?hours=2", "r-token")
        self.assertEqual(code, 200)
        self.assertEqual([(a["summary"], a["active"], a["labels"]["area"]) for a in data["alerts"]], [("Disk 3 is too hot", True, "NAS")])

    def test_update_token_only_updates(self):
        self.call("/grafana", "w-token", message(alert()))
        [a] = self.call("/alerts", "r-token")[1]["alerts"]
        handled = f"/alerts/{a['id']}/handled"
        self.assertEqual(self.call("/alerts", "u-token")[0], 401)
        self.assertEqual(self.call("/grafana", "u-token", message(alert(fp="new")))[0], 401)
        for token in (None, "w-token", "r-token"):
            self.assertEqual(self.call(handled, token, {"note": "x"})[0], 401)
        self.assertEqual(self.call(handled, "u-token", {"note": "  Known: the backup runs at 2am  "}), (200, {"id": a["id"], "handled": True}))
        finding = {"cause": "Disk 3's fan\u0007 stopped", "evidence": "56 °C since 02:10", "fix": "Replace the fan", "confidence": "medium"}
        self.assertEqual(self.call(f"/alerts/{a['id']}/finding", "u-token", finding), (200, {"id": a["id"], "finding": True}))
        [a] = self.call("/alerts", "r-token")[1]["alerts"]
        self.assertEqual((a["handled"], a["handled_note"]), (NOW, "Known: the backup runs at 2am"))
        self.assertEqual(a["finding"], {**finding, "cause": "Disk 3's fan stopped"})  # the control character is gone

    def test_bad_updates(self):
        self.call("/grafana", "w-token", message(alert()))
        [a] = self.call("/alerts", "r-token")[1]["alerts"]
        good = {"cause": "c", "evidence": "e", "fix": "f", "confidence": "high"}
        bad = {
            "handled": [{}, {"note": ""}, {"note": "   "}, {"note": 5}, {"note": "x" * 501}, ["note"]],
            "finding": [{}, {**good, "confidence": "sure"}, {**good, "fix": ""}, {**good, "cause": "x" * 2001}, [good]],
        }
        for action, bodies in bad.items():
            for body in bodies:
                with self.subTest(action=action, body=str(body)[:40]):
                    self.assertEqual(self.call(f"/alerts/{a['id']}/{action}", "u-token", body)[0], 400)
        self.assertEqual(self.call(f"/alerts/{a['id'] + 1}/finding", "u-token", good)[0], 404)
        self.assertEqual(self.call(f"/alerts/{a['id']}/other", "u-token", good)[0], 404)
        self.assertEqual(self.call("/alerts/x/handled", "u-token", {"note": "n"})[0], 404)
        [a] = self.call("/alerts", "r-token")[1]["alerts"]
        self.assertEqual((a["handled"], a["finding"]), (None, None))

    def test_health_and_bad_input(self):
        self.assertEqual(self.call("/health"), (200, {"ok": True}))
        self.assertEqual(self.call("/grafana", "w-token", {"nope": 1})[0], 400)
        self.assertEqual(self.call("/alerts?hours=x", "r-token")[0], 400)
        self.assertEqual(self.call("/other", "r-token")[0], 404)



class TurnedAway(Api):
    allowed = [ipaddress.ip_network("10.0.0.0/8")]

    def test_other_addresses_get_no_answer(self):
        for path in ("/health", "/alerts"):
            c = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
            with self.subTest(path), self.assertRaises((http.client.RemoteDisconnected, ConnectionError)):
                c.request("GET", path, headers={"Authorization": "Bearer r-token"})
                c.getresponse()
            c.close()

    # The checks inherited from Api would all be turned away too
    test_tokens = test_update_token_only_updates = test_bad_updates = test_health_and_bad_input = None


if __name__ == "__main__":
    unittest.main()
