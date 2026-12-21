"""Run with: python3 -m unittest discover services/alert-log"""
import datetime
import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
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


class Api(unittest.TestCase):
    def setUp(self):
        self.log = Log(":memory:")
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler(self.log, "w-token", "r-token", 90, clock=lambda: NOW))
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

    def test_health_and_bad_input(self):
        self.assertEqual(self.call("/health"), (200, {"ok": True}))
        self.assertEqual(self.call("/grafana", "w-token", {"nope": 1})[0], 400)
        self.assertEqual(self.call("/alerts?hours=x", "r-token")[0], 400)
        self.assertEqual(self.call("/other", "r-token")[0], 404)


if __name__ == "__main__":
    unittest.main()
