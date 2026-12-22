"""Tests for the alerts MCP server, against a fake alert log on 127.0.0.1.

The deploy runs these in the server's own image with no network and nothing writable:
  python -B -m unittest
"""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mcp import Client

import mcp_alerts

ROW = {"id": 7, "source": "grafana", "key": "ac21", "started": 1797919860.0, "cleared": None,
       "last_seen": 1797948731.9, "severity": "warning", "name": "Machine stopped sending logs",
       "area": "Monitoring", "summary": "nas has sent no logs for 14 hours", "description": "Check it.",
       "labels": {"alertname": "Machine stopped sending logs", "host": "nas", "severity": "warning"},
       "handled": None, "handled_note": None, "finding": None, "finding_at": None, "active": True}
OLD = {**ROW, "id": 3, "active": False, "cleared": 1797920000.0, "labels": {"instance": "node1"}}


class FakeAlertLog:
    """Records each request, and answers with `self.answer` (status, body) or the alert list."""

    def __init__(self):
        self.requests, self.answer = [], None
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def respond(self):
                size = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(size)) if size else None
                fake.requests.append((self.command, self.path, self.headers.get("Authorization"), body))
                status, data = fake.answer or (200, {"alerts": [OLD, ROW]} if self.command == "GET" else {"ok": True})
                out = json.dumps(data).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            do_GET = do_POST = respond

            def log_message(self, *args):
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.http.server_port}"

    def close(self):
        self.http.shutdown()
        self.http.server_close()


class Tools(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.fake = FakeAlertLog()
        self.addCleanup(self.fake.close)
        self.server = mcp_alerts.build(mcp_alerts.AlertLog(self.fake.url, "read-t", "update-t", timeout=3))

    async def call(self, tool, **arguments):
        async with Client(self.server) as client:
            return await client.call_tool(tool, arguments)

    def text(self, result):
        return "".join(getattr(c, "text", "") for c in result.content)

    async def test_three_tools_and_only_list_alerts_is_read_only(self):
        async with Client(self.server) as client:
            tools = {t.name: t for t in (await client.list_tools()).tools}
        self.assertEqual(sorted(tools), ["clear_alert", "list_alerts", "save_finding"])
        self.assertTrue(tools["list_alerts"].annotations.read_only_hint)
        self.assertFalse(tools["clear_alert"].annotations.read_only_hint)
        self.assertFalse(tools["save_finding"].annotations.read_only_hint)
        self.assertEqual(tools["clear_alert"].input_schema["properties"]["note"]["maxLength"], 500)
        self.assertEqual(tools["save_finding"].input_schema["properties"]["confidence"]["enum"], ["low", "medium", "high"])

    async def test_list_alerts_reads_with_the_read_token(self):
        result = await self.call("list_alerts", hours=48)
        self.assertFalse(result.is_error, self.text(result))
        self.assertEqual(self.fake.requests, [("GET", "/alerts?hours=48", "Bearer read-t", None)])
        alerts = json.loads(self.text(result))["alerts"]
        self.assertEqual([a["id"] for a in alerts], [3, 7])
        self.assertEqual(alerts[1]["host"], "nas")
        self.assertEqual(alerts[0]["host"], "node1")  # no host label: the instance instead
        self.assertEqual(alerts[1]["started"], "2026-12-22T06:11+00:00")
        self.assertIsNone(alerts[1]["cleared"])
        self.assertNotIn("key", alerts[1])

    async def test_active_only(self):
        alerts = json.loads(self.text(await self.call("list_alerts", active_only=True)))["alerts"]
        self.assertEqual([a["id"] for a in alerts], [7])
        self.assertEqual(self.fake.requests[0][1], "/alerts?hours=24")

    async def test_clear_alert_sends_the_note_with_the_update_token(self):
        result = await self.call("clear_alert", alert_id=7, note="The NAS is just quiet overnight.")
        self.assertFalse(result.is_error, self.text(result))
        self.assertIn("7", self.text(result))
        self.assertEqual(self.fake.requests,
                         [("POST", "/alerts/7/handled", "Bearer update-t", {"note": "The NAS is just quiet overnight."})])

    async def test_save_finding(self):
        finding = {"cause": "DSM logs rarely.", "evidence": "One line in 15 hours.",
                   "fix": "Give the NAS a longer limit.", "confidence": "high"}
        result = await self.call("save_finding", alert_id=7, **finding)
        self.assertFalse(result.is_error, self.text(result))
        self.assertEqual(self.fake.requests, [("POST", "/alerts/7/finding", "Bearer update-t", finding)])

    async def test_bad_input_never_reaches_the_alert_log(self):
        finding = {"cause": "c", "evidence": "e", "fix": "f"}
        for tool, arguments in [
            ("save_finding", {"alert_id": 7, **finding, "confidence": "certain"}),
            ("save_finding", {"alert_id": 7, **finding, "cause": "", "confidence": "low"}),
            ("save_finding", {"alert_id": 7, **finding, "fix": "x" * 2001, "confidence": "low"}),
            ("clear_alert", {"alert_id": 7, "note": ""}),
            ("clear_alert", {"alert_id": 7, "note": "x" * 501}),
            ("clear_alert", {"alert_id": 0, "note": "fine"}),
            ("clear_alert", {"alert_id": "7/../../grafana", "note": "fine"}),
            ("list_alerts", {"hours": 0}),
            ("list_alerts", {"hours": 100 * 24}),
        ]:
            with self.subTest(tool=tool, arguments=arguments):
                self.assertTrue((await self.call(tool, **arguments)).is_error)
        self.assertEqual(self.fake.requests, [])

    async def test_the_alert_logs_answers_reach_the_model(self):
        for answer, expected in [((404, {"error": "there's no alert 99"}), "there's no alert 99"),
                                 ((400, {"error": "note is longer than 500 characters"}), "longer than 500"),
                                 ((401, {"error": "wrong token"}), "refused this server's token"),
                                 ((500, "not json"), "HTTP 500")]:
            with self.subTest(answer=answer):
                self.fake.answer = answer
                result = await self.call("clear_alert", alert_id=99, note="fine")
                self.assertTrue(result.is_error)
                self.assertIn(expected, self.text(result))

    async def test_alert_log_down(self):
        self.fake.close()
        result = await self.call("list_alerts")
        self.assertTrue(result.is_error)
        self.assertIn("couldn't be reached", self.text(result))


class Guard(unittest.IsolatedAsyncioTestCase):
    async def request(self, path, authorization=None):
        reached, sent = [], []

        async def app(scope, receive, send):
            reached.append(scope["path"])

        async def receive():
            return {"type": "http.request", "body": b""}

        async def send(message):
            sent.append(message)

        headers = [(b"authorization", authorization.encode())] if authorization else []
        scope = {"type": "http", "method": "POST", "path": path, "headers": headers, "client": ("10.0.0.5", 1)}
        await mcp_alerts.require_token(app, "caller-t")(scope, receive, send)
        return bool(reached), next((m["status"] for m in sent if m["type"] == "http.response.start"), None)

    async def test_only_the_callers_token_gets_through(self):
        self.assertEqual(await self.request("/mcp", "Bearer caller-t"), (True, None))
        self.assertEqual(await self.request("/mcp"), (False, 401))
        self.assertEqual(await self.request("/mcp", "Bearer wrong"), (False, 401))
        self.assertEqual(await self.request("/mcp", "caller-t"), (False, 401))

    async def test_health_is_open(self):
        self.assertEqual(await self.request("/health"), (True, None))


class Settings(unittest.TestCase):
    ENV = {"ALERT_LOG_URL": "http://192.0.2.1:9800", "ALERT_LOG_READ_TOKEN": "r",
           "ALERT_LOG_UPDATE_TOKEN": "u", "SERVER_TOKEN": "s"}

    def test_all_settings_needed(self):
        for name in self.ENV:
            with self.subTest(missing=name), self.assertRaisesRegex(SystemExit, name):
                mcp_alerts.app_from({k: v for k, v in self.ENV.items() if k != name})

    def test_tokens_must_differ(self):
        with self.assertRaisesRegex(SystemExit, "differ"):
            mcp_alerts.app_from({**self.ENV, "SERVER_TOKEN": "r"})

    def test_good_settings_make_an_app(self):
        self.assertTrue(callable(mcp_alerts.app_from(self.ENV)))


if __name__ == "__main__":
    unittest.main()
