"""Tests for the proxmox MCP server, against a fake Proxmox API on 127.0.0.1.

The deploy runs these in the server's own image with no network and nothing writable:
  python -B -m unittest
"""
import json
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mcp import Client

import mcp_proxmox

NOW = 1797980000
GIB = 2**30
GUESTS = [
    {"vmid": 308, "name": "sre-bot", "type": "lxc", "node": "node2", "status": "running", "hastate": "started",
     "cpu": 0.0512, "maxcpu": 2, "mem": GIB // 4, "maxmem": GIB, "disk": 2 * GIB, "maxdisk": 8 * GIB,
     "uptime": 7200, "tags": "mcp;monitoring", "template": 0},
    {"vmid": 101, "name": "adguard", "type": "lxc", "node": "node1", "status": "stopped", "cpu": 0, "maxcpu": 1,
     "mem": 0, "maxmem": GIB, "disk": 0, "maxdisk": 4 * GIB, "uptime": 0, "template": 0},
    {"vmid": 900, "name": "template", "type": "lxc", "node": "node1", "status": "stopped", "template": 1},
]
NODES = [{"node": "node2", "status": "online", "cpu": 0.1, "mem": 4 * GIB, "maxmem": 16 * GIB, "uptime": 36000},
         {"node": "node1", "status": "online", "cpu": 0.2, "mem": 8 * GIB, "maxmem": 16 * GIB, "uptime": 36000},
         {"node": "node3", "status": "offline"}]
FAILED_UPID = "UPID:node2:0001:0002:6751A000:vzdump:308:root@pam:"
TASKS = {
    "node1": [{"upid": "UPID:node1:a", "node": "node1", "type": "aptupdate", "id": "", "user": "root@pam",
               "starttime": NOW - 600, "endtime": NOW - 590, "status": "OK"}],
    "node2": [{"upid": FAILED_UPID, "node": "node2", "type": "vzdump", "id": "308", "user": "root@pam",
               "starttime": NOW - 3600, "endtime": NOW - 3000, "status": "job errors"},
              {"upid": "UPID:node2:b", "node": "node2", "type": "vzstart", "id": "308", "user": "root@pam",
               "starttime": NOW - 60}],
}
LOG = [{"n": i, "t": f"line {i}"} for i in range(1, 16)]


class FakeProxmox:
    """Answers like the Proxmox API. node3 is offline, as Proxmox reports it: HTTP 595."""

    def __init__(self):
        self.requests, self.answer = [], None
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                url = urllib.parse.urlsplit(self.path)
                url = url._replace(path=urllib.parse.unquote(url.path))  # as a real server does
                fake.requests.append((url.path, urllib.parse.parse_qs(url.query), self.headers.get("Authorization")))
                status, data = fake.answer or fake.route(url.path, urllib.parse.parse_qs(url.query))
                out = json.dumps({"data": data}).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *args):
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.http.server_port}"

    def route(self, path, query):
        path = path.removeprefix("/api2/json")
        if path == "/cluster/resources" and query == {"type": ["vm"]}:
            return 200, GUESTS
        if path == "/nodes":
            return 200, NODES
        if path == "/nodes/node3/tasks":
            return 595, None
        if path.startswith("/nodes/") and path.endswith("/tasks"):
            tasks = TASKS[path.split("/")[2]]
            if query.get("errors") == ["1"]:
                tasks = [t for t in tasks if t.get("status") not in ("OK", None)]
            return 200, tasks
        if path == f"/nodes/node2/tasks/{FAILED_UPID}/log":
            return 200, LOG
        return 404, None

    def close(self):
        self.http.shutdown()
        self.http.server_close()


class Tools(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.fake = FakeProxmox()
        self.addCleanup(self.fake.close)
        self.urls = [self.fake.url]
        self.pve = lambda: mcp_proxmox.Proxmox(self.urls, "sre-bot@pve!mcp", "secret", timeout=3)

    async def call(self, tool, **arguments):
        async with Client(mcp_proxmox.build(self.pve(), clock=lambda: NOW)) as client:
            result = await client.call_tool(tool, arguments)
        text = "".join(getattr(c, "text", "") for c in result.content)
        return result.is_error, (text if result.is_error else json.loads(text))

    async def test_two_tools_both_read_only(self):
        async with Client(mcp_proxmox.build(self.pve())) as client:
            tools = (await client.list_tools()).tools
        self.assertEqual(sorted(t.name for t in tools), ["list_guests", "recent_tasks"])
        self.assertTrue(all(t.annotations.read_only_hint for t in tools))

    async def test_list_guests(self):
        error, out = await self.call("list_guests")
        self.assertFalse(error, out)
        self.assertEqual([g["vmid"] for g in out["guests"]], [101, 308])  # sorted, template left out
        sre = out["guests"][1]
        self.assertEqual((sre["node"], sre["status"], sre["ha_state"], sre["cores"]), ("node2", "running", "started", 2))
        self.assertEqual((sre["cpu_percent"], sre["memory_percent"], sre["memory_max_gb"]), (5.1, 25.0, 1.0))
        self.assertEqual((sre["disk_gb"], sre["disk_percent"], sre["uptime_hours"]), (2.0, 25.0, 2.0))
        self.assertEqual(sre["tags"], ["mcp", "monitoring"])
        self.assertIsNone(out["guests"][0]["uptime_hours"])
        self.assertEqual([(n["node"], n["status"]) for n in out["nodes"]],
                         [("node1", "online"), ("node2", "online"), ("node3", "offline")])
        self.assertTrue(all(auth == "PVEAPIToken=sre-bot@pve!mcp=secret" for *_, auth in self.fake.requests))

    async def test_list_guests_filters(self):
        self.assertEqual([g["vmid"] for g in (await self.call("list_guests", node="node1"))[1]["guests"]], [101])
        self.assertEqual([g["vmid"] for g in (await self.call("list_guests", status="running"))[1]["guests"]], [308])

    async def test_recent_tasks(self):
        error, out = await self.call("recent_tasks", hours=2)
        self.assertFalse(error, out)
        self.assertEqual([(t["node"], t["what"], t["status"]) for t in out["tasks"]],
                         [("node2", "start", "running"), ("node1", "package list update", "OK"),
                          ("node2", "backup", "job errors")])  # newest first
        backup = out["tasks"][2]
        self.assertTrue(backup["failed"])
        self.assertEqual((backup["guest"], backup["seconds"]), ("308", 600))
        self.assertEqual(backup["log_end"], [f"line {i}" for i in range(6, 16)])  # the last 10 lines
        self.assertNotIn("log_end", out["tasks"][0])
        self.assertNotIn("upid", backup)
        self.assertEqual(out["unreachable"], ["node3"])
        since = {q["since"][0] for path, q, _ in self.fake.requests if path.endswith("/tasks")}
        self.assertEqual(since, {str(NOW - 7200)})

    async def test_failed_only(self):
        error, out = await self.call("recent_tasks", failed_only=True)
        self.assertEqual([t["what"] for t in out["tasks"]], ["backup"])
        self.assertTrue(all(q.get("errors") == ["1"] for path, q, _ in self.fake.requests if path.endswith("/tasks")))

    async def test_the_next_node_answers_when_one_is_down(self):
        self.urls = ["http://127.0.0.1:9", self.fake.url]  # nothing listens on port 9
        error, out = await self.call("list_guests")
        self.assertFalse(error, out)
        self.urls = ["http://127.0.0.1:9"]
        error, out = await self.call("list_guests")
        self.assertTrue(error)
        self.assertIn("No Proxmox node answered", out)

    async def test_proxmox_errors_reach_the_model(self):
        for answer, expected in [((401, None), "refused this server's token"),
                                 ((403, None), "isn't allowed to read"),
                                 ((500, None), "HTTP 500")]:
            with self.subTest(answer=answer):
                self.fake.answer = answer
                error, out = await self.call("list_guests")
                self.assertTrue(error)
                self.assertIn(expected, out)

    async def test_bad_input_never_reaches_proxmox(self):
        for tool, arguments in [("recent_tasks", {"hours": 0}), ("recent_tasks", {"hours": 7 * 24 + 1}),
                                ("list_guests", {"status": "paused"}), ("list_guests", {"node": "n" * 65})]:
            with self.subTest(tool=tool, arguments=arguments):
                self.assertTrue((await self.call(tool, **arguments))[0])
        self.assertEqual(self.fake.requests, [])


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
        await mcp_proxmox.require_token(app, "caller-t")(scope, receive, send)
        return bool(reached), next((m["status"] for m in sent if m["type"] == "http.response.start"), None)

    async def test_only_the_callers_token_gets_through(self):
        self.assertEqual(await self.request("/mcp", "Bearer caller-t"), (True, None))
        self.assertEqual(await self.request("/mcp"), (False, 401))
        self.assertEqual(await self.request("/mcp", "Bearer wrong"), (False, 401))

    async def test_health_is_open(self):
        self.assertEqual(await self.request("/health"), (True, None))


class Settings(unittest.TestCase):
    ENV = {"PVE_NODES": "node1, node2", "PVE_TOKEN_ID": "sre-bot@pve!mcp", "PVE_TOKEN_SECRET": "p", "SERVER_TOKEN": "s"}

    def test_all_settings_needed(self):
        for name in self.ENV:
            with self.subTest(missing=name), self.assertRaisesRegex(SystemExit, name):
                mcp_proxmox.app_from({k: v for k, v in self.ENV.items() if k != name})

    def test_tokens_must_differ(self):
        with self.assertRaisesRegex(SystemExit, "differ"):
            mcp_proxmox.app_from({**self.ENV, "SERVER_TOKEN": "p"})

    def test_good_settings_make_an_app(self):
        self.assertTrue(callable(mcp_proxmox.app_from(self.ENV)))


if __name__ == "__main__":
    unittest.main()
