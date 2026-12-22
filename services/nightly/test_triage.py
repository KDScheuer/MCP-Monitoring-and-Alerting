"""Tests for the nightly run's first step, with fake gateway answers shaped like the real ones.

  python -B -m unittest
"""
import json
import unittest

import triage

NOW = 1797990000.0
DAY = 86400


def instant(rows):
    return {"data": [{"metric": {"host": h, "exported_service": s, "kind": k}, "value": [NOW, str(v)]} for h, s, k, v in rows]}


def daily(rows, days):
    """Each row's count on each of `days` earlier days, at UTC midnights the way Grafana aligns them."""
    midnight = NOW // DAY * DAY
    return {"data": [{"metric": {"host": h, "exported_service": s, "kind": k},
                      "values": [[midnight - d * DAY, str(v)] for d in range(days, 0, -1)]} for h, s, k, v in rows]}


class Gateway:
    """Answers the four tools triage calls; set an entry to an exception to make that tool fail."""

    def __init__(self, today=(), earlier=(), days=7, alerts=(), tasks=(), unreachable=()):
        self.calls = []
        self.answers = {
            "alerts_list_alerts": {"alerts": list(alerts)},
            "proxmox_recent_tasks": {"tasks": list(tasks), "unreachable": list(unreachable)},
            "instant": instant(today), "range": daily(earlier, days),
        }

    async def __call__(self, name, arguments):
        self.calls.append((name, arguments))
        answer = self.answers[arguments["queryType"] if name == "grafana_query_prometheus" else name]
        if isinstance(answer, Exception):
            raise answer
        return answer


def run(gateway):
    import asyncio
    return asyncio.run(triage.triage(gateway, now=NOW))


ALERT = {"id": 4, "name": "Disk almost full", "severity": "warning", "host": "immich", "summary": "immich disk is 91% full",
         "started": "2026-12-22T03:00+00:00", "cleared": None, "active": True, "finding": None, "handled": None}
TASK = {"node": "node2", "type": "vzdump", "what": "backup", "guest": "308", "started": "2026-12-22T02:00+00:00",
        "status": "job errors", "failed": True}


class Logs(unittest.TestCase):
    def test_a_quiet_night_has_no_cases(self):
        out = run(Gateway(today=[("blog", "nginx", "error", 30)], earlier=[("blog", "nginx", "error", 25)]))
        self.assertEqual((out["cases"], out["problems"], out["history_days"]), ([], [], 7))

    def test_new_errors(self):
        out = run(Gateway(today=[("moonlightweb", "moonlight-nginx", "error", 370), ("blog", "nginx", "error", 5)],
                          earlier=[("blog", "nginx", "error", 4)]))
        self.assertEqual([c["id"] for c in out["cases"]], ["log:moonlightweb/moonlight-nginx/error"])
        case = out["cases"][0]
        self.assertEqual(case["kind"], "new")
        self.assertIn("370 error lines from moonlight-nginx on moonlightweb", case["summary"])
        self.assertIn("none on the 7 days before", case["summary"])

    def test_increasing_errors(self):
        out = run(Gateway(today=[("immich", "immich-server", "timeout", 120), ("jellyfin", "jellyfin", "error", 50)],
                          earlier=[("immich", "immich-server", "timeout", 10), ("jellyfin", "jellyfin", "error", 40)]))
        self.assertEqual([(c["kind"], c["id"]) for c in out["cases"]], [("increasing", "log:immich/immich-server/timeout")])
        self.assertEqual(out["cases"][0]["details"]["usual_day"], 10)
        self.assertIn("against about 10 on a usual day", out["cases"][0]["summary"])

    def test_small_counts_are_left_alone(self):
        out = run(Gateway(today=[("a", "x", "error", 19), ("b", "y", "error", 25)], earlier=[("b", "y", "error", 6)]))
        self.assertEqual([c["id"] for c in out["cases"]], [])  # 19 is under MIN_LINES; 25 is only 19 over usual

    def test_nothing_is_judged_without_enough_history(self):
        out = run(Gateway(today=[("moonlightweb", "moonlight-nginx", "error", 370)], earlier=[("blog", "nginx", "error", 1)], days=2))
        self.assertEqual((out["cases"], out["history_days"]), ([], 2))
        self.assertIn("Only 2 earlier days", out["problems"][0])

    def test_test_containers_are_ignored(self):
        out = run(Gateway(today=[("sre-bot", "stg-gw", "error", 400), ("grafana", "gf-check", "error", 77)],
                          earlier=[("blog", "nginx", "error", 1)]))
        self.assertEqual(out["cases"], [])

    def test_the_comparison_uses_only_earlier_days(self):
        g = Gateway(today=[("a", "x", "error", 30)], earlier=[("a", "x", "error", 0)])
        run(g)
        queries = {a["queryType"]: a for n, a in g.calls if n == "grafana_query_prometheus"}
        self.assertEqual(queries["instant"]["expr"], triage.PROBLEMS)
        self.assertEqual((queries["range"]["endTime"], queries["range"]["stepSeconds"]), ("now-1d", DAY))


class OtherSources(unittest.TestCase):
    def test_alerts_without_a_finding(self):
        done = {**ALERT, "id": 5, "finding": {"cause": "c"}}
        handled = {**ALERT, "id": 6, "handled": "2026-12-22T04:00+00:00"}
        out = run(Gateway(alerts=[ALERT, done, handled]))
        self.assertEqual([c["id"] for c in out["cases"]], ["alert:4"])
        self.assertEqual(out["cases"][0]["summary"], "warning alert with no finding yet: immich disk is 91% full")

    def test_failed_proxmox_tasks(self):
        out = run(Gateway(tasks=[TASK], unreachable=["node3"]))
        self.assertEqual(out["cases"][0]["summary"], "Proxmox backup failed on node2 for guest 308: job errors")
        self.assertIn("node3", out["problems"][0])

    def test_order_and_cap(self):
        many = [(f"h{i}", "svc", "error", 100 + i) for i in range(12)]
        out = run(Gateway(today=many, earlier=[("blog", "nginx", "error", 1)], alerts=[ALERT], tasks=[TASK]))
        self.assertEqual([c["kind"] for c in out["cases"][:3]], ["alert", "failed-task", "new"])
        self.assertEqual(out["cases"][2]["details"]["host"], "h11")  # the biggest log case first
        self.assertEqual((len(out["cases"]), out["left_out"]), (triage.MAX_CASES, 4))

    def test_a_source_that_is_down_doesnt_stop_the_others(self):
        g = Gateway(alerts=[ALERT])
        g.answers["proxmox_recent_tasks"] = triage.Unavailable("proxmox_recent_tasks: No Proxmox node answered")
        g.answers["range"] = ConnectionError("gateway went away")
        out = run(g)
        self.assertEqual([c["id"] for c in out["cases"]], ["alert:4"])
        self.assertEqual(out["problems"], ["proxmox_recent_tasks: No Proxmox node answered",
                                           "grafana_query_prometheus: ConnectionError"])
        self.assertIsNone(out["history_days"])


class ThroughMCP(unittest.IsolatedAsyncioTestCase):
    """call_gateway against a real (in-memory) MCP server, as the gateway would answer."""

    async def test_results_and_errors(self):
        from mcp import Client
        from mcp.server import MCPServer
        from mcp.server.mcpserver.exceptions import ToolError

        server = MCPServer("fake")

        @server.tool()
        def alerts_list_alerts(hours: int = 24) -> dict:
            return {"alerts": [ALERT]}

        @server.tool()
        def proxmox_recent_tasks(hours: int = 24, failed_only: bool = False) -> dict:
            raise ToolError("No Proxmox node answered")

        async with Client(server) as client:
            self.assertEqual(await triage.call_gateway(client, "alerts_list_alerts", {"hours": 24}), {"alerts": [ALERT]})
            with self.assertRaisesRegex(triage.Unavailable, "No Proxmox node answered"):
                await triage.call_gateway(client, "proxmox_recent_tasks", {"hours": 24})


if __name__ == "__main__":
    unittest.main()
