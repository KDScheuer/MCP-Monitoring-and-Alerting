"""Tests for the nightly run's AI step, with a fake Claude API and a fake gateway. Nothing here calls the API.

  python -B -m unittest
"""
import asyncio
import contextlib
import datetime
import io
import json
import unittest
from types import SimpleNamespace as NS

import anthropic
import httpx2

import investigate
import test_triage

NOW = test_triage.NOW
FINDING = {"worth_attention": True, "cause": "The disk fills with old backups", "evidence": "91% used, +2% a day",
           "fix": "Prune backups older than 30 days", "confidence": "medium"}


def usage(inp=1000, out=200, write=0, read=0):
    return NS(input_tokens=inp, output_tokens=out, cache_creation_input_tokens=write, cache_read_input_tokens=read)


def tool_use(name="grafana_query_loki_logs", id="t1", **arguments):
    return NS(type="tool_use", id=id, name=name, input=arguments or {"logql": '{host="immich"}'})


def reply(*content, stop="tool_use", use=None, details=None):
    return NS(content=list(content), stop_reason=stop, stop_details=details, usage=use or usage())


def answer(finding=FINDING, **kw):
    return reply(NS(type="thinking", thinking="", signature="x"), NS(type="text", text=json.dumps(finding)),
                 stop="end_turn", **kw)


class When(unittest.TestCase):
    def test_weekday_and_boise_time(self):
        self.assertEqual(investigate.when("2026-12-27 11:00"), "Sunday 2026-12-27 11:00 UTC, 04:00 in Boise")
        self.assertEqual(investigate.when("2026-07-05 11:00"), "Sunday 2026-07-05 11:00 UTC, 05:00 in Boise")  # summer time


class Claude:
    """Gives the replies in order and keeps every request. A reply can be an exception to raise."""

    def __init__(self, *replies):
        self.replies, self.requests = list(replies), []
        self.messages = self

    async def create(self, **request):
        self.requests.append({**request, "messages": list(request["messages"])})
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def tool(name, read_only=True):
    return NS(name=name, description=f"{name} does things", input_schema={"type": "object", "properties": {}},
              annotations=NS(read_only_hint=read_only))


TOOLS = [tool("proxmox_recent_tasks"), tool("alerts_save_finding", read_only=False), tool("grafana_query_loki_logs"),
         NS(name="no_annotations", description="", input_schema={}, annotations=None)]


class Gateway(test_triage.Gateway):
    """triage's fake gateway, as an MCP client: it also lists tools and answers the tools the model calls."""

    def __init__(self, results=None, **kw):
        super().__init__(**kw)
        self.results = results or {}

    async def list_tools(self):
        return NS(tools=TOOLS)

    async def call_tool(self, name, arguments):
        if name in self.results or name == "alerts_save_finding":
            self.calls.append((name, arguments))
            r = self.results.get(name, "saved")
            if isinstance(r, Exception):
                raise r
            error = isinstance(r, tuple)
            return NS(content=[NS(text=r[0] if error else r)], is_error=error)
        answer = await self(name, arguments)
        return NS(content=[NS(text=json.dumps(answer))], is_error=False)

    def model_calls(self):
        return [c for c in self.calls if c[0] in self.results]


ALERT = test_triage.ALERT
LOGS = dict(today=[("immich", "immich-server", "error", 200)], earlier=[("immich", "immich-server", "error", 10)])


def night(claude, gateway, spend=None):
    made = []

    def make():
        made.append(1)
        return claude
    with contextlib.redirect_stderr(io.StringIO()):
        report = asyncio.run(investigate.night(gateway, make, spend or investigate.Spend(now=lambda: NOW), now=NOW))
    return report, bool(made)


def api_error(cls, status):
    response = httpx2.Response(status, request=httpx2.Request("POST", "https://api.anthropic.com/v1/messages"))
    return cls("nope", response=response, body=None)


class Night(unittest.TestCase):
    def test_a_quiet_night_makes_no_api_call(self):
        report, made = night(Claude(), Gateway(today=[("blog", "nginx", "error", 30)], earlier=[("blog", "nginx", "error", 25)]))
        self.assertFalse(made)
        self.assertEqual((report["cases"], report["cost"]), ([], 0))

    def test_a_case_with_a_tool_call_then_an_answer(self):
        first = reply(NS(type="thinking", thinking="", signature="s"), tool_use(logql='{host="immich"} |= "error"'))
        claude = Claude(first, answer())
        gateway = Gateway(results={"grafana_query_loki_logs": "line 1\nline 2"}, **LOGS)
        report, _ = night(claude, gateway)
        [case] = report["cases"]
        self.assertEqual((case["status"], case["finding"], case["turns"], case["tool_calls"]), ("found", FINDING, 2, 1))
        self.assertEqual(gateway.model_calls(), [("grafana_query_loki_logs", {"logql": '{host="immich"} |= "error"'})])
        # The second request has the first reply exactly as it came, then the tool's result for that call
        sent = claude.requests[1]["messages"]
        self.assertEqual(sent[1], {"role": "assistant", "content": first.content})
        self.assertEqual(sent[2], {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1",
                                                                "content": "line 1\nline 2", "is_error": False}]})
        self.assertNotIn("saved", case)  # a log case has no alert to save it on

    def test_every_request_is_set_up_the_same_way(self):
        claude = Claude(reply(tool_use()), answer())
        night(claude, Gateway(results={"grafana_query_loki_logs": "x"}, **LOGS))
        for r in claude.requests:
            self.assertEqual((r["model"], r["max_tokens"], r["output_config"]["effort"]), ("claude-haiku-5-5", 16000, "medium"))
            self.assertEqual(r["output_config"]["format"]["schema"], investigate.ANSWER)
            self.assertEqual(r["system"][0]["cache_control"], {"type": "ephemeral"})
            self.assertEqual(r["cache_control"], {"type": "ephemeral"})
            self.assertNotIn("temperature", r)
            self.assertNotIn("thinking", r)  # adaptive, Haiku 5.5's default
        # Only read-only tools, sorted, and the same list on every request
        self.assertEqual([t["name"] for t in claude.requests[0]["tools"]], ["grafana_query_loki_logs", "proxmox_recent_tasks"])
        self.assertEqual(claude.requests[0]["tools"], claude.requests[1]["tools"])
        self.assertEqual(claude.requests[0]["system"], claude.requests[1]["system"])
        self.assertIn(" UTC, ", claude.requests[0]["messages"][0]["content"])

    def test_an_alert_finding_is_saved_on_the_alert_by_this_code(self):
        long = dict(FINDING, worth_attention=False, evidence="e" * 3000)
        gateway = Gateway(alerts=[ALERT])
        report, _ = night(Claude(answer(long)), gateway)
        [case] = report["cases"]
        self.assertTrue(case["saved"])
        [(name, saved)] = [c for c in gateway.calls if c[0] == "alerts_save_finding"]
        self.assertEqual(saved["alert_id"], 4)
        self.assertTrue(saved["cause"].startswith("Probably nothing to do. The disk"))
        self.assertEqual(len(saved["evidence"]), 2000)
        self.assertEqual(saved["confidence"], "medium")

    def test_a_finding_that_cant_be_saved_is_reported(self):
        gateway = Gateway(alerts=[ALERT], results={"alerts_save_finding": ("there's no alert 4",)})
        report, _ = night(Claude(answer()), gateway)
        self.assertNotIn("saved", report["cases"][0])
        self.assertTrue(any(p.startswith("The finding for alert:4 wasn't saved: alerts_save_finding: there's no alert 4")
                            for p in report["problems"]))

    def test_the_model_cant_call_save_finding_or_unknown_tools(self):
        claude = Claude(reply(tool_use("alerts_save_finding", alert_id=4), tool_use("rm_rf", id="t2")), answer())
        gateway = Gateway(**LOGS)
        night(claude, gateway)
        self.assertEqual(gateway.calls[-1][0], "grafana_query_prometheus")  # only triage's calls
        results = claude.requests[1]["messages"][2]["content"]
        self.assertEqual([r["is_error"] for r in results], [True, True])
        self.assertEqual([r["tool_use_id"] for r in results], ["t1", "t2"])

    def test_a_tool_error_or_failure_goes_back_to_the_model(self):
        claude = Claude(reply(tool_use(), tool_use("proxmox_recent_tasks", id="t2", hours=24)), answer())
        gateway = Gateway(results={"grafana_query_loki_logs": ("bad query",), "proxmox_recent_tasks": OSError()}, **LOGS)
        report, _ = night(claude, gateway)
        results = claude.requests[1]["messages"][2]["content"]
        self.assertEqual([(r["content"], r["is_error"]) for r in results],
                         [("bad query", True), ("The call failed: OSError", True)])
        self.assertEqual(report["cases"][0]["status"], "found")

    def test_a_long_result_is_cut_and_the_model_is_told(self):
        claude = Claude(reply(tool_use()), answer())
        night(claude, Gateway(results={"grafana_query_loki_logs": "x" * 25000}, **LOGS))
        text = claude.requests[1]["messages"][2]["content"][0]["content"]
        self.assertTrue(text.startswith("x" * 20000) and "Cut here: 5000 more characters" in text)

    def test_a_refusal_runs_no_tools(self):
        claude = Claude(reply(tool_use(), stop="refusal", details=NS(category="cyber")))
        gateway = Gateway(results={"grafana_query_loki_logs": "x"}, **LOGS)
        report, _ = night(claude, gateway)
        self.assertEqual((report["cases"][0]["status"], report["cases"][0]["note"]), ("refused", "the model declined (cyber)"))
        self.assertEqual(gateway.model_calls(), [])

    def test_a_reply_cut_off_at_max_tokens_runs_no_tools(self):
        gateway = Gateway(results={"grafana_query_loki_logs": "x"}, **LOGS)
        report, _ = night(Claude(reply(tool_use(), stop="max_tokens")), gateway)
        self.assertEqual(report["cases"][0]["status"], "stopped")
        self.assertEqual(gateway.model_calls(), [])

    def test_an_answer_in_the_wrong_shape(self):
        report, _ = night(Claude(answer({"cause": "?"})), Gateway(**LOGS))
        self.assertEqual(report["cases"][0]["note"], "the answer wasn't in the expected shape")

    def test_the_last_turn_runs_no_tools_and_asks_for_an_answer(self):
        claude = Claude(*[reply(tool_use(id=f"t{i}")) for i in range(10)])
        gateway = Gateway(results={"grafana_query_loki_logs": "x"}, **LOGS)
        report, _ = night(claude, gateway)
        self.assertEqual(len(claude.requests), 10)
        self.assertEqual(len(gateway.model_calls()), 8)
        last = claude.requests[9]["messages"][-1]["content"][0]
        self.assertTrue(last["is_error"] and last["content"].startswith("Not run: this is the last turn"))
        self.assertEqual((report["cases"][0]["status"], report["cases"][0]["turns"]), ("stopped", 10))

    def test_results_that_would_pass_the_prompt_limit_are_not_sent(self):
        claude = Claude(reply(tool_use(), use=usage(inp=2000, read=75000)), answer())
        night(claude, Gateway(results={"grafana_query_loki_logs": "y" * 19000}, **LOGS))
        sent = claude.requests[1]["messages"][2]["content"][0]
        self.assertTrue(sent["content"].startswith("Not run: the results would make this investigation too long"))

    def test_a_bad_request_skips_that_case_and_an_api_failure_stops_the_night(self):
        today = [("a", "x", "error", 300), ("b", "y", "error", 200), ("c", "z", "error", 100)]
        claude = Claude(api_error(anthropic.BadRequestError, 400), api_error(anthropic.AuthenticationError, 401))
        report, _ = night(claude, Gateway(today=today, earlier=[(h, s, k, 1) for h, s, k, _ in today]))
        self.assertEqual([c["status"] for c in report["cases"]], ["error", "error", "skipped"])
        self.assertEqual(report["cases"][2]["note"], "the API call failed: AuthenticationError")
        self.assertEqual(len(claude.requests), 2)


class Money(unittest.TestCase):
    def test_cost(self):
        # 1M of each: $0.10 in, $0.50 out, $0.125 written to the cache, $0.01 read from it
        self.assertAlmostEqual(investigate.cost(usage(10**6, 10**6, 10**6, 10**6)), 0.735)

    def test_the_spend_log_carries_over_and_stops_the_night_at_the_cap(self):
        day = datetime.datetime.fromtimestamp(NOW, datetime.UTC).strftime("%Y-%m-%d")
        yesterday = datetime.datetime.fromtimestamp(NOW - 86400, datetime.UTC).isoformat()
        log = [json.dumps({"time": yesterday, "cost": 5}) + "\n",  # ignored
               json.dumps({"time": f"{day}T01:00:00+00:00", "cost": 0.09}) + "\n", "not json\n"]
        spend = MemorySpend(log, now=lambda: NOW)
        self.assertEqual(spend.day, day)
        self.assertAlmostEqual(spend.left, 0.01)
        # One case's first request costs $0.02: it's sent, then the cap stops the case and the night
        today = [("a", "x", "error", 300), ("b", "y", "error", 200)]
        claude = Claude(reply(tool_use(), use=usage(inp=200_000, out=0)))
        report, _ = night(claude, Gateway(today=today, earlier=[(h, s, k, 1) for h, s, k, _ in today],
                                          results={"grafana_query_loki_logs": "x"}), spend)
        self.assertEqual([c["status"] for c in report["cases"]], ["skipped", "skipped"])
        self.assertEqual(len(claude.requests), 1)
        self.assertEqual((report["cost"], report["spent_today"]), (0.02, 0.11))
        last = json.loads(log[-1])
        self.assertEqual((last["case"], last["turn"], last["input"], last["cost"]), ("log:a/x/error", 1, 200000, 0.02))


class MemorySpend(investigate.Spend):
    """The spend log as a list of lines, since the tests run in a read-only container."""

    def __init__(self, lines, **kw):
        self.lines = lines
        super().__init__("memory", **kw)

    def read(self):
        return self.lines

    def write(self, line):
        self.lines.append(line)


class Pacing(unittest.TestCase):
    def test_calls_wait_once_a_minute_is_full(self):
        clock = [0.0]
        waits = []

        async def sleep(s):
            waits.append(s)
            clock[0] += s

        async def go():
            paced = investigate.Paced(Gateway(results={"x": "ok"}), per_minute=3, clock=lambda: clock[0], sleep=sleep)
            for _ in range(4):
                await paced.call_tool("x", {})
                clock[0] += 1
        asyncio.run(go())
        self.assertEqual(waits, [57.0])


if __name__ == "__main__":
    unittest.main()
