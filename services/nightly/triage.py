"""Step 1 of the nightly run: plain code that finds what's new or unusual, so the AI only looks when there's a reason.

It asks the gateway, with the sre-bot key, like any other client, so its calls are limited and logged the same way:
  - log problem lines per machine, program and kind over the last 24 hours, against the days before
  - alerts from the last 24 hours that nobody has looked into yet (no finding, not marked handled)
  - Proxmox tasks that failed in the last 24 hours
It returns a short list of cases, each saying in plain words why it's there. An empty list means the night stops
here, with no AI call and no cost.

A log case is one of:
  new         at least MIN_LINES problem lines today, and none on any earlier day
  increasing  at least MIN_LINES today and at least FACTOR times the usual daily count
Neither is judged until there are MIN_HISTORY_DAYS earlier days to compare with, so the first days after the
logs started (or after a program first appears) don't flag everything.

Run it by hand:  python triage.py   (prints the cases as JSON; needs GATEWAY_KEY, and GATEWAY_URL if not the default)
"""
import asyncio
import json
import os
import re
import sys
import time

MIN_LINES = 20  # problem lines in a day before a log case is worth anyone's time
FACTOR = 3  # "increasing" means at least this many times the usual day
MIN_HISTORY_DAYS = 3  # earlier days needed before anything is called new or increasing
BASELINE_DAYS = 7
MAX_CASES = 10  # the most the AI step gets in one night, so a bad night can't run up the bill
DAY = 86400
# Programs whose problem lines are never a case: the throwaway containers used to test a change before it's
# merged (stg-*, gf-check). They're gone afterwards, and their errors are part of the test.
IGNORE = [re.compile(p) for p in (r"^stg-", r"^gf-check$")]

PROBLEMS = "sum by (host, exported_service, kind) (increase(log_receiver_problem_lines_total[24h]))"
GROUP = ("host", "exported_service", "kind")


class Unavailable(Exception):
    """A tool call failed. The message is short and safe to show in the summary."""


async def call_gateway(client, name, arguments):
    """Call one tool through an MCP client and return its result as data."""
    result = await client.call_tool(name, arguments)
    text = "".join(getattr(c, "text", "") for c in result.content)
    if result.is_error:
        raise Unavailable(f"{name}: {text[:200]}")
    try:
        return json.loads(text)
    except ValueError:
        raise Unavailable(f"{name} didn't answer with JSON")


def series(data):
    """{(host, service, kind): [(time, value), ...]} from a Prometheus answer, instant or range."""
    out = {}
    for s in data.get("data") or []:
        key = tuple(s["metric"].get(k, "") for k in GROUP)
        points = s.get("values") or ([s["value"]] if s.get("value") else [])
        out[key] = [(float(t), float(v)) for t, v in points]
    return out


def log_cases(today, earlier, now):
    """Cases from today's problem lines against the earlier days, and how many earlier days there were."""
    history = max((len(p) for p in earlier.values()), default=0)
    if history < MIN_HISTORY_DAYS:
        return [], history
    cases = []
    for key, points in today.items():
        host, service, kind = key
        count = round(points[-1][1]) if points else 0
        if count < MIN_LINES or any(p.search(service) for p in IGNORE):
            continue
        days = [v for t, v in earlier.get(key, []) if t <= now - DAY]
        usual = sum(days) / len(days) if days else 0
        if not days or max(days) < 1:
            why = "new"
            text = f"{count} {kind} lines from {service} on {host} in the last 24 hours, and none on the {history} days before"
        elif count >= FACTOR * usual and count - usual >= MIN_LINES:
            why = "increasing"
            text = f"{count} {kind} lines from {service} on {host} in the last 24 hours, against about {usual:.0f} on a usual day"
        else:
            continue
        cases.append({"kind": why, "id": f"log:{host}/{service}/{kind}", "summary": text,
                      "details": {"host": host, "service": service, "problem": kind, "last_24h": count,
                                  "usual_day": round(usual, 1), "days_compared": len(days)}})
    return sorted(cases, key=lambda c: -c["details"]["last_24h"]), history


def alert_cases(alerts):
    return [{"kind": "alert", "id": f"alert:{a['id']}",
             "summary": f"{a['severity']} alert with no finding yet: {a['summary']}",
             "details": {k: a.get(k) for k in ("id", "name", "severity", "host", "started", "cleared", "active")}}
            for a in alerts if not a.get("finding") and not a.get("handled")]


def task_cases(tasks):
    return [{"kind": "failed-task", "id": f"task:{t['node']}/{t['started']}/{t['type']}",
             "summary": f"Proxmox {t['what']} failed on {t['node']}" + (f" for guest {t['guest']}" if t.get("guest") else "")
                        + f": {t['status']}",
             "details": t}
            for t in tasks if t.get("failed")]


async def triage(call, now=None):
    """Everything new or unusual, most important first. `call(name, arguments)` calls one gateway tool."""
    now = now or time.time()
    found, problems, history = [], [], None

    async def ask(name, arguments):
        try:
            return await call(name, arguments)
        except Unavailable as e:
            problems.append(str(e))
        except Exception as e:  # the gateway or a server is down: say so, and still report what the others found
            problems.append(f"{name}: {type(e).__name__}")
        return None

    if (alerts := await ask("alerts_list_alerts", {"hours": 24})) is not None:
        found += alert_cases(alerts.get("alerts", []))
    if (tasks := await ask("proxmox_recent_tasks", {"hours": 24, "failed_only": True})) is not None:
        found += task_cases(tasks.get("tasks", []))
        if tasks.get("unreachable"):
            problems.append(f"Proxmox didn't list tasks for {', '.join(tasks['unreachable'])}")
    today = await ask("grafana_query_prometheus", {"datasourceUid": "prometheus", "queryType": "instant",
                                                   "expr": PROBLEMS, "startTime": "now"})
    earlier = await ask("grafana_query_prometheus", {"datasourceUid": "prometheus", "queryType": "range", "expr": PROBLEMS,
                                                     "startTime": f"now-{BASELINE_DAYS + 1}d", "endTime": "now-1d",
                                                     "stepSeconds": DAY})
    if today is not None and earlier is not None:
        logs, history = log_cases(series(today), series(earlier), now)
        found += logs
        if history < MIN_HISTORY_DAYS:
            problems.append(f"Only {history} earlier days of log counts, so nothing is called new or increasing "
                            f"until there are {MIN_HISTORY_DAYS}")
    return {"cases": found[:MAX_CASES], "left_out": max(len(found) - MAX_CASES, 0),
            "history_days": history, "problems": problems}


async def from_gateway(url, key):
    import httpx2
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client

    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {key}"}, timeout=httpx2.Timeout(30, read=120))
    async with http, Client(streamable_http_client(url, http_client=http)) as client:
        return await triage(lambda name, arguments: call_gateway(client, name, arguments))


def main():
    if not os.environ.get("GATEWAY_KEY"):
        raise SystemExit("Set GATEWAY_KEY, the gateway's sre-bot key")
    result = asyncio.run(from_gateway(os.environ.get("GATEWAY_URL", "http://gateway:3000/mcp"), os.environ["GATEWAY_KEY"]))
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    sys.exit(main())
