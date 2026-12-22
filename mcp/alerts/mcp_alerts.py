"""The alerts MCP server: how a model reads the alert log, marks an alert handled, or attaches a finding.

It runs on the sre-bot LXC behind the gateway, which is the only caller: every request has to carry
SERVER_TOKEN, and the gateway is the only thing that has it. It reaches the alert log on the grafana LXC
(ALERT_LOG_URL) with two of the alert log's tokens:
  ALERT_LOG_READ_TOKEN    for list_alerts
  ALERT_LOG_UPDATE_TOKEN  for clear_alert and save_finding
Neither can add or delete alerts, so the worst a confused model can do is hide an alert from one morning's
summary or attach a wrong finding. Each change is printed, so it shows in Loki with what the model wrote.

Tools:
  list_alerts   alerts active at any time in the last `hours`, with any note or finding already on them
  clear_alert   mark an alert handled, with a note saying why; it's left out of the next summary
  save_finding  attach a likely cause, the evidence, a fix and a confidence (low, medium or high)
"""
import datetime
import hmac
import json
import os
import sys
import urllib.error
import urllib.request
from typing import Annotated, Literal

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import ToolAnnotations
from pydantic import Field
from starlette.responses import JSONResponse, PlainTextResponse

NOTE_LIMIT, FINDING_LIMIT = 500, 2000  # the alert log's limits, so the model sees them in the schema
MAX_HOURS = 90 * 24  # the alert log keeps 90 days

AlertId = Annotated[int, Field(ge=1, description="The alert's id, from list_alerts.")]
Finding = Annotated[str, Field(min_length=1, max_length=FINDING_LIMIT)]


class AlertLog:
    """The alert log's HTTP API. Its error messages are short and plain, so they're passed to the model."""

    def __init__(self, url, read_token, update_token, timeout=10):
        self.url, self.read_token, self.update_token, self.timeout = url.rstrip("/"), read_token, update_token, timeout

    def call(self, path, token, body=None):
        request = urllib.request.Request(self.url + path, headers={"Authorization": f"Bearer {token}"},
                                         data=None if body is None else json.dumps(body).encode())
        if body is not None:
            request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.load(response)
        except urllib.error.HTTPError as e:
            with e:
                data = e.read()
            if e.code == 401:
                print(f"the alert log refused this server's token for {path}", flush=True)
                raise ToolError("The alert log refused this server's token. A person needs to fix the setup.")
            try:
                message = json.loads(data)
            except ValueError:
                message = None
            message = message.get("error") if isinstance(message, dict) else None
            raise ToolError(f"The alert log said: {message or f'HTTP {e.code}'}")
        except (OSError, ValueError) as e:
            print(f"couldn't reach the alert log: {e}", flush=True)
            raise ToolError("The alert log couldn't be reached. Try again later.")


def when(ts):
    return None if ts is None else datetime.datetime.fromtimestamp(ts, datetime.UTC).isoformat(timespec="minutes")


def brief(row):
    """One alert as the model sees it: what it is, when, and what's been done about it. Times are UTC."""
    labels = row.get("labels") or {}
    return {
        "id": row["id"],
        "name": row.get("name"),
        "severity": row.get("severity"),
        "area": row.get("area"),
        "host": labels.get("host") or labels.get("instance"),
        "summary": row.get("summary"),
        "description": row.get("description"),
        "started": when(row.get("started")),
        "last_seen": when(row.get("last_seen")),
        "cleared": when(row.get("cleared")),
        "active": row.get("active"),
        "handled": when(row.get("handled")),
        "handled_note": row.get("handled_note"),
        "finding": row.get("finding"),
    }


def build(log):
    server = MCPServer(
        "alerts",
        instructions="The homelab's alert log: every alert from Grafana, critical and warning, kept 90 days. "
                     "Read alerts with list_alerts. Mark one handled with clear_alert only when it needs no "
                     "more attention. Attach what you worked out with save_finding.",
    )

    @server.tool(annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False))
    def list_alerts(
        hours: Annotated[int, Field(ge=1, le=MAX_HOURS, description="How far back to look.")] = 24,
        active_only: Annotated[bool, Field(description="Only alerts that are still active.")] = False,
    ) -> dict:
        """List alerts that were active at any time in the last `hours`, oldest first.

        Each has its id, name, severity, host, summary, when it started, last fired and cleared (UTC), whether
        it's still active, and any handled note or finding already on it.
        """
        rows = [brief(r) for r in log.call(f"/alerts?hours={hours}", log.read_token)["alerts"]]
        if active_only:
            rows = [r for r in rows if r["active"]]
        print(f"list_alerts hours={hours} active_only={active_only}: {len(rows)} alerts", flush=True)
        return {"alerts": rows}

    @server.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False,
                                             idempotent_hint=True, open_world_hint=False))
    def clear_alert(
        alert_id: AlertId,
        note: Annotated[str, Field(min_length=1, max_length=NOTE_LIMIT,
                                   description="Why it needs no more attention, for the person reading later.")],
    ) -> str:
        """Mark an alert handled. It's left out of the next morning summary; if it fires again it shows up again.

        Use it only when the alert needs no more attention: it's explained and harmless, or already fixed.
        """
        log.call(f"/alerts/{alert_id}/handled", log.update_token, {"note": note})
        print(f"clear_alert {alert_id}: {json.dumps(note)}", flush=True)
        return f"Alert {alert_id} is marked handled."

    @server.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True,
                                             idempotent_hint=True, open_world_hint=False))
    def save_finding(
        alert_id: AlertId,
        cause: Annotated[Finding, Field(description="The likely cause, in a sentence or two.")],
        evidence: Annotated[Finding, Field(description="What points to it: the metrics, log lines or times you saw.")],
        fix: Annotated[Finding, Field(description="What a person should do about it.")],
        confidence: Literal["low", "medium", "high"],
    ) -> str:
        """Attach a likely cause, the evidence, a fix and how confident you are to an alert.

        It replaces any finding already on that alert. It doesn't change the alert itself.
        """
        finding = {"cause": cause, "evidence": evidence, "fix": fix, "confidence": confidence}
        log.call(f"/alerts/{alert_id}/finding", log.update_token, finding)
        print(f"save_finding {alert_id}: {json.dumps(finding)}", flush=True)
        return f"The finding is saved on alert {alert_id}."

    @server.custom_route("/health", methods=["GET"])
    async def health(request):
        return JSONResponse({"ok": True})

    return server


def require_token(app, token):
    """Let a request through only with `Authorization: Bearer <token>`. /health stays open, for Docker."""
    expected = f"Bearer {token}".encode()

    async def guarded(scope, receive, send):
        if scope["type"] == "http" and scope["path"] != "/health":
            sent = dict(scope["headers"]).get(b"authorization", b"")
            if not hmac.compare_digest(sent, expected):
                client = (scope.get("client") or ("?",))[0]
                print(f"refused {scope['method']} {scope['path']} from {client}: wrong or missing token", flush=True)
                return await PlainTextResponse("wrong or missing token\n", 401)(scope, receive, send)
        await app(scope, receive, send)

    return guarded


def app_from(env):
    names = ("ALERT_LOG_URL", "ALERT_LOG_READ_TOKEN", "ALERT_LOG_UPDATE_TOKEN", "SERVER_TOKEN")
    if missing := [n for n in names if not env.get(n)]:
        raise SystemExit(f"Set {', '.join(missing)}")
    tokens = [env[n] for n in names[1:]]
    if len(set(tokens)) < len(tokens):
        raise SystemExit("The three tokens have to differ")
    log = AlertLog(env["ALERT_LOG_URL"], env["ALERT_LOG_READ_TOKEN"], env["ALERT_LOG_UPDATE_TOKEN"])
    hosts = [h.strip() for h in env.get("ALLOWED_HOSTS", "mcp-alerts,mcp-alerts:8000").split(",") if h.strip()]
    app = build(log).streamable_http_app(
        stateless_http=True, json_response=True,  # nothing to keep between requests, so a restart loses nothing
        transport_security=TransportSecuritySettings(allowed_hosts=hosts),
    )
    return require_token(app, env["SERVER_TOKEN"])


def main():
    import uvicorn
    app = app_from(os.environ)
    print(f"alerts MCP server on 8000, using the alert log at {os.environ['ALERT_LOG_URL']}", flush=True)
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="warning")


if __name__ == "__main__":
    sys.exit(main())
