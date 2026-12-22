"""The proxmox MCP server: what's running on the Proxmox cluster, and what Proxmox did recently. Read-only.

It runs on the sre-bot LXC behind the gateway, which is the only caller: every request has to carry
SERVER_TOKEN, and only the gateway has it. It reads the Proxmox API with the token PVE_TOKEN_ID
(sre-bot@pve!mcp) and PVE_TOKEN_SECRET. That token has the PVEAuditor role: it can see everything and
change nothing, and Proxmox itself refuses any change. It asks the nodes in PVE_NODES in order and uses
the first that answers, so it still works when one is down, which is when it's most likely to be asked.
Their certificates are checked against the cluster's own CA (PVE_CA).

Tools:
  list_guests   every LXC and VM: node, status, HA state, CPU, memory, disk, uptime; and each node's state
  recent_tasks  Proxmox's jobs in the last `hours` (backups, migrations, starts, updates), newest first;
                failed ones come with the last lines of their log, which usually say why
"""
import datetime
import hmac
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Annotated, Literal

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import ToolAnnotations
from pydantic import Field
from starlette.responses import JSONResponse, PlainTextResponse

MAX_HOURS = 7 * 24
MAX_TASKS = 200  # newest first, so a busy week can't flood the model
LOG_LINES, MAX_LOGS = 10, 10  # the end of the log of up to 10 failed tasks
WHAT = {"vzdump": "backup", "vzstart": "start", "vzstop": "stop", "vzshutdown": "shutdown", "vzreboot": "reboot",
        "vzmigrate": "migrate", "vzcreate": "create", "vzdestroy": "destroy", "vzrestore": "restore",
        "qmstart": "start", "qmstop": "stop", "qmshutdown": "shutdown", "qmigrate": "migrate",
        "aptupdate": "package list update", "move_volume": "move disk", "imgdel": "delete backup",
        "srvreload": "service reload", "srvrestart": "service restart", "startall": "start all guests",
        "stopall": "stop all guests", "ha-manager": "HA change", "hamigrate": "HA migrate", "hastart": "HA start",
        "hastop": "HA stop"}


class Failed(ToolError):
    """Proxmox answered, but with an error: asking another node wouldn't help."""


class Proxmox:
    """The Proxmox API, through whichever node answers first."""

    def __init__(self, urls, token_id, secret, ca=None, timeout=10):
        self.urls, self.timeout = urls, timeout
        self.headers = {"Authorization": f"PVEAPIToken={token_id}={secret}"}
        self.context = ssl.create_default_context(cafile=ca) if ca else None

    def get(self, path):
        last = None
        for url in self.urls:
            request = urllib.request.Request(url + "/api2/json" + path, headers=self.headers)
            try:
                with urllib.request.urlopen(request, timeout=self.timeout, context=self.context) as response:
                    return json.load(response)["data"]
            except urllib.error.HTTPError as e:
                e.close()
                if e.code == 401:
                    print("Proxmox refused this server's token", flush=True)
                    raise ToolError("Proxmox refused this server's token. A person needs to fix the setup.")
                if e.code == 403:
                    raise ToolError(f"This server's token isn't allowed to read {path}.")
                raise Failed(f"Proxmox answered {path} with HTTP {e.code}")  # another node wouldn't do better
            except (OSError, ValueError, KeyError) as e:
                print(f"{url} didn't answer: {e}", flush=True)
                last = e
        raise ToolError(f"No Proxmox node answered ({last}).")


def when(ts):
    return None if ts is None else datetime.datetime.fromtimestamp(ts, datetime.UTC).isoformat(timespec="minutes")


def percent(used, total):
    return round(100 * used / total, 1) if used is not None and total else None


def gb(n):
    return None if n is None else round(n / 2**30, 2)


def guest_info(g):
    return {
        "vmid": g["vmid"], "name": g.get("name"), "type": g.get("type"), "node": g.get("node"),
        "status": g.get("status"), "ha_state": g.get("hastate"),
        "cpu_percent": None if g.get("cpu") is None else round(100 * g["cpu"], 1),  # of its own cores
        "cores": g.get("maxcpu"),
        "memory_gb": gb(g.get("mem")), "memory_max_gb": gb(g.get("maxmem")),
        "memory_percent": percent(g.get("mem"), g.get("maxmem")),
        "disk_gb": gb(g.get("disk")), "disk_max_gb": gb(g.get("maxdisk")),
        "disk_percent": percent(g.get("disk"), g.get("maxdisk")),
        "uptime_hours": None if not g.get("uptime") else round(g["uptime"] / 3600, 1),
        "tags": [t for t in (g.get("tags") or "").split(";") if t],
    }


def node_info(n):
    return {"node": n["node"], "status": n.get("status"),
            "cpu_percent": None if n.get("cpu") is None else round(100 * n["cpu"], 1),
            "memory_percent": percent(n.get("mem"), n.get("maxmem")),
            "uptime_hours": None if not n.get("uptime") else round(n["uptime"] / 3600, 1)}


def task_info(t):
    status = t.get("status") or ("running" if not t.get("endtime") else None)
    return {
        "node": t.get("node"), "type": t.get("type"), "what": WHAT.get(t.get("type"), t.get("type")),
        "guest": t.get("id") or None, "user": t.get("user"),
        "started": when(t.get("starttime")), "ended": when(t.get("endtime")),
        "seconds": t["endtime"] - t["starttime"] if t.get("endtime") and t.get("starttime") else None,
        "status": status, "failed": status not in ("OK", "running"), "upid": t.get("upid"),
    }


def build(pve, clock=time.time):
    server = MCPServer(
        "proxmox",
        instructions="The homelab's Proxmox cluster, read-only: its guests (LXCs) and nodes, and the jobs Proxmox "
                     "ran, such as backups, migrations and starts. Times are UTC.",
    )
    read_only = ToolAnnotations(read_only_hint=True, open_world_hint=False)

    @server.tool(annotations=read_only)
    def list_guests(
        node: Annotated[str | None, Field(max_length=64, description="Only guests on this node, like node1.")] = None,
        status: Annotated[Literal["running", "stopped"] | None, Field(description="Only guests in this state.")] = None,
    ) -> dict:
        """List every LXC and VM with its node, status, HA state, CPU, memory, disk and uptime, and each node's state.

        cpu_percent is of the guest's own cores. Templates are left out.
        """
        guests = [guest_info(g) for g in pve.get("/cluster/resources?type=vm") if not g.get("template")]
        guests = sorted((g for g in guests if (node is None or g["node"] == node) and (status is None or g["status"] == status)),
                        key=lambda g: g["vmid"])
        nodes = sorted((node_info(n) for n in pve.get("/nodes")), key=lambda n: n["node"])
        print(f"list_guests node={node} status={status}: {len(guests)} guests", flush=True)
        return {"nodes": nodes, "guests": guests}


    @server.tool(annotations=read_only)
    def recent_tasks(
        hours: Annotated[int, Field(ge=1, le=MAX_HOURS, description="How far back to look.")] = 24,
        failed_only: Annotated[bool, Field(description="Only tasks that failed.")] = False,
    ) -> dict:
        """List the jobs Proxmox ran in the last `hours` on every node, newest first: backups, migrations,
        starts and stops, updates. Failed ones include the last lines of their log.

        `guest` is the vmid the task was about, if any. A node that didn't answer is listed in `unreachable`.
        """
        since = int(clock() - hours * 3600)
        found, unreachable = [], []
        for name in sorted(n["node"] for n in pve.get("/nodes")):
            query = urllib.parse.urlencode({"since": since, "limit": 500, **({"errors": 1} if failed_only else {})})
            try:
                found += [task_info({**t, "node": t.get("node", name)}) for t in pve.get(f"/nodes/{name}/tasks?{query}")]
            except Failed:  # Proxmox couldn't reach that node
                unreachable.append(name)
        found = sorted((t for t in found if not failed_only or t["failed"]), key=lambda t: t["started"] or "", reverse=True)
        found = found[:MAX_TASKS]
        for t in [t for t in found if t["failed"]][:MAX_LOGS]:
            try:
                lines = pve.get(f"/nodes/{t['node']}/tasks/{urllib.parse.quote(t['upid'], safe='')}/log?limit=1000")
                t["log_end"] = [line.get("t", "") for line in lines][-LOG_LINES:]
            except Failed:
                t["log_end"] = None
        for t in found:
            del t["upid"]
        print(f"recent_tasks hours={hours} failed_only={failed_only}: {len(found)} tasks, "
              f"{sum(t['failed'] for t in found)} failed", flush=True)
        return {"tasks": found, "unreachable": unreachable}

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
    names = ("PVE_NODES", "PVE_TOKEN_ID", "PVE_TOKEN_SECRET", "SERVER_TOKEN")
    if missing := [n for n in names if not env.get(n)]:
        raise SystemExit(f"Set {', '.join(missing)}")
    if env["SERVER_TOKEN"] == env["PVE_TOKEN_SECRET"]:
        raise SystemExit("SERVER_TOKEN has to differ from the Proxmox token")
    urls = [n.strip() if "://" in n else f"https://{n.strip()}:8006" for n in env["PVE_NODES"].split(",") if n.strip()]
    pve = Proxmox(urls, env["PVE_TOKEN_ID"], env["PVE_TOKEN_SECRET"], env.get("PVE_CA"))
    hosts = [h.strip() for h in env.get("ALLOWED_HOSTS", "mcp-proxmox,mcp-proxmox:8000").split(",") if h.strip()]
    app = build(pve).streamable_http_app(
        stateless_http=True, json_response=True,  # nothing to keep between requests, so a restart loses nothing
        transport_security=TransportSecuritySettings(allowed_hosts=hosts),
    )
    return require_token(app, env["SERVER_TOKEN"])


def main():
    import uvicorn
    app = app_from(os.environ)
    print(f"proxmox MCP server on 8000, asking {os.environ['PVE_NODES']}", flush=True)
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="warning")


if __name__ == "__main__":
    sys.exit(main())
