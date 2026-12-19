"""Two checks on Proxmox guests that the standard exporter doesn't do, as Prometheus metrics.

1. The last backup of every guest. Each node keeps the history of the backup jobs it ran, so this
   reads it from all the nodes and keeps the newest result per guest. It doesn't matter which node
   a guest is on now or where HA has moved it. It reports what the jobs said: it doesn't open the
   datastore or check the files in it.
2. Which storage each guest's disks are on, and whether the data is on one node only. After a
   failover, a guest can't use data that was only on its old node. That's fine for a cache folder
   that exists on every node, and a problem for anything else.

It uses the Proxmox API and only needs a read-only (PVEAuditor) token.
"""
import datetime
import json
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Network storage that every node can reach, even though Proxmox doesn't list it as "shared"
SHARED_TYPES = {"nfs", "cifs", "cephfs", "rbd", "iscsi", "iscsidirect", "pbs", "zfs"}
UNITS = {"B": 1, "KB": 2**10, "MB": 2**20, "GB": 2**30, "TB": 2**40}


def parse_log(lines, task_start):
    """Turn one backup job's log into (storage, [one result per guest])."""
    storage, results, current, first = None, [], None, None
    for line in lines:
        if storage is None and (m := re.search(r"--storage '?([\w.-]+)", line)):
            storage = m[1]
        elif m := re.match(r"INFO: Starting Backup of VM (\d+)", line):
            # Counts as failed until the log says it finished, so an interrupted job is a failure
            current = {"id": int(m[1]), "start": task_start, "ok": False, "seconds": 0, "bytes": 0}
            results.append(current)
        elif current is None:
            continue
        elif m := re.match(r"INFO: Backup started at (.+)", line):
            # Log times have no timezone, so measure from the job's own start time instead
            at = datetime.datetime.strptime(m[1].strip(), "%Y-%m-%d %H:%M:%S")
            first = first or at
            current["start"] = task_start + (at - first).total_seconds()
        elif m := re.match(r"INFO: archive file size: ([\d.]+)([KMGT]?B)", line):
            current["bytes"] = float(m[1]) * UNITS[m[2]]
        elif m := re.match(r"INFO: Finished Backup of VM (\d+) \((\d+):(\d+):(\d+)\)", line):
            if int(m[1]) == current["id"]:
                current["ok"] = True
                current["seconds"] = int(m[2]) * 3600 + int(m[3]) * 60 + int(m[4])
    return storage, results


def newest(results):
    """Newest run and newest good run for each guest."""
    last, good = {}, {}
    for r in sorted(results, key=lambda r: r["start"]):
        last[r["id"]] = r
        if r["ok"]:
            good[r["id"]] = r
    return last, good


def parse_disks(config, shared, shared_paths):
    """Turn a guest's config into [(disk, storage or folder, 1 if it's local)].

    A folder mounted from the node counts as local unless it's under one of shared_paths. Proxmox's
    own "shared=1" on a mount isn't used: it says the folder exists on every node, so the guest can
    move, but not that every node has the same data in it.
    """
    disks = []
    for key, value in sorted(config.items()):
        if re.fullmatch(r"(rootfs|(mp|unused|scsi|virtio|sata|ide|efidisk|tpmstate)\d+)", key):
            volume = str(value).split(",")[0]
            if volume.startswith("/"):
                disks.append((key, volume, int(not volume.startswith(shared_paths))))
            elif (m := re.match(r"([\w.-]+):", volume)) and "media=cdrom" not in str(value):
                disks.append((key, m[1], int(m[1] not in shared)))
    return disks


class Collector:
    def __init__(self, nodes, storage, shared_paths, token, ca_file):
        self.nodes, self.storage, self.shared_paths, self.token = nodes, storage, shared_paths, token
        self.tls = ssl.create_default_context(cafile=ca_file)
        self.order = list(nodes)  # which node to ask first
        self.jobs = {}  # finished jobs never change, so each log is read only once
        self.disks = {}
        self.node_ok = {}
        self.nodes_seen = set()  # nodes whose history has been read at least once

    def api(self, path):
        error = None
        for node in list(self.order):  # any node can answer for the whole cluster
            request = urllib.request.Request(
                f"https://{node}:8006/api2/json{path}",
                headers={"Authorization": f"PVEAPIToken={self.token}"},
            )
            try:
                with urllib.request.urlopen(request, context=self.tls, timeout=15) as reply:
                    return json.load(reply)["data"]
            except urllib.error.HTTPError:
                raise  # this node is fine, the request isn't, so asking another won't help
            except OSError as e:
                error = e
                self.order.remove(node)  # try this one last from now on
                self.order.append(node)
        raise error

    def collect(self):
        found = self.api("/cluster/resources?type=vm")
        guests = {g["vmid"]: g["name"] for g in found}
        shared = {s["storage"] for s in self.api("/storage") if s.get("shared") or s["type"] in SHARED_TYPES}
        unreachable = set()
        for g in found:
            if g["node"] in unreachable:
                continue
            try:
                config = self.api(f"/nodes/{g['node']}/{g['type']}/{g['vmid']}/config")
                self.disks[g["vmid"]] = parse_disks(config, shared, self.shared_paths)
            except OSError as e:
                print(f"disks of {g['vmid']}: {e}", flush=True)  # moving, or its node is down: keep the last answer
                unreachable.add(g["node"])
        for node in self.nodes:
            try:
                for task in self.api(f"/nodes/{node}/tasks?typefilter=vzdump&limit=200"):
                    if "endtime" not in task or task["upid"] in self.jobs:
                        continue  # still running, or already read
                    log = self.api(f"/nodes/{node}/tasks/{task['upid']}/log?limit=50000")
                    self.jobs[task["upid"]] = parse_log([x["t"] for x in log], task["starttime"])
                self.node_ok[node] = 1
                self.nodes_seen.add(node)
            except OSError as e:
                print(f"{node}: {e}", flush=True)  # keep what we already knew from this node
                self.node_ok[node] = 0
        return self.render(guests, int(time.time()))

    def render(self, guests, now):
        last, good = newest([r for s, rs in self.jobs.values() if s == self.storage for r in rs])
        rows = {
            "backup_last_success_timestamp_seconds": ("When the last good backup started. 0 means never.", lambda i: good[i]["start"] if i in good else 0),
            "backup_last_success_size_bytes": ("Compressed size of the last good backup.", lambda i: good[i]["bytes"] if i in good else None),
            "backup_last_success_duration_seconds": ("How long the last good backup took.", lambda i: good[i]["seconds"] if i in good else None),
            "backup_last_run_timestamp_seconds": ("When the last backup attempt started, good or bad.", lambda i: last[i]["start"] if i in last else None),
            "backup_last_run_success": ("1 if the last attempt worked, 0 if it failed.", lambda i: int(last[i]["ok"]) if i in last else None),
        }
        out = []
        if self.nodes_seen != set(self.nodes):
            rows = {}  # with part of the history missing, "never backed up" could be a false alarm
        for metric, (text, value) in rows.items():
            out += [f"# HELP {metric} {text}", f"# TYPE {metric} gauge"]
            for i, name in sorted(guests.items()):
                if (v := value(i)) is not None:
                    out.append(f'{metric}{{id="{i}",name="{name}",storage="{self.storage}"}} {v:.0f}')
        out += ["# HELP guest_disk_local 1 if the data on this disk is only on one node.", "# TYPE guest_disk_local gauge"]
        for i, name in sorted(guests.items()):
            for disk, storage, local in self.disks.get(i, []):
                out.append(f'guest_disk_local{{id="{i}",name="{name}",disk="{disk}",storage="{storage}"}} {local}')
        out += ["# HELP backup_node_read_success 1 if this node's backup history could be read.", "# TYPE backup_node_read_success gauge"]
        out += [f'backup_node_read_success{{node="{n}"}} {ok}' for n, ok in self.node_ok.items()]
        out += ["# HELP proxmox_checks_read_timestamp_seconds When Proxmox was last read.", "# TYPE proxmox_checks_read_timestamp_seconds gauge", f"proxmox_checks_read_timestamp_seconds {now}"]
        return "\n".join(out) + "\n"


def main():
    env = os.environ
    collector = Collector(
        env["PVE_NODES"].split(","), env["BACKUP_STORAGE"], tuple(env["SHARED_PATHS"].split(",")),
        f"{env['PVE_USER']}!{env['PVE_TOKEN_NAME']}={env['PVE_TOKEN_VALUE']}", env["PVE_CA_FILE"],
    )
    page = {"text": None}

    def refresh():
        while True:
            try:
                page["text"] = collector.collect()
            except Exception as e:  # the timestamp metric shows that the page has gone stale
                print(f"read failed: {e}", flush=True)
            time.sleep(300 if page["text"] else 15)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            ready = self.path == "/metrics" and page["text"]
            body = (page["text"] if ready else "not ready\n").encode()
            self.send_response(200 if ready else 503)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    threading.Thread(target=refresh, daemon=True).start()
    ThreadingHTTPServer(("", 9700), Handler).serve_forever()


if __name__ == "__main__":
    main()
