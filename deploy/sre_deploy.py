#!/usr/bin/env python3
"""Keeps the Docker Compose stack on this LXC the same as the main branch on GitHub.

A systemd timer runs it every 5 minutes. When main has a new commit, it:
  1. Checks the commit in a separate folder, so a mistake never reaches the running stack.
  2. Applies it, and reloads or restarts only the containers whose files changed.
  3. Checks that every container is healthy. If not, it goes back to the last good commit.

It sends an ntfy message, titled with this machine's name, when something changed or failed. A commit
that failed isn't tried again: merge a fix and it picks that up. It only applies STACK (below), which
deploy/install.sh sets for each LXC, so changes to this script itself have to be installed by hand.

A service can have an image built from the repo (`build:` in the compose file). It's built while the commit
is checked, so its tests run in the new image, and built again when applied, so the running image always
matches the running commit, also after a rollback.
"""
import fcntl
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

env = os.environ.get
LIVE = Path(env("DEPLOY_DIR", "/opt/sre-bot"))
CANDIDATE = Path(f"{LIVE}.candidate")
STATE = Path(env("DEPLOY_STATE", "/var/lib/sre-deploy")) / "state.json"
STACK = env("DEPLOY_STACK", "compose/grafana/docker-compose.yml")
HOST = env("DEPLOY_HOST") or socket.gethostname()
HEALTH_TIMEOUT = env("DEPLOY_HEALTH_TIMEOUT", "180")  # seconds for containers to become healthy
SETTLE = float(env("DEPLOY_SETTLE", "15"))  # then they must stay up this long without a restart
BY_HAND = ("deploy/", "proxmox/", "compose/adguard-exporter/")


class Failed(Exception):
    """The commit can't be used. The message is sent to ntfy, so it must not contain secrets."""


def run(why, *cmd):
    try:
        p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=900)
    except subprocess.TimeoutExpired:
        raise Failed(f"{why} (timed out)")
    if p.returncode:
        print(f"{why}:\n" + "\n".join((p.stdout + p.stderr).strip().splitlines()[-15:]), flush=True)
        raise Failed(why)
    return p.stdout.strip()


def git(why, *args, folder=LIVE):
    return run(why, "git", "-C", folder, *args)


def compose(why, *args, root=LIVE):
    return run(why, "docker", "compose", "-f", root / STACK, *args)


def notify(title, text, priority="default"):
    title = f"{title} on {HOST}"
    print(f"{title}: {text}", flush=True)
    if not env("NTFY_URL"):
        return
    request = urllib.request.Request(env("NTFY_URL"), data=text.encode(), headers={
        "Title": title, "Priority": priority, "Authorization": f"Bearer {env('NTFY_TOKEN', '')}"})
    try:
        urllib.request.urlopen(request, timeout=10).close()
    except OSError as e:
        print(f"couldn't send the notification: {e}", flush=True)


def services(root):
    """{service: {"image": ..., "mounts": {folder in the container: folder in the repo}, "volumes": [...]}}"""
    config = json.loads(compose("The compose file isn't valid", "config", "--format", "json", root=root))
    found = {}
    for name, service in config["services"].items():
        binds = [v for v in service.get("volumes", []) if v["type"] == "bind"]
        found[name] = {
            "image": service.get("image"),
            "volumes": [f"{v['source']}:{v['target']}:ro" for v in binds],
            "mounts": {v["target"]: os.path.relpath(v["source"], root) for v in binds if Path(v["source"]).is_relative_to(root)},
        }
    return found


def in_container(why, service, *cmd, options=()):
    """Run a check in a service's own image, with its own files, but no network and nothing writable."""
    volumes = [x for v in service["volumes"] for x in ("-v", v)]
    return run(why, "docker", "run", "--rm", "--network", "none", "--read-only", *volumes, *options, service["image"], *cmd)


def validate(root):
    stack = services(root)
    compose("A container image couldn't be downloaded", "pull", "--quiet", "--policy", "missing", "--ignore-buildable", root=root)
    compose("A container image couldn't be built", "build", "--quiet", root=root)
    if "prometheus" in stack:
        in_container("The Prometheus config isn't valid", stack["prometheus"],
                     "check", "config", "/etc/prometheus/prometheus.yml", options=("--entrypoint", "promtool"))
    if "gateway" in stack:  # agentgateway refuses unknown fields, so this catches typos too
        in_container("The gateway config isn't valid", stack["gateway"],
                     "-f", "/etc/agentgateway/config.yaml", "--validate-only")
    for name, service in stack.items():
        for inside, folder in service["mounts"].items():
            if folder.startswith(("exporters/", "services/", "mcp/")) and list((root / folder).glob("test_*.py")):
                in_container(f"The tests for {name} failed", service, "python", "-B", "-m", "unittest",
                             options=("--user", "65534:65534", "--workdir", inside))
    for file in (root / "grafana").rglob("*.json"):
        try:
            json.loads(file.read_text())
        except ValueError:
            raise Failed(f"{file.relative_to(root)} isn't valid JSON")


def affected(stack, changed):
    """Services that use a changed file."""
    return sorted(name for name, s in stack.items()
                  if any(Path(c).is_relative_to(folder) for c in changed for folder in s["mounts"].values()))


def reload_prometheus():
    asked = int(time.time())
    compose("Prometheus couldn't be told to reload", "kill", "-s", "HUP", "prometheus")
    for _ in range(60):
        page = compose("Prometheus didn't answer", "exec", "-T", "prometheus", "wget", "-qO-", "http://localhost:9090/metrics")
        values = dict(line.rsplit(" ", 1) for line in page.splitlines() if line.startswith("prometheus_config_last_reload"))
        if float(values["prometheus_config_last_reload_successful"]) == 0:
            break
        if float(values["prometheus_config_last_reload_success_timestamp_seconds"]) >= asked:
            return
        time.sleep(0.5)
    raise Failed("Prometheus refused the new config")


def apply(commit, changed):
    git("The files couldn't be updated", "checkout", "--quiet", "--force", "--detach", commit)
    up = ("up", "--detach", "--build", "--wait", "--wait-timeout", HEALTH_TIMEOUT, "--remove-orphans")
    compose("A container didn't start or isn't healthy", *up)
    names = affected(services(LIVE), changed)
    restart = [n for n in names if n != "prometheus"]
    if restart:
        compose("A container didn't restart", "restart", *restart)
        compose("A container isn't healthy after restarting", *up)
    if "prometheus" in names:
        reload_prometheus()

    def containers():
        ids = compose("The containers couldn't be listed", "ps", "--all", "--quiet").split()
        return {c["Name"].strip("/"): (c["Id"], c["RestartCount"], c["State"]["Running"])
                for c in json.loads(run("The containers couldn't be checked", "docker", "inspect", *ids))}

    before = containers()
    time.sleep(SETTLE)  # a container that crashes a few seconds after starting looks fine at first
    for name, now in containers().items():
        if not now[2] or now != before.get(name):
            raise Failed(f"{name} keeps stopping")
    return names


def save(state):
    STATE.parent.mkdir(parents=True, exist_ok=True)
    new = STATE.with_suffix(".new")
    new.write_text(json.dumps(state))
    new.replace(STATE)


def deploy(state):
    try:
        git("GitHub couldn't be reached", "fetch", "--quiet", "origin", "main")
    except Failed:
        state["fetch_failures"] = state.get("fetch_failures", 0) + 1
        if state["fetch_failures"] == 12:  # about an hour
            notify("Deploys paused", "GitHub hasn't been reachable for an hour. The running containers are unchanged.")
        return
    state["fetch_failures"] = 0
    good, new = state["good"], git("The new commit couldn't be read", "rev-parse", "origin/main")
    if new in (good, state.get("bad")):
        return
    label = git("The new commit couldn't be read", "log", "-1", "--format=%h %s", new)
    changed = git("The changes couldn't be listed", "diff", "--name-only", good, new).splitlines()

    try:
        if git("The history couldn't be read", "merge-base", good, new) != good:
            raise Failed("main's history was rewritten, so this needs a person to look at it")
        git("The old test folder couldn't be removed", "worktree", "prune")
        if CANDIDATE.exists():
            git("The old test folder couldn't be removed", "worktree", "remove", "--force", CANDIDATE)
        git("The test folder couldn't be created", "worktree", "add", "--quiet", "--detach", CANDIDATE, new)
        validate(CANDIDATE)
    except Failed as e:
        state["bad"] = new
        notify("Deploy rejected", f"{label}\n{e}. Nothing was changed.", "high")
        return

    try:
        names = apply(new, changed)
    except Exception as e:  # whatever went wrong, the next step is the same: go back
        state["bad"] = new
        why = e if isinstance(e, Failed) else f"Unexpected error ({type(e).__name__})"
        try:
            apply(good, changed)
        except Exception as e2:
            print(f"rollback failed: {e2!r}", flush=True)
            notify("Deploy AND rollback failed", f"{label}\n{why}. The containers on this LXC need a person to look at them.", "urgent")
        else:
            notify("Deploy rolled back", f"{label}\n{why}. The last good version is running again.", "high")
        return

    state["good"] = new
    state.pop("bad", None)
    notes = []
    if STACK in changed:
        notes.append("Compose file changed.")
    if names:
        notes.append(f"Reloaded: {', '.join(names)}.")
    if manual := sorted({p for p in BY_HAND for c in changed if c.startswith(p)}):
        notes.append(f"Install by hand: {', '.join(manual)}")
    if notes:
        notify("Deployed", "\n".join([label, *notes]), "low")
    else:
        print(f"{label}: nothing to do on this machine", flush=True)


def main():
    os.umask(0o022)  # containers run as other users and need to read the files
    STATE.parent.mkdir(parents=True, exist_ok=True)
    lock = open(STATE.parent / "lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("another deploy is still running", flush=True)
        return
    if not STATE.exists():
        sys.exit("Not set up yet: run deploy/install.sh")
    state = json.loads(STATE.read_text())
    try:
        deploy(state)
    finally:
        save(state)


if __name__ == "__main__":
    main()
