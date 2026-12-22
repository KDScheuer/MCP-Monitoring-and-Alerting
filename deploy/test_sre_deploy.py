"""Tests the deploy script against small real stacks and a local stand-in for GitHub and ntfy.

Needs Docker and git. It doesn't touch the real stack. Run with: python3 -m unittest discover deploy
"""
import fcntl
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

SCRIPT = Path(__file__).with_name("sre_deploy.py")
COMPOSE = """
name: {project}
services:
  prometheus:
    image: prom/prometheus:v3.17.0
    volumes: ["../../prometheus:/etc/prometheus:ro"]
    healthcheck: {{test: [CMD, wget, -qO-, "http://localhost:9090/-/ready"], interval: 1s, retries: 20}}
  web:
    image: python:3.14.11-alpine
    command: [python, -B, /app/app.py]
    init: true
    restart: unless-stopped
    volumes: ["../../exporters/web:/app:ro"]
    healthcheck: {{test: [CMD, wget, -qO-, "http://127.0.0.1:8000/"], interval: 1s, retries: 4}}
"""
APP = "from http.server import *\nHTTPServer(('', 8000), SimpleHTTPRequestHandler).serve_forever()\n"
GATEWAY = """  gateway:
    image: cr.agentgateway.dev/agentgateway:v1.8.1
    command: [-f, /etc/agentgateway/config.yaml]
    volumes: ["../../mcp/gateway:/etc/agentgateway:ro"]
"""
GATEWAY_CONFIG = 'config: {adminAddr: "off"}\ngateways: {default: {port: 3000}}\nmcp: {targets: []}\n'
BUILT = """  built:
    build: ../../mcp/built
    image: {project}-built
    command: [python, -B, /app/app.py]
    volumes: ["../../mcp/built:/app:ro"]
    healthcheck: {{test: [CMD, wget, -qO-, "http://127.0.0.1:8000/"], interval: 1s, retries: 4}}
"""
DOCKERFILE = "FROM python:3.14.11-alpine\nRUN echo {version} > /version\n"
# Passes only in the image built from the matching Dockerfile, so it shows the tests ran in the new image
BUILT_TEST = ("import unittest\nclass T(unittest.TestCase):\n"
              "    def test(self): self.assertEqual(open('/version').read(), '{version}\\n')\n")
PROMETHEUS = "scrape_configs:\n  - job_name: x\n    file_sd_configs: [{files: [/etc/prometheus/targets/*.yml]}]\n"


def sh(*cmd, cwd=None):
    return subprocess.run([str(c) for c in cmd], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


class StackTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="deploy-test-"))
        self.tmp.chmod(0o755)
        self.addCleanup(shutil.rmtree, self.tmp)
        self.project = f"deploytest-{uuid.uuid4().hex[:8]}"
        self.messages = messages = []

        class Ntfy(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                messages.append((self.headers["Title"], self.headers["Priority"], body))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        ntfy = HTTPServer(("127.0.0.1", 0), Ntfy)
        threading.Thread(target=ntfy.serve_forever, daemon=True).start()
        self.addCleanup(ntfy.server_close)
        self.addCleanup(ntfy.shutdown)

        self.github, self.work, self.live, self.state = (self.tmp / x for x in ("github", "work", "live", "state"))
        sh("git", "init", "-q", "--bare", "-b", "main", self.github)
        sh("git", "clone", "-q", self.github, self.work)
        sh("git", "-C", self.work, "config", "user.email", "test")
        sh("git", "-C", self.work, "config", "user.name", "Test")
        self.files = {
            "compose/grafana/docker-compose.yml": COMPOSE.format(project=self.project),
            "prometheus/prometheus.yml": PROMETHEUS, "prometheus/targets/a.yml": '- targets: ["a:1"]\n',
            "exporters/web/app.py": APP, "exporters/web/test_app.py": "import unittest\nclass T(unittest.TestCase):\n    def test(self): pass\n",
            "grafana/dashboards/a.json": "{}", "README.txt": "hello",
        }
        self.good = self.merge("Start", self.files)
        sh("git", "clone", "-q", self.github, self.live)
        self.state.mkdir()
        (self.state / "state.json").write_text(json.dumps({"good": self.good}))
        self.env = {**os.environ, "DEPLOY_DIR": str(self.live), "DEPLOY_STATE": str(self.state), "DEPLOY_HEALTH_TIMEOUT": "40",
                    "DEPLOY_SETTLE": "3", "NTFY_URL": f"http://127.0.0.1:{ntfy.server_port}/", "NTFY_TOKEN": "x",
                    "DEPLOY_HOST": "testbox"}
        self.addCleanup(lambda: sh("docker", "compose", "-p", self.project, "down", "--volumes", "--timeout", "1"))
        sh("docker", "compose", "-f", self.live / "compose/grafana/docker-compose.yml", "up", "-d", "--wait")

    def merge(self, message, files, *push):
        for name, text in files.items():
            path = self.work / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        sh("git", "-C", self.work, "add", "-A")
        sh("git", "-C", self.work, "commit", "-qm", message)
        sh("git", "-C", self.work, "push", "-q", *push, "origin", "HEAD:main")
        return sh("git", "-C", self.work, "rev-parse", "HEAD")

    def deploy(self):
        self.messages.clear()
        p = subprocess.run([sys.executable, "-B", SCRIPT], env=self.env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def title(self):
        for m in self.messages:
            self.assertTrue(m[0].endswith(" on testbox"), m[0])  # every message says which machine
        return [m[0].removesuffix(" on testbox") for m in self.messages]

    def containers(self):
        ids = sh("docker", "compose", "-p", self.project, "ps", "-aq").split()
        return {c["Config"]["Labels"]["com.docker.compose.service"]: (c["Id"], c["State"]["StartedAt"], c["State"].get("Health", {}).get("Status"))
                for c in json.loads(sh("docker", "inspect", *ids))}

    def running_commit(self):
        return sh("git", "-C", self.live, "rev-parse", "HEAD")

    def targets(self):
        return sh("docker", "compose", "-p", self.project, "exec", "-T", "prometheus", "wget", "-qO-", "http://localhost:9090/api/v1/targets")


class GoodChanges(StackTest):
    def test_only_what_changed_is_touched(self):
        start = self.containers()
        self.deploy()
        self.assertEqual((self.messages, self.containers()), ([], start))  # nothing new

        self.merge("Docs", {"README.txt": "changed"})
        self.deploy()
        self.assertEqual((self.messages, self.containers()), ([], start))  # nothing for this machine

        self.merge("Add a target", {"prometheus/targets/b.yml": '- targets: ["newtarget:1"]\n'})
        self.deploy()
        self.assertEqual(self.title(), ["Deployed"])
        self.assertIn("Reloaded: prometheus", self.messages[0][2])
        self.assertEqual(self.containers(), start)  # reloaded, not restarted
        self.assertIn("newtarget:1", self.targets())

        self.merge("Change the app", {"exporters/web/app.py": "# new\n" + APP})
        self.deploy()
        now = self.containers()
        self.assertEqual(now["prometheus"], start["prometheus"])
        self.assertNotEqual(now["web"][1], start["web"][1])
        self.assertEqual(now["web"][2], "healthy")

        last = self.merge("Change a setting", {"compose/grafana/docker-compose.yml": self.files["compose/grafana/docker-compose.yml"].replace("init: true", "init: false")})
        self.deploy()
        self.assertEqual(self.title(), ["Deployed"])
        self.assertEqual(self.containers()["prometheus"], start["prometheus"])
        self.assertNotEqual(self.containers()["web"][0], now["web"][0])
        self.assertEqual(self.running_commit(), last)


class BadChanges(StackTest):
    def test_mistakes_never_reach_the_running_stack(self):
        start = self.containers()
        mistakes = {
            "The Prometheus config isn't valid": {"prometheus/prometheus.yml": "scrape_configs: [{job_nam: x}]\n"},
            "The compose file isn't valid": {"compose/grafana/docker-compose.yml": "services: [\n"},
            "The tests for web failed": {"exporters/web/test_app.py": "import unittest\nclass T(unittest.TestCase):\n    def test(self): self.fail()\n"},
            "grafana/dashboards/a.json isn't valid JSON": {"grafana/dashboards/a.json": "{"},
        }
        for reason, files in mistakes.items():
            with self.subTest(reason):
                self.merge("Mistake", files)
                self.deploy()
                self.assertEqual(self.title(), ["Deploy rejected"])
                self.assertIn(reason, self.messages[0][2])
                self.assertEqual((self.running_commit(), self.containers()), (self.good, start))
                self.deploy()
                self.assertEqual(self.messages, [])  # tells you once
                self.merge("Undo", {name: self.files[name] for name in files})
        fixed = self.merge("Fix", {"prometheus/targets/b.yml": '- targets: ["fixed:1"]\n'})
        self.deploy()
        self.assertEqual((self.title(), self.running_commit()), (["Deployed"], fixed))

        sh("git", "-C", self.work, "reset", "-q", "--hard", self.good)
        self.merge("Rewritten", {"README.txt": "other"}, "--force")
        self.deploy()
        self.assertEqual((self.title(), self.running_commit()), (["Deploy rejected"], fixed))


class Gateway(StackTest):
    def test_gateway_config_is_checked_before_it_goes_live(self):
        start = self.containers()
        stack = "compose/grafana/docker-compose.yml"
        self.merge("Add a gateway with a typo", {stack: self.files[stack] + GATEWAY,
                                                 "mcp/gateway/config.yaml": GATEWAY_CONFIG.replace("port", "prot")})
        self.deploy()
        self.assertEqual(self.title(), ["Deploy rejected"])
        self.assertIn("The gateway config isn't valid", self.messages[0][2])
        self.assertEqual((self.running_commit(), self.containers()), (self.good, start))

        fixed = self.merge("Fix the typo", {"mcp/gateway/config.yaml": GATEWAY_CONFIG})
        self.deploy()
        self.assertEqual((self.title(), self.running_commit()), (["Deployed"], fixed))
        self.assertIn("gateway", self.containers())  # no healthcheck, so the settle time is what checks it

class Built(StackTest):
    def built(self, version):
        return {"mcp/built/Dockerfile": DOCKERFILE.format(version=version),
                "mcp/built/test_app.py": BUILT_TEST.format(version=version)}

    def version(self):
        return sh("docker", "compose", "-p", self.project, "exec", "-T", "built", "cat", "/version")

    def test_built_images_are_checked_and_follow_the_commit(self):
        self.addCleanup(lambda: subprocess.run(["docker", "image", "rm", "-f", f"{self.project}-built"], capture_output=True))
        stack = "compose/grafana/docker-compose.yml"
        start = self.containers()
        self.merge("Add a built service", {stack: self.files[stack] + BUILT.format(project=self.project),
                                           "mcp/built/app.py": APP, **self.built("v1")})
        self.deploy()
        self.assertEqual(self.title(), ["Deployed"])
        self.assertEqual(self.version(), "v1")
        self.assertEqual(self.containers()["prometheus"], start["prometheus"])

        good = self.merge("New image", self.built("v2"))
        self.deploy()
        self.assertEqual((self.title(), self.version()), (["Deployed"], "v2"))
        running = self.containers()["built"]

        mistakes = {
            "A container image couldn't be built": {"mcp/built/Dockerfile": "FROM python:3.14.11-alpine\nRUN false\n"},
            "The tests for built failed": {"mcp/built/Dockerfile": DOCKERFILE.format(version="v3")},
        }
        for reason, files in mistakes.items():
            with self.subTest(reason):
                self.merge("Mistake", files)
                self.deploy()
                self.assertEqual(self.title(), ["Deploy rejected"])
                self.assertIn(reason, self.messages[0][2])
                self.assertEqual((self.running_commit(), self.containers()["built"], self.version()), (good, running, "v2"))

        fixed = self.merge("Fix", self.built("v3"))
        self.deploy()
        self.assertEqual((self.title(), self.running_commit(), self.version()), (["Deployed"], fixed, "v3"))


class Rollbacks(StackTest):
    def check_rolled_back(self, start):
        self.deploy()
        self.assertEqual(self.title(), ["Deploy rolled back"], self.messages)
        self.assertEqual(self.running_commit(), self.good)
        now = self.containers()
        self.assertEqual(now["prometheus"], start["prometheus"])
        self.assertEqual(now["web"][2], "healthy")
        self.deploy()
        self.assertEqual(self.messages, [])

    def test_unhealthy_container(self):
        start = self.containers()
        self.merge("Never healthy", {"compose/grafana/docker-compose.yml": self.files["compose/grafana/docker-compose.yml"].replace("python, -B, /app/app.py", "sleep, '999'")})
        self.check_rolled_back(start)

    def test_code_that_crashes(self):
        start = self.containers()
        self.merge("Crashes", {"exporters/web/app.py": "raise SystemExit(1)\n"})
        self.check_rolled_back(start)

    def test_crash_a_moment_after_starting(self):
        start = self.containers()
        crash = APP.replace("HTTPServer(", "import threading, os\nthreading.Timer(3, lambda: os._exit(1)).start()\nHTTPServer(")
        self.merge("Crashes later", {"exporters/web/app.py": crash})
        self.check_rolled_back(start)


class Outages(StackTest):
    def test_github_unreachable_then_back_and_no_overlap(self):
        new = self.merge("While offline", {"prometheus/targets/b.yml": '- targets: ["later:1"]\n'})
        self.github.rename(self.tmp / "gone")
        for attempt in range(1, 14):
            self.deploy()
            self.assertEqual(self.title(), ["Deploys paused"] if attempt == 12 else [])
        self.assertEqual(self.running_commit(), self.good)
        (self.tmp / "gone").rename(self.github)

        with open(self.state / "lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertIn("another deploy is still running", self.deploy())
        self.assertEqual(self.running_commit(), self.good)

        self.deploy()
        self.assertEqual((self.title(), self.running_commit()), (["Deployed"], new))


if __name__ == "__main__":
    unittest.main()
