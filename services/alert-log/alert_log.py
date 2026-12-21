"""The alert log: every alert in one small database, and a summary of the last day on your phone each morning.

Grafana sends every alert here by webhook, besides sending the urgent ones to your phone. Each alert is
saved with when it started, its severity, where it came from, its message and when it cleared. At
SUMMARY_AT local time this sends one ntfy message about the last 24 hours: most serious first, repeats
merged into a count, and what's still active marked. Entries older than KEEP_DAYS are deleted.

There are two tokens, so a sender can't read the log and a reader can't add to it:
  WRITE_TOKEN  for the senders: Grafana now, Uptime Kuma later
  READ_TOKEN   for GET /alerts, which the alerts MCP server will use in Phase 7

With no arguments it runs the server. To send the summary now:  python alert_log.py summary
To only print it:  python alert_log.py summary --print
"""
import datetime
import hashlib
import hmac
import json
import os
import sqlite3
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from zoneinfo import ZoneInfo

HOUR, DAY = 3600, 86400
# Grafana sends active alerts again every hour. After this long without news, the log stops calling one active.
STALE = 3 * HOUR
# The order in the summary. A missing or unknown severity goes to the phone like a critical, so it ranks next to it.
RANK = {"critical": 0, "warning": 2}
LIMIT = 3500  # characters; ntfy turns longer messages into a file attachment

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY,
    source      TEXT NOT NULL,  -- who sent it: grafana, later uptime-kuma
    key         TEXT NOT NULL,  -- the sender's id for this alert, the same each time it happens
    started     REAL NOT NULL,  -- unix time
    cleared     REAL,           -- empty while it's active
    last_seen   REAL NOT NULL,  -- when the sender last told us about it
    severity    TEXT NOT NULL,
    name        TEXT NOT NULL,  -- the rule
    area        TEXT NOT NULL,
    summary     TEXT NOT NULL,
    description TEXT NOT NULL,
    labels      TEXT NOT NULL,  -- JSON
    UNIQUE (source, key, started)
);
CREATE INDEX IF NOT EXISTS alerts_started ON alerts (started);
CREATE TABLE IF NOT EXISTS state (name TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def parse_time(text):
    """Grafana's times as unix time. Grafana writes "no time yet" as year 1, which becomes None."""
    if not text or text.startswith("0001-"):
        return None
    return datetime.datetime.fromisoformat(text).timestamp()


class Log:
    def __init__(self, path):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()  # the web server answers on several threads
        with self.lock, self.db:
            self.db.executescript(SCHEMA)

    def add_grafana(self, payload, now):
        """Save the alerts in one Grafana webhook message, and return how many there were."""
        alerts = payload.get("alerts") if isinstance(payload, dict) else None
        if not isinstance(alerts, list):
            raise ValueError("there's no list of alerts")
        with self.lock, self.db:
            for alert in alerts:
                labels = {str(k): str(v) for k, v in (alert.get("labels") or {}).items()}
                notes = alert.get("annotations") or {}
                name = labels.get("alertname", "unknown")
                row = {
                    "source": "grafana",
                    "key": alert.get("fingerprint") or hashlib.sha256(json.dumps(labels, sort_keys=True).encode()).hexdigest()[:16],
                    "started": parse_time(alert.get("startsAt")) or now,
                    "cleared": None,
                    "now": now,
                    "severity": labels.get("severity", "none"),
                    "name": name,
                    "area": labels.get("area", ""),
                    "summary": str(notes.get("summary") or name),
                    "description": str(notes.get("description") or ""),
                    "labels": json.dumps(labels, sort_keys=True),
                }
                if alert.get("status") == "resolved":
                    row["cleared"] = parse_time(alert.get("endsAt")) or now
                    # Keep the text from when it fired: it has the bad value, not the one after it recovered
                    update = "cleared = excluded.cleared, last_seen = excluded.last_seen"
                else:
                    update = "last_seen = excluded.last_seen, summary = excluded.summary, description = excluded.description"
                self.db.execute(
                    "INSERT INTO alerts (source, key, started, cleared, last_seen, severity, name, area, summary, description, labels)"
                    " VALUES (:source, :key, :started, :cleared, :now, :severity, :name, :area, :summary, :description, :labels)"
                    f" ON CONFLICT (source, key, started) DO UPDATE SET {update}", row)
        return len(alerts)

    def recent(self, since, now):
        """Alerts that were active at some time after `since`, oldest first, with an `active` flag."""
        with self.lock:
            rows = self.db.execute(
                "SELECT *, (cleared IS NULL AND last_seen >= :fresh) AS active FROM alerts"
                " WHERE COALESCE(cleared, CASE WHEN last_seen >= :fresh THEN :now ELSE last_seen END) >= :since"
                " ORDER BY started, id", {"fresh": now - STALE, "now": now, "since": since}).fetchall()
        return [dict(r) for r in rows]

    def prune(self, now, keep_days):
        with self.lock, self.db:
            return self.db.execute("DELETE FROM alerts WHERE COALESCE(cleared, last_seen) < ?", (now - keep_days * DAY,)).rowcount

    def get(self, name):
        with self.lock:
            row = self.db.execute("SELECT value FROM state WHERE name = ?", (name,)).fetchone()
        return row[0] if row else None

    def set(self, name, value):
        with self.lock, self.db:
            self.db.execute("INSERT INTO state VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value", (name, value))


def when(t, now, tz):
    """A short local time: 21:40, yesterday 21:40, or Dec 17 21:40."""
    d, today = datetime.datetime.fromtimestamp(t, tz), datetime.datetime.fromtimestamp(now, tz).date()
    if d.date() == today:
        return f"{d:%H:%M}"
    if d.date() == today - datetime.timedelta(days=1):
        return f"yesterday {d:%H:%M}"
    return f"{d:%b} {d.day} {d:%H:%M}"


def summary(rows, now, tz):
    """The morning message, as (title, text, priority), for the rows from Log.recent."""
    if not rows:
        return "Last 24 hours: all quiet", "No alerts in the last 24 hours.", 2
    groups = {}
    for r in rows:  # oldest first, so the last one in each group is the newest
        groups.setdefault((r["source"], r["key"]), []).append(r)
    items = []
    for times in groups.values():
        last = times[-1]
        count = sum(r["started"] >= now - DAY for r in times) or 1
        repeat = f"{count} times, " if count > 1 else ""
        if last["active"]:
            detail = f"{repeat}still active since {when(last['started'], now, tz)}"
        elif last["cleared"] is None:
            detail = f"{repeat}no news since {when(last['last_seen'], now, tz)}"
        elif count > 1:
            detail = f"{repeat}last cleared {when(last['cleared'], now, tz)}"
        else:
            detail = f"{when(last['started'], now, tz)} to {when(last['cleared'], now, tz)}"
        rank = RANK.get(last["severity"], 1)
        items.append((rank, not last["active"], -last["started"], f"- {last['summary']} ({detail})", bool(last["active"])))
    items.sort()

    urgent = sum(i[0] < 2 for i in items)
    warnings = sum(i[0] == 2 for i in items)
    active = sum(i[4] for i in items)
    parts = [f"{urgent} urgent"] if urgent else []
    parts += [f"{warnings} warning{'s' * (warnings != 1)}"] if warnings else []
    parts += [f"{len(items) - urgent - warnings} other"] if len(items) > urgent + warnings else []
    title = "Last 24 hours: " + ", ".join(parts) + (f" ({active} still active)" if active else "")

    lines, heading = [], None
    for n, (rank, *_, line, _active) in enumerate(items):
        name = "Urgent" if rank < 2 else "Warnings" if rank == 2 else "Other"
        more = f"...and {len(items) - n} more."
        if sum(len(x) + 1 for x in lines) + len(line) + len(name) + len(more) + 4 > LIMIT:
            lines.append(more)
            break
        if name != heading:
            lines += ([""] if lines else []) + [f"{name}:"]
            heading = name
        lines.append(line)
    return title, "\n".join(lines), 3 if urgent or active else 2


def due(now, tz, at, last):
    """Today's date as text if the summary should be sent now, otherwise None."""
    local = datetime.datetime.fromtimestamp(now, tz)
    today = local.date().isoformat()
    return today if last != today and local.time() >= at else None


def send(config, title, text, priority):
    body = json.dumps({"topic": config["topic"], "title": title, "message": text, "priority": priority,
                       "tags": ["sunrise"], "click": config["link"]}).encode()
    request = urllib.request.Request(config["ntfy_url"], data=body, headers={
        "Authorization": f"Bearer {config['ntfy_token']}", "Content-Type": "application/json"})
    urllib.request.urlopen(request, timeout=15).close()


def morning(log, tz, now):
    return summary(log.recent(now - DAY, now), now, tz)


def scheduler(log, config, tz, clock=time.time, sleep=time.sleep):
    """Sends the summary once a day, and deletes old entries once an hour."""
    if log.get("last_summary") is None:
        # The first start: don't send a summary right away, wait for the next morning
        now = clock()
        log.set("last_summary", datetime.datetime.fromtimestamp(now, tz).date().isoformat()
                if due(now, tz, config["at"], None) else "")
    next_try = next_prune = 0
    while True:
        now = clock()
        if now >= next_prune:
            if gone := log.prune(now, config["keep_days"]):
                print(f"deleted {gone} entries older than {config['keep_days']} days", flush=True)
            next_prune = now + HOUR
        if now >= next_try and (today := due(now, tz, config["at"], log.get("last_summary"))):
            try:
                send(config, *morning(log, tz, now))
                log.set("last_summary", today)
                print(f"sent the summary for {today}", flush=True)
            except OSError as e:  # ntfy is down: try again in 5 minutes, all day if needed
                print(f"couldn't send the summary: {e}", flush=True)
                next_try = now + 300
        sleep(30)


def handler(log, write_token, read_token, keep_days, clock=time.time):
    class Handler(BaseHTTPRequestHandler):
        def reply(self, code, data):
            body = (json.dumps(data) + "\n").encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def allowed(self, token):
            given = self.headers.get("Authorization", "").encode()
            if hmac.compare_digest(given, f"Bearer {token}".encode()):
                return True
            print(f"refused {self.command} {urlsplit(self.path).path} from {self.client_address[0]}: wrong or missing token", flush=True)
            self.reply(401, {"error": "wrong or missing token"})
            return False

        def do_GET(self):
            url = urlsplit(self.path)
            if url.path == "/health":
                log.get("last_summary")  # fails if the database can't be read
                return self.reply(200, {"ok": True})
            if url.path != "/alerts":
                return self.reply(404, {"error": "not found"})
            if not self.allowed(read_token):
                return
            try:
                hours = min(max(float(parse_qs(url.query).get("hours", ["24"])[0]), 0), keep_days * 24)
            except ValueError:
                return self.reply(400, {"error": "hours has to be a number"})
            now = clock()
            rows = log.recent(now - hours * HOUR, now)
            for r in rows:
                r["labels"], r["active"] = json.loads(r["labels"]), bool(r["active"])
            self.reply(200, {"alerts": rows})

        def do_POST(self):
            if urlsplit(self.path).path != "/grafana":
                return self.reply(404, {"error": "not found"})
            if not self.allowed(write_token):
                return
            size = int(self.headers.get("Content-Length") or 0)
            if size > 2**20:
                return self.reply(413, {"error": "too big"})
            try:
                saved = log.add_grafana(json.loads(self.rfile.read(size)), clock())
            except (ValueError, TypeError, AttributeError) as e:
                print(f"couldn't read a message from Grafana: {e}", flush=True)
                return self.reply(400, {"error": "not a Grafana alert message"})
            self.reply(200, {"saved": saved})

        def log_message(self, *args):
            pass

    return Handler


def main():
    env = os.environ
    tz = ZoneInfo(env.get("TZ", "UTC"))
    log = Log(env.get("DB", "/data/alerts.db"))
    config = {
        "at": datetime.time.fromisoformat(env.get("SUMMARY_AT", "08:00")),
        "keep_days": int(env.get("KEEP_DAYS", "90")),
        "ntfy_url": env["NTFY_URL"], "ntfy_token": env["NTFY_TOKEN"], "topic": env["NTFY_TOPIC"],
        "link": env.get("SUMMARY_LINK", ""),
    }
    if sys.argv[1:2] == ["summary"]:
        message = morning(log, tz, time.time())
        if "--print" in sys.argv:
            print(f"{message[0]}  (priority {message[2]})\n{message[1]}")
        else:
            send(config, *message)
            print("sent")
        return
    # Both tokens are required, so a missing one stops the container instead of leaving the log open
    write_token, read_token = env["WRITE_TOKEN"], env["READ_TOKEN"]
    if not write_token or not read_token or write_token == read_token:
        sys.exit("WRITE_TOKEN and READ_TOKEN must be set, and different")
    threading.Thread(target=scheduler, args=(log, config, tz), daemon=True).start()
    print(f"listening on 9800, summary at {config['at']:%H:%M} {tz}", flush=True)
    ThreadingHTTPServer(("", 9800), handler(log, write_token, read_token, config["keep_days"])).serve_forever()


if __name__ == "__main__":
    main()
