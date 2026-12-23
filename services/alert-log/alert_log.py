"""The alert log: every alert in one small database, and a summary of the last day on your phone each morning.

Grafana sends every alert here by webhook, besides sending the urgent ones to your phone. Each alert is
saved with when it started, its severity, where it came from, its message and when it cleared. At
SUMMARY_AT local time this sends one ntfy message about the last 24 hours: most serious first, repeats
merged into a count, and what's still active marked. Entries older than KEEP_DAYS are deleted.

There are three tokens, so each caller can do only its own part:
  WRITE_TOKEN   for the senders: Grafana now, Uptime Kuma later
  READ_TOKEN    for GET /alerts, used by the alerts MCP server
  UPDATE_TOKEN  for the alerts MCP server to mark an alert handled (POST /alerts/<id>/handled) or attach
                a likely cause and fix (POST /alerts/<id>/finding). It can't add alerts or read them.
A handled alert is left out of the summary. If it fires again it's a new entry, so it shows up again.
Only ALLOWED_NETWORKS may connect at all.

With no arguments it runs the server. To send the summary now:  python alert_log.py summary
To only print it:  python alert_log.py summary --print
"""
import datetime
import hashlib
import hmac
import ipaddress
import json
import re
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
CONFIDENCE = ("low", "medium", "high")
NOTE_LIMIT, FINDING_LIMIT = 500, 2000  # characters per field, so a runaway model can't fill the summary
# A finding's cause and fix show in the summary as their first sentence, at most this many characters.
# The rest stays in the log. The nightly run starts a cause with this when it thinks nothing needs doing.
SHORT, NOTHING = 200, "Probably nothing to do. "
SENTENCE_END = re.compile(r"(?<=[.!?])\s")
ACTION = re.compile(r"/alerts/(\d{1,18})/(handled|finding)")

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
# Added after the first version. Log() adds any that an existing database doesn't have yet.
COLUMNS = {
    "handled": "REAL",       # when it was marked handled, empty if not
    "handled_note": "TEXT",  # why, in a few words
    "finding": "TEXT",       # JSON: cause, evidence, fix, confidence
    "finding_at": "REAL",
}


def parse_time(text):
    """Grafana's times as unix time. Grafana writes "no time yet" as year 1, which becomes None."""
    if not text or text.startswith("0001-"):
        return None
    return datetime.datetime.fromisoformat(text).timestamp()


class Log:
    def __init__(self, path):
        # A file: URI is allowed too, which lets the tests share an in-memory database between connections
        self.db = sqlite3.connect(path, check_same_thread=False, uri=path.startswith("file:"))
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()  # the web server answers on several threads
        with self.lock, self.db:
            self.db.executescript(SCHEMA)
            have = {r["name"] for r in self.db.execute("PRAGMA table_info(alerts)")}
            for name, kind in COLUMNS.items():
                if name not in have:
                    self.db.execute(f"ALTER TABLE alerts ADD COLUMN {name} {kind}")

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

    def mark_handled(self, alert_id, note, now):
        """Leave this alert out of the summary. False if there's no such alert."""
        with self.lock, self.db:
            return self.db.execute("UPDATE alerts SET handled = ?, handled_note = ? WHERE id = ?",
                                   (now, note, alert_id)).rowcount == 1

    def save_finding(self, alert_id, finding, now):
        """Attach a likely cause and fix, replacing an earlier one. False if there's no such alert."""
        with self.lock, self.db:
            return self.db.execute("UPDATE alerts SET finding = ?, finding_at = ? WHERE id = ?",
                                   (json.dumps(finding), now, alert_id)).rowcount == 1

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


def finding_line(text):
    """The line under an alert with what the nightly run found, or "" if there's nothing to show."""
    try:
        finding = json.loads(text)
    except ValueError:
        return ""
    if not isinstance(finding, dict):
        return ""

    def short(name):
        value = " ".join(str(finding.get(name) or "").split())
        start = len(NOTHING) if value.startswith(NOTHING) else 0  # keep the reason that follows it
        value = value[:start] + SENTENCE_END.split(value[start:], maxsplit=1)[0]
        return value if len(value) <= SHORT else value[:SHORT - 1].rstrip() + "…"

    cause, fix = short("cause"), short("fix")
    if not cause:
        return ""
    confidence = finding.get("confidence") if finding.get("confidence") in CONFIDENCE else "unknown"
    return f"  Found ({confidence} confidence): {cause}" + (f" Fix: {fix}" if fix else "")


def summary(rows, now, tz):
    """The morning message, as (title, text, priority), for the rows from Log.recent."""
    handled = {(r["source"], r["key"]) for r in rows if r.get("handled")}
    rows = [r for r in rows if not r.get("handled")]
    handled -= {(r["source"], r["key"]) for r in rows}  # counted with the others if they fired again
    left_out = f"{len(handled)} marked handled, left out." if handled else ""
    if not rows:
        return "Last 24 hours: all quiet", "\n".join(filter(None, ["No alerts in the last 24 hours.", left_out])), 2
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
        line = f"- {last['summary']} ({detail})"
        if found := [r for r in times if r.get("finding")]:  # the newest finding for this alert
            if extra := finding_line(max(found, key=lambda r: r.get("finding_at") or 0)["finding"]):
                line += "\n" + extra
        items.append((rank, not last["active"], -last["started"], line, bool(last["active"])))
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
        if sum(len(x) + 1 for x in lines) + len(line) + len(name) + len(more) + len(left_out) + 6 > LIMIT:
            lines.append(more)
            break
        if name != heading:
            lines += ([""] if lines else []) + [f"{name}:"]
            heading = name
        lines.append(line)
    if left_out:
        lines += ["", left_out]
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


def ping(url):
    """Tell Uptime Kuma the summary went out. Its push monitor alerts when a day passes without this."""
    if url:
        try:
            urllib.request.urlopen(urllib.request.Request(url, data=b""), timeout=15).close()
        except OSError as e:  # a missed ping means an email later, not a lost summary
            print(f"couldn't ping Uptime Kuma: {e}", flush=True)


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
                ping(config.get("push_url"))
            except OSError as e:  # ntfy is down: try again in 5 minutes, all day if needed
                print(f"couldn't send the summary: {e}", flush=True)
                next_try = now + 300
        sleep(30)


def clean(value, limit, name):
    """A non-empty string of at most `limit` characters, with no control characters but newlines."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} has to be some text")
    value = "".join(c for c in value.strip() if c == "\n" or c.isprintable())
    if len(value) > limit:
        raise ValueError(f"{name} is longer than {limit} characters")
    return value


def read_finding(body):
    if not isinstance(body, dict):
        raise ValueError("send a JSON object")
    finding = {k: clean(body.get(k), FINDING_LIMIT, k) for k in ("cause", "evidence", "fix")}
    if body.get("confidence") not in CONFIDENCE:
        raise ValueError(f"confidence has to be one of {', '.join(CONFIDENCE)}")
    return {**finding, "confidence": body["confidence"]}


def handler(log, write_token, read_token, keep_days, clock=time.time, update_token=None, allowed=None):
    class Handler(BaseHTTPRequestHandler):
        def reply(self, code, data):
            body = (json.dumps(data) + "\n").encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def handle(self):
            # Checked before the request is read, so a refused address gets no answer at all
            if allowed is not None and not any(ipaddress.ip_address(self.client_address[0]) in n for n in allowed):
                print(f"turned away {self.client_address[0]}: not in ALLOWED_NETWORKS", flush=True)
                return
            super().handle()

        def allowed(self, token):
            if not token:
                self.reply(401, {"error": "wrong or missing token"})
                return False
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
                r["finding"] = json.loads(r["finding"]) if r["finding"] else None
            self.reply(200, {"alerts": rows})

        def body(self, limit):
            size = int(self.headers.get("Content-Length") or 0)
            if size > limit:
                self.reply(413, {"error": "too big"})
                return None
            return self.rfile.read(size)

        def do_POST(self):
            path = urlsplit(self.path).path
            if action := ACTION.fullmatch(path):
                return self.update(int(action[1]), action[2])
            if path != "/grafana":
                return self.reply(404, {"error": "not found"})
            if not self.allowed(write_token):
                return
            if (data := self.body(2**20)) is None:
                return
            try:
                saved = log.add_grafana(json.loads(data), clock())
            except (ValueError, TypeError, AttributeError) as e:
                print(f"couldn't read a message from Grafana: {e}", flush=True)
                return self.reply(400, {"error": "not a Grafana alert message"})
            self.reply(200, {"saved": saved})

        def update(self, alert_id, action):
            if not self.allowed(update_token):
                return
            if (data := self.body(16 * 1024)) is None:
                return
            try:
                body = json.loads(data or b"{}")
                if action == "handled":
                    if not isinstance(body, dict):
                        raise ValueError("send a JSON object")
                    done = log.mark_handled(alert_id, clean(body.get("note"), NOTE_LIMIT, "note"), clock())
                else:
                    done = log.save_finding(alert_id, read_finding(body), clock())
            except ValueError as e:  # json's errors are ValueErrors too
                return self.reply(400, {"error": str(e)})
            if not done:
                return self.reply(404, {"error": f"there's no alert {alert_id}"})
            print(f"alert {alert_id}: {'marked handled' if action == 'handled' else 'finding saved'}", flush=True)
            self.reply(200, {"id": alert_id, action: True})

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
        "push_url": env.get("SUMMARY_PUSH_URL", ""),  # optional: an Uptime Kuma push URL, from /etc/sre/alert-log.env
    }
    if sys.argv[1:2] == ["summary"]:
        message = morning(log, tz, time.time())
        if "--print" in sys.argv:
            print(f"{message[0]}  (priority {message[2]})\n{message[1]}")
        else:
            send(config, *message)
            print("sent")
        return
    # Every token is required, so a missing one stops the container instead of leaving the log open
    tokens = [env.get(name, "") for name in ("WRITE_TOKEN", "READ_TOKEN", "UPDATE_TOKEN")]
    if not all(tokens) or len(set(tokens)) < 3:
        sys.exit("WRITE_TOKEN, READ_TOKEN and UPDATE_TOKEN must all be set, and all different")
    allowed = [ipaddress.ip_network(n.strip()) for n in env.get("ALLOWED_NETWORKS", "127.0.0.0/8").split(",")]
    threading.Thread(target=scheduler, args=(log, config, tz), daemon=True).start()
    print(f"listening on 9800, summary at {config['at']:%H:%M} {tz}, accepting {', '.join(map(str, allowed))}", flush=True)
    ThreadingHTTPServer(("", 9800), handler(log, *tokens[:2], config["keep_days"], update_token=tokens[2],
                                            allowed=allowed)).serve_forever()


if __name__ == "__main__":
    main()
