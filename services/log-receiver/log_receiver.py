"""The log receiver: takes the system logs every LXC and node sends, and stores them in Loki.

Each machine runs systemd-journal-upload (logging/sender). It POSTs its new journal entries to /upload in
the journal export format, a few hundred at a time, and saves how far it got only when the answer is 200.
So this answers 200 only after Loki has stored the lines. If Loki can't be reached it answers 503: the
sender stops, systemd starts it again, and it sends the same lines again. Nothing is lost while Loki or
this receiver is down, as long as the machine still has the lines in its own journal.

The NAS can't run that sender, so it sends syslog instead (TCP or UDP, RFC 3164 or 5424, to SYSLOG_PORT).
Syslog senders don't wait for an answer, so those lines wait in memory until Loki has them (SyslogQueue).

Why not systemd-journal-remote and Alloy: they save the lines in one journal file per machine, and reading
several of those files live skips lines that arrive a few seconds late (todo 6.3).

Each line gets these labels: host, service_name, level, container (Docker only) and source ("journal" or
"syslog").
GET /metrics shows how many lines came from each host and service, and how many look like a problem
(PROBLEMS), for Prometheus. The 8am summary compares those counts with their usual level (todo 6.10).

Secrets and personal details are hidden before anything is stored (see MASKS). The logs are read later by
MCP tools that send them to the Claude API, so what isn't stored can't leak from there.
"""
import collections
import datetime
import ipaddress
import json
import os
import re
import socketserver
import struct
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LEVELS = ["emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"]
COLOURS = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")  # terminal colour codes; the same line in two colours is one line
SESSION = re.compile(r"session-.+\.scope")  # every SSH login is its own unit; count them as one
MAX_FIELD = 4 * 2**20  # a single journal field bigger than this is not a log line
MAX_LINE = 64 * 2**10  # longer lines are cut, so one runaway line can't fill Loki
BATCH_LINES, BATCH_BYTES = 2000, 2**20
SYSLOG_WAITING = 50000  # syslog lines kept while Loki is down; past this the oldest are dropped

HIDDEN = "<hidden>"
SECRET_WORDS = r"(?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?|session[_-]?id|signature)"
NOT_SECRET = {"", "true", "false", "null", "none", "nil", HIDDEN}  # settings printed at startup, not secrets
# Names like TOKEN_TIME, signature_algorithm or AUTH_SECRET_HEADER are about a secret, but their value isn't one.
# Nor is what follows a systemd unit's name (systemd-udev-load-credentials.service: Deactivated successfully).
ABOUT_A_SECRET = re.compile(r"(?i)[_.-]?(?:algorithm|alg|type|time|ttl|length|len|header|file|path|enabled|expiry|expires|lifetime|count)$"
                            r"|\.(?:service|socket|scope|slice|target|mount|timer|device|swap)$")
# A name@host that isn't someone's email: systemd units (user@0.service) and the machine's own mail (root@ntfy.localdomain)
NOT_EMAIL = {"service", "scope", "slice", "socket", "target", "mount", "timer", "path", "device", "swap",
             "localdomain", "local", "lan", "internal", "arpa"}


def hide_value(value):
    """<hidden> in place of a value, keeping its quotes so JSON still reads as JSON. None if it's no secret."""
    quote = value[0] if len(value) > 1 and value[0] in "\"'" and value[-1] == value[0] else ""
    inner = value[1:-1] if quote else value
    if inner.strip().lower() in NOT_SECRET or set(inner) == {"*"}:  # ***** is already hidden by the program
        return None
    return quote + HIDDEN + quote


def hide_named(m):
    return None if ABOUT_A_SECRET.search(m[1]) else (h := hide_value(m[3])) and m[1] + m[2] + h


def hide_email(m):
    return None if m[3].lower() in NOT_EMAIL else f"{HIDDEN}@{m[2]}"


# (name, pattern, what to put in place of a match: text, or a function that gives None to leave it alone).
# In this order: the specific rules first, so a password in a URL is counted as that and not as an email.
MASKS = [
    ("private-key", re.compile(r"-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----.*?(?:-----END \1PRIVATE KEY-----|\Z)", re.S),
     HIDDEN),
    # https://user:password@host
    ("url-password", re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^\s/:@]+:)([^\s/@]+)@"),
     lambda m: None if m[2] == HIDDEN else f"{m[1]}{HIDDEN}@"),
    # Authorization: Basic ..., Cookie: a=1; b=2 (everything after the name, to the end of the line or quote)
    ("header", re.compile(r"(?i)\b((?:set-)?cookie|(?:proxy-)?authorization|x-api-key)([\"']?[ \t]*[:=][ \t]*)(\"[^\"\n]*\"|'[^'\n]*'|[^\"'\n]+)"),
     lambda m: (h := hide_value(m[3].rstrip())) and m[1] + m[2] + h),
    ("bearer", re.compile(r"(?i)\b(bearer[ \t]+)([A-Za-z0-9._~+/-]{8,}=*)"), lambda m: m[1] + HIDDEN),
    # Shapes that are always a secret, wherever they are: JWTs and base64 JSON (eyJ...), GitHub, Anthropic,
    # OpenAI, Slack, AWS and ntfy tokens
    ("token", re.compile(r"\beyJ[A-Za-z0-9_+/=-]{10,}(?:\.[A-Za-z0-9_+/=-]+){0,2}"
                         r"|\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"
                         r"|\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}|\bxox[abprs]-[A-Za-z0-9-]{10,}"
                         r"|\bAKIA[0-9A-Z]{16}\b|\btk_[A-Za-z0-9]{24,}"), HIDDEN),
    # Every value in a query string: ?email=x&phone=y. Web forms that fall back to GET put what people typed
    # here, and so do links with tokens in them. The names stay, so it's still clear which page was asked for.
    ("query", re.compile(r"([?&][A-Za-z0-9_.\[\]%-]+=)([^&\s\"'#<>]+)"), lambda m: m[1] + HIDDEN),
    # password=x, "apiKey": "x", SMTP_PASSWORD: x. A colon needs a space or a quoted name before it, so
    # permission names like secrets:read are left alone.
    ("named-field", re.compile(r"(?i)(?<![\w.-])([\w.-]*" + SECRET_WORDS + r"[\w.-]*)"
                               r"((?:[\"']?[ \t]*=|[\"'][ \t]*:|[ \t]*:(?=[ \t]))[ \t]*)"
                               r"(\"(?:[^\"\\\n]|\\.)*\"|'[^'\n]*'|[^\s,;&\"'}\]<>]+)"), hide_named),
    # The part before the @, so the domain is still there to see which mail server something was about
    ("email", re.compile(r"\b([A-Za-z0-9._%+-]+)@((?:[A-Za-z0-9-]+\.)+([A-Za-z]{2,}))\b"), hide_email),
]


# Kinds of problem line, counted per host and service so a jump stands out against that service's normal.
# A line can be more than one kind. The patterns run on the masked line.
PROBLEMS = [
    ("error", re.compile(r"(?i)\b(?:error|errors|err|fatal|panic|exception|traceback|critical|failed|failure)\b")),
    # "timed out", "i/o timeout", but not settings like timeout=30
    ("timeout", re.compile(r"(?i)\btimed out\b|\btime-?out\b(?![ \t]*[=:]|[\"'][ \t]*:)|deadline exceeded|ETIMEDOUT")),
    ("refused", re.compile(r"(?i)connection refused|ECONNREFUSED|refused to connect")),
    ("dns", re.compile(r"(?i)no such host|NXDOMAIN|SERVFAIL|name resolution|ENOTFOUND|EAI_AGAIN|could not resolve")),
    ("memory", re.compile(r"(?i)out of memory|\boom[-_ ]?kill|killed process|cannot allocate memory|ENOMEM")),
    ("disk", re.compile(r"(?i)no space left|disk full|ENOSPC|quota exceeded|read-only file system")),
    ("permission", re.compile(r"(?i)permission denied|access denied|EACCES|operation not permitted|unauthori[sz]ed|"
                              r"forbidden|authentication fail|failed password|invalid (?:user|password|credentials)")),
    # A web server answering with an error of its own: "GET / HTTP/1.1" 502, or status=503
    ("http_5xx", re.compile(r"HTTP/[0-9.]+\"? 5[0-9][0-9]\b|\bstatus=5[0-9][0-9]\b")),
]
SYSTEM_ERROR = {"emergency", "alert", "critical", "error"}
MAX_SERIES = 5000  # per counter. Past this, new services count as "other", so a flood of odd names can't swamp Prometheus


def problems(labels, line):
    """The kinds of problem a stored line is about."""
    kinds = [name for name, pattern in PROBLEMS if pattern.search(line)]
    # The system log's own level is reliable outside Docker. Docker marks all of stderr as an error, so not there.
    if "error" not in kinds and "container" not in labels and labels["level"] in SYSTEM_ERROR:
        kinds.insert(0, "error")
    return kinds


def mask(line, found=None):
    """The line with secrets and personal details hidden. Counts each rule that hid something in found."""
    for name, pattern, replacement in MASKS:
        hits = 0

        def swap(m):
            nonlocal hits
            new = replacement if isinstance(replacement, str) else replacement(m)
            if new is None or new == m[0]:
                return m[0]
            hits += 1
            return new

        line = pattern.sub(swap, line)
        if hits and found is not None:
            found[name] += 1
    return line


class BadInput(Exception):
    """The request isn't in the journal export format. The sender gets a 400."""


class LokiDown(Exception):
    """Loki couldn't be reached or had an error. The sender gets a 503 and sends the lines again later."""


class ExportParser:
    """Turns the journal export format, fed in pieces of any size, into entries ({field: bytes}).

    The format: one field per line as NAME=value, or for values with newlines or binary data, NAME, a
    newline, the length as 8 bytes little-endian, the value and a newline. An empty line ends an entry.
    """

    def __init__(self):
        self.buffer = b""
        self.entry = {}

    def feed(self, data):
        self.buffer += data
        entries, buf, pos = [], self.buffer, 0
        while True:
            end = buf.find(b"\n", pos)
            if end < 0:
                if len(buf) - pos > MAX_FIELD:
                    raise BadInput("a field is too long")
                break
            line = buf[pos:end]
            if not line:  # an empty line ends the entry
                if self.entry:
                    entries.append(self.entry)
                    self.entry = {}
                pos = end + 1
            elif b"=" in line:
                name, _, value = line.partition(b"=")
                self.entry[name.decode("ascii", "replace")] = value
                pos = end + 1
            else:  # a binary field: the length, then the value
                if len(buf) < end + 9:
                    break
                (size,) = struct.unpack_from("<Q", buf, end + 1)
                if size > MAX_FIELD:
                    raise BadInput("a field is too long")
                stop = end + 9 + size
                if len(buf) < stop + 1:
                    break
                if buf[stop:stop + 1] != b"\n":
                    raise BadInput("a binary field doesn't end with a newline")
                self.entry[line.decode("ascii", "replace")] = buf[end + 9:stop]
                pos = stop + 1
        self.buffer = buf[pos:]
        return entries

    def finish(self):
        """The request ended. An entry without its closing empty line still counts."""
        done = [self.entry] if self.entry else []
        self.entry = {}
        return done


def text(value):
    return value.decode("utf-8", "replace") if value is not None else None


def to_loki(entry, found=None):
    """(labels, timestamp in nanoseconds as text, line) for one entry, or None if it has no message.
    Secrets in the line are hidden first; found counts which rules hid something."""
    message = text(entry.get("MESSAGE"))
    if message is None or "__REALTIME_TIMESTAMP" not in entry:
        return None
    container, unit, program = text(entry.get("CONTAINER_NAME")), text(entry.get("_SYSTEMD_UNIT")), text(entry.get("SYSLOG_IDENTIFIER"))
    if container:  # immich-server-1 is the service immich-server
        service = re.sub(r"-[0-9]+$", "", container)
    elif unit:
        service = "session" if SESSION.fullmatch(unit) else unit.removesuffix(".service")
    else:  # the kernel and a few daemons have no unit
        service = program or "unknown"
    priority = text(entry.get("PRIORITY")) or ""
    labels = {
        "source": "journal",
        "host": text(entry.get("_HOSTNAME")) or "unknown",
        "service_name": service,
        # Docker marks everything a container writes to stderr as an error, so this is a hint, not the truth
        "level": LEVELS[int(priority)] if priority.isdigit() and int(priority) < 8 else "unknown",
    }
    if container:
        labels["container"] = container
    line = mask(COLOURS.sub("", message), found)[:MAX_LINE]  # hidden before cutting, so no half secret is left
    return labels, f"{int(entry['__REALTIME_TIMESTAMP'])}000", line


# <PRI>1 TIMESTAMP HOST APP PROCID MSGID [STRUCTURED-DATA] MSG  (RFC 5424)
SYSLOG_5424 = re.compile(r'<(\d{1,3})>1 (\S+) (\S+) (\S+) \S+ \S+ (?:-|(?:\[(?:[^\]\\"]|\\.|"(?:[^"\\]|\\.)*")*\])+)(?: (.*))?\Z', re.S)
# <PRI>Mmm dd hh:mm:ss HOST TAG[PID]: MSG  (RFC 3164, also called BSD)
SYSLOG_3164 = re.compile(r"<(\d{1,3})>(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d )?(?:([^\s:]+) )?([^\s:\[]+)(?:\[\d+\])?: ?(.*)\Z", re.S)
SYSLOG_PRI = re.compile(r"<(\d{1,3})>(.*)\Z", re.S)


def from_syslog(data, sender, found=None, now=None):
    """(labels, timestamp, line) for one syslog message, like to_loki. None if it has no text."""
    raw = data.decode("utf-8", "replace").strip("\r\n\0 ").lstrip("\ufeff")
    now = time.time() if now is None else now
    when, host, app = now, None, None
    if m := SYSLOG_5424.match(raw):
        pri, stamp, host, app, message = m[1], m[2], m[3], m[4], (m[5] or "").lstrip("\ufeff")
        try:  # the sender's own time, unless its clock is clearly wrong
            t = datetime.datetime.fromisoformat(stamp).timestamp()
            when = t if abs(t - now) < 86400 else now
        except ValueError:
            pass
    elif m := SYSLOG_3164.match(raw):  # no year or time zone in this format, so the time it arrived is used
        pri, host, app, message = m[1], m[2], m[3], m[4]
    elif m := SYSLOG_PRI.match(raw):
        pri, message = m[1], m[2]
    else:
        pri, message = "13", raw
    message = message.strip()
    if not message:
        return None
    severity = int(pri) % 8 if int(pri) < 192 else None
    labels = {
        "source": "syslog",
        "host": (host if host and host != "-" else sender).lower(),
        "service_name": (app if app and app != "-" else "unknown").lower(),
        "level": LEVELS[severity] if severity is not None else "unknown",
    }
    return labels, str(int(when * 1e9)), mask(COLOURS.sub("", message), found)[:MAX_LINE]


def syslog_frames(rfile):
    """Messages from a syslog TCP stream: either "LENGTH message" (RFC 6587 octet counting) or one per line."""
    while first := rfile.read(1):
        start = first
        if first.isdigit():
            while (c := rfile.read(1)).isdigit() and len(start) < 9:
                start += c
            if c == b" " and rfile.peek(1)[:1] == b"<":  # every syslog message starts with <
                size = int(start)
                if size > MAX_FIELD:
                    return
                yield rfile.read(size)
                continue
            start += c  # just a line that starts with a number
        line = start if start.endswith(b"\n") else start + rfile.readline(MAX_LINE)
        if not line.endswith(b"\n"):  # too long: keep the start, skip the rest of the line
            while (more := rfile.readline(MAX_LINE)) and not more.endswith(b"\n"):
                pass
        if line.strip(b"\r\n\0 "):
            yield line


class Loki:
    def __init__(self, url, stats):
        self.url = url.rstrip("/") + "/loki/api/v1/push"
        self.stats = stats

    def push(self, lines):
        """Store [(labels, timestamp, line)], and say whether Loki kept all of them.
        Raises LokiDown if the sender should try again later."""
        streams = {}
        for labels, ts, line in lines:
            streams.setdefault(tuple(sorted(labels.items())), []).append([ts, line])
        body = json.dumps({"streams": [{"stream": dict(k), "values": v} for k, v in streams.items()]}).encode()
        request = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(request, timeout=30).close()
            return True
        except urllib.error.HTTPError as e:
            with e:  # closes Loki's answer
                reason = e.read(300).decode("utf-8", "replace").strip()
            if e.code >= 500 or e.code == 429:
                raise LokiDown(f"Loki answered {e.code}")
            # Loki keeps the lines it can and refuses the rest, such as lines older than 7 days.
            # Sending them again won't help, so count them and carry on.
            self.stats.add("refused", len(lines))
            print(f"Loki refused some lines ({e.code}): {reason}", flush=True)
            return False
        except OSError as e:
            raise LokiDown(f"Loki couldn't be reached: {e}")


class Stats:
    """Counters for GET /metrics."""

    def __init__(self):
        self.lock = threading.Lock()
        self.lines, self.last, self.other = {}, {}, {"refused": 0, "loki_errors": 0, "bad_requests": 0, "turned_away": 0,
                                                     "syslog_dropped": 0}
        self.hidden = {name: 0 for name, _, _ in MASKS}
        self.by_service, self.problems = {}, {}  # (host, service, level or kind) -> lines

    def received(self, lines):
        with self.lock:
            for labels, ts, line in lines:
                host = labels["host"]
                self.lines[host] = self.lines.get(host, 0) + 1
                self.last[host] = max(self.last.get(host, 0), int(ts) / 1e9)
                self.count(self.by_service, host, labels["service_name"], labels["level"])
                for kind in problems(labels, line):
                    self.count(self.problems, host, labels["service_name"], kind)

    @staticmethod
    def count(counter, host, service, what):
        key = (host, service, what)
        if key not in counter and len(counter) >= MAX_SERIES:
            key = (host, "other", what)
        counter[key] = counter.get(key, 0) + 1

    def masked(self, found):
        with self.lock:
            for name, n in found.items():
                self.hidden[name] += n

    def add(self, name, n=1):
        with self.lock:
            self.other[name] += n

    def render(self):
        def esc(v):
            return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
        with self.lock:
            out = ["# HELP log_receiver_lines_total Log lines stored in Loki, by the host that sent them.",
                   "# TYPE log_receiver_lines_total counter"]
            out += [f'log_receiver_lines_total{{host="{esc(h)}"}} {n}' for h, n in sorted(self.lines.items())]
            out += ["# HELP log_receiver_last_line_timestamp_seconds Time of the newest line stored from each host.",
                    "# TYPE log_receiver_last_line_timestamp_seconds gauge"]
            out += [f'log_receiver_last_line_timestamp_seconds{{host="{esc(h)}"}} {t:.3f}' for h, t in sorted(self.last.items())]
            helps = {"refused": "Lines Loki refused for good, such as lines older than 7 days.",
                     "loki_errors": "Times Loki couldn't be reached. Journal senders get a 503 and try again; syslog lines wait.",
                     "syslog_dropped": "Syslog lines dropped because Loki was down so long that too many were waiting.",
                     "bad_requests": "Requests that weren't in the journal export format.",
                     "turned_away": "Requests from addresses that aren't allowed."}
            out += ["# HELP log_receiver_service_lines_total Log lines stored, by host, service and level. "
                    "Docker marks everything on stderr as error, so level is a hint for containers.",
                    "# TYPE log_receiver_service_lines_total counter"]
            out += [f'log_receiver_service_lines_total{{host="{esc(h)}",service="{esc(sv)}",level="{lv}"}} {n}'
                    for (h, sv, lv), n in sorted(self.by_service.items())]
            out += ["# HELP log_receiver_problem_lines_total Log lines that look like a problem, by host, service and kind "
                    "(error, timeout, refused, dns, memory, disk, permission, http_5xx). A line can be several kinds.",
                    "# TYPE log_receiver_problem_lines_total counter"]
            out += [f'log_receiver_problem_lines_total{{host="{esc(h)}",service="{esc(sv)}",kind="{k}"}} {n}'
                    for (h, sv, k), n in sorted(self.problems.items())]
            out += ["# HELP log_receiver_hidden_lines_total Lines with a secret or personal detail hidden, by the rule that found it.",
                    "# TYPE log_receiver_hidden_lines_total counter"]
            out += [f'log_receiver_hidden_lines_total{{rule="{name}"}} {n}' for name, n in self.hidden.items()]
            for name, n in self.other.items():
                out += [f"# HELP log_receiver_{name}_total {helps[name]}", f"# TYPE log_receiver_{name}_total counter",
                        f"log_receiver_{name}_total {n}"]
        return "\n".join(out) + "\n"


def chunks(rfile, headers):
    """The request body, piece by piece. The sender uses chunked transfer encoding."""
    if headers.get("Transfer-Encoding", "").lower() == "chunked":
        while True:
            size_line = rfile.readline(100)
            try:
                size = int(size_line.split(b";")[0].strip(), 16)
            except ValueError:
                raise BadInput("bad chunk size")
            if size == 0:
                while rfile.readline(1000).strip():  # optional trailers, then an empty line
                    pass
                return
            data = rfile.read(size)
            if len(data) < size or rfile.readline(3).strip():
                raise BadInput("chunk cut short")
            yield data
    else:
        left = int(headers.get("Content-Length") or 0)
        while left > 0:
            data = rfile.read(min(left, 2**16))
            if not data:
                raise BadInput("body cut short")
            left -= len(data)
            yield data


def handler(loki, stats, allowed):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"  # senders keep their connection open between uploads
        timeout = 120  # seconds of silence before a connection is dropped

        def reply(self, code, text_, content_type="text/plain"):
            body = text_.encode()
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/health":
                return self.reply(200, "ok\n")
            if self.path == "/metrics":
                return self.reply(200, stats.render(), "text/plain; version=0.0.4")
            self.reply(404, "not found\n")

        def do_POST(self):
            if not any(ipaddress.ip_address(self.client_address[0]) in net for net in allowed):
                stats.add("turned_away")
                self.close_connection = True
                return self.reply(403, "not allowed\n")
            if self.path != "/upload":
                self.close_connection = True
                return self.reply(404, "not found\n")
            parser, batch, size, found = ExportParser(), [], 0, collections.Counter()
            try:
                for piece in chunks(self.rfile, self.headers):
                    for entry in parser.feed(piece):
                        if line := to_loki(entry, found):
                            batch.append(line)
                            size += len(line[2])
                    if len(batch) >= BATCH_LINES or size >= BATCH_BYTES:
                        if loki.push(batch):
                            stats.received(batch)
                        batch, size = [], 0
                batch += [x for x in (to_loki(e, found) for e in parser.finish()) if x]
                if batch:
                    if loki.push(batch):
                        stats.received(batch)
            except BadInput as e:
                stats.add("bad_requests")
                print(f"bad upload from {self.client_address[0]}: {e}", flush=True)
                self.close_connection = True  # the rest of the body is unread
                return self.reply(400, f"{e}\n")
            except LokiDown as e:
                stats.add("loki_errors")
                print(f"answered 503 to {self.client_address[0]}: {e}", flush=True)
                self.close_connection = True
                return self.reply(503, "Loki is unavailable, try again later\n")
            stats.masked(found)  # counted only once the lines are stored, so lines sent again aren't counted twice
            self.reply(200, "OK.\n")

        def log_message(self, *args):
            pass

    return Handler


class SyslogQueue:
    """Syslog lines wait here until Loki has stored them, because syslog senders don't wait for an answer."""

    def __init__(self, loki, stats, limit=SYSLOG_WAITING):
        self.loki, self.stats, self.limit = loki, stats, limit
        self.lock, self.waiting, self.down = threading.Lock(), collections.deque(), False

    def add(self, data, sender):
        found = collections.Counter()
        if line := from_syslog(data, sender, found):
            with self.lock:
                if len(self.waiting) >= self.limit:
                    self.waiting.popleft()
                    self.stats.add("syslog_dropped")
                self.waiting.append((line, found))

    def flush(self):
        """Send everything waiting. False if Loki is down; the lines stay for next time."""
        while True:
            batch, size = [], 0
            with self.lock:
                while self.waiting and len(batch) < BATCH_LINES and size < BATCH_BYTES:
                    batch.append(self.waiting.popleft())
                    size += len(batch[-1][0][2])
            if not batch:
                return True
            lines = [line for line, _ in batch]
            try:
                kept = self.loki.push(lines)
            except LokiDown as e:
                with self.lock:
                    self.waiting.extendleft(reversed(batch))
                self.stats.add("loki_errors")
                if not self.down:  # said once, not every 10 seconds
                    print(f"syslog lines are waiting: {e}", flush=True)
                self.down = True
                return False
            if self.down:
                print("Loki is back, sending the syslog lines that waited", flush=True)
                self.down = False
            if kept:
                self.stats.received(lines)
            self.stats.masked(sum((f for _, f in batch), collections.Counter()))

    def run(self):
        while True:
            time.sleep(1 if self.flush() else 10)


def syslog_servers(port, allowed, queue, stats):
    """A TCP and a UDP server for syslog on the same port."""
    def ok(address):
        if any(ipaddress.ip_address(address) in net for net in allowed):
            return True
        stats.add("turned_away")
        return False

    class Stream(socketserver.StreamRequestHandler):
        timeout = 900  # senders keep the connection open; drop it after 15 minutes of silence

        def handle(self):
            if ok(self.client_address[0]):
                try:
                    for message in syslog_frames(self.rfile):
                        queue.add(message, self.client_address[0])
                except OSError:  # the sender went away or went quiet; it connects again
                    pass

    class Datagram(socketserver.BaseRequestHandler):
        def handle(self):
            if ok(self.client_address[0]):
                queue.add(self.request[0], self.client_address[0])

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    tcp = socketserver.ThreadingTCPServer(("", port), Stream)
    tcp.daemon_threads = True
    return tcp, socketserver.UDPServer(("", port), Datagram)


def main():
    env = os.environ
    allowed = [ipaddress.ip_network(n.strip()) for n in env.get("ALLOWED_NETWORKS", "192.168.0.0/24").split(",")]
    stats = Stats()
    loki = Loki(env.get("LOKI_URL", "http://loki:3100"), stats)
    port = int(env.get("PORT", "19532"))
    print(f"listening on {port}, storing in {loki.url}, accepting {', '.join(map(str, allowed))}", flush=True)
    if syslog_port := int(env.get("SYSLOG_PORT", "1514")):
        syslog_allowed = [ipaddress.ip_network(n.strip()) for n in env.get("SYSLOG_ALLOWED", "192.168.0.0/24").split(",")]
        queue = SyslogQueue(loki, stats)
        for server in syslog_servers(syslog_port, syslog_allowed, queue, stats):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        threading.Thread(target=queue.run, daemon=True).start()
        print(f"syslog on {syslog_port} (TCP and UDP), accepting {', '.join(map(str, syslog_allowed))}", flush=True)
    ThreadingHTTPServer(("", port), handler(loki, stats, allowed)).serve_forever()


if __name__ == "__main__":
    main()
