"""Turns AI reports an analyst approved in CoPilot into an IP list a FortiGate can read.

CoPilot posts the "An AI report is reviewed" notification here. Each public IP the approved
report calls malicious, or recommends blocking, goes into blocklist.txt (one IP a line), which
is uploaded over SFTP. Entries expire. With AUTO_BLOCK, a new alert's source IP is looked up at
AbuseIPDB and blocked without a review. Standard library only; see README.md.
"""

import hmac
import ipaddress
import json
import logging
import math
import os
import re
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler
from http.server import ThreadingHTTPServer
from pathlib import Path

SCHEMA = "copilot.notification.v1"
# What the template of the "An alert is created" route sends (README.md).
AUTO_SCHEMA = "fortigate-blocklist.alert.v1"
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
MAX_BODY_BYTES = 4 * 1024 * 1024
RETRY_SECONDS = 60
# The widest network a person may add, by IP version. A report only ever adds single addresses.
WIDEST = {4: 16, 6: 48}
CANDIDATE = re.compile(r"(?<![\w.:])[0-9A-Fa-f:.\[\]]{3,}(?![\w:])")
BLOCK_WORDS = re.compile(r"\b(block\w*|deny|denylist\w*|blacklist\w*|blocklist\w*|sperr\w*|blockier\w*)\b", re.IGNORECASE)
# A line that also says one of these is never read as a recommendation to block.
NEGATIONS = re.compile(
    r"\b(not|no|never|don'?t|avoid|without|unless|if|unblock\w*|allow\w*|whitelist\w*|nicht|kein\w*|ohne|falls|wenn|entsperr\w*)\b",
    re.IGNORECASE,
)

log = logging.getLogger("blocklist")


def split(value):
    return [part.strip() for part in (value or "").split(",") if part.strip()]


def parse_duration(text):
    """Seconds of `12h`, `7d`, `7` (days) or `forever` (infinity); None for anything else."""
    if text == "forever":
        return math.inf
    match = re.fullmatch(r"([1-9][0-9]{0,4})([hd]?)", text, re.ASCII)
    return int(match[1]) * (3600 if match[2] == "h" else 86400) if match else None


def parse_ip(text):
    """The address `text` is, `[.]` read as `.`; None for anything else."""
    try:
        ip = ipaddress.ip_address(str(text).strip().replace("[.]", "."))
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def parse_target(text):
    """The address or network `text` is (45.0.0.1/24 is read as 45.0.0.0/24); None for anything else."""
    if "/" not in text:
        return parse_ip(text)
    try:
        network = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None
    return network.network_address if network.num_addresses == 1 else network


def refusal(target, never_block):
    """Why an address or network may never be on the list, or None."""
    if getattr(target, "scope_id", None):
        return "not a public address"
    network = ipaddress.ip_network(target)
    widest = WIDEST[network.version]
    if network.prefixlen < widest:
        return f"wider than /{widest}"
    # Judged piece by piece: is_global looks only at a network's first and last address.
    pieces = network.subnets(new_prefix=24) if network.version == 4 and network.prefixlen < 24 else [network]
    for piece in pieces:
        if not (piece[0].is_global and piece[-1].is_global) or piece[0].is_multicast:
            return "not a public address"
    for protected in never_block:
        if network.version == protected.version and network.overlaps(protected):
            return f"protected by NEVER_BLOCK ({protected})"
    return None


def recommended_ips(text):
    """IPs on lines of the recommended actions that plainly say to block them."""
    found = set()
    for line in re.split(r"[\n;]|(?<=[a-z\]\d])\.\s", text or ""):
        if BLOCK_WORDS.search(line) and not NEGATIONS.search(line):
            found.update(ip for ip in (parse_ip(m.strip(".:")) for m in CANDIDATE.findall(line)) if ip)
    return found


def ips_to_block(payload, customers, never_block, approval_is_enough=False):
    """The IPs of an approved report to block: (list, reason nothing may be read).

    With `approval_is_enough` (BLOCK_IOCS=all) every IP indicator not rated clean is blocked;
    without it, only a malicious one or one the recommended actions plainly say to block.
    """
    if not isinstance(payload, dict) or payload.get("schema") != SCHEMA:
        return [], "not a CoPilot v1 notification"
    if payload.get("customer_code") not in customers:
        return [], "customer not in CUSTOMERS"
    report = payload.get("ai_report")
    if not isinstance(report, dict):
        return [], "no ai_report (is 'Include full AI report' on?)"
    # Filled in only for "An AI report is reviewed" on an internal route: nothing else ever blocks.
    verdict, rejected = report.get("review_verdict"), report.get("review_rejected")
    if rejected is None:
        return [], "no review verdict: the CoPilot route is a customer route, it must be an internal one"
    if verdict != "up" or rejected is not False:
        given = {"up": "thumbs-up", "down": "thumbs-down"}.get(verdict, "no verdict")
        return [], f"not approved: this review is {given}, a thumbs-down on the report: {'yes' if rejected else 'no'}"

    recommended = recommended_ips(report.get("recommended_actions"))
    chosen = []
    for ioc in report.get("iocs") or []:
        if not isinstance(ioc, dict) or ioc.get("type") != "ip" or ioc.get("truncated"):
            continue
        ip = parse_ip(ioc.get("value"))
        verdict = ioc.get("verdict")
        if ip is None:
            continue
        if not (verdict == "malicious" or ((approval_is_enough or ip in recommended) and verdict != "clean")):
            why = "clean" if verdict == "clean" else "not malicious, and the recommended actions don't plainly say to block it"
            log.info("alert %s: %s left out: %s", payload.get("alert_id"), ip, why)
            continue
        why = refusal(ip, never_block)
        if why:
            log.warning("alert %s: %s left out: %s", payload.get("alert_id"), ip, why)
        elif ip not in chosen:
            chosen.append(ip)
    return chosen, None


def ask_abuseipdb(ip, key):
    """AbuseIPDB's (score, distinct reporters, whitelisted) for the last 90 days. Raises when it can't say."""
    query = urllib.parse.urlencode({"ipAddress": str(ip), "maxAgeInDays": 90})
    request = urllib.request.Request(f"{ABUSEIPDB_URL}?{query}", headers={"Key": key, "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=5) as answer:
        data = json.loads(answer.read(1024 * 1024))["data"]
    return int(data["abuseConfidenceScore"]), int(data["numDistinctUsers"]), data.get("isWhitelisted") is True


class AutoBlock:
    """Blocks a new alert's source IP when AbuseIPDB's reporters agree on it. `observe` only records it."""

    def __init__(self, blocklist, ask, mode="observe", min_score=90, min_reporters=10, max_per_hour=20):
        self.blocklist, self.ask, self.mode = blocklist, ask, mode
        self.min_score, self.min_reporters, self.max_per_hour = min_score, min_reporters, max_per_hour
        self.lock = threading.Lock()

    def handle(self, payload, customers):
        """(the IPs added, why none was). Raises when AbuseIPDB can't be asked."""
        if self.mode == "off":
            return [], "AUTO_BLOCK is off"
        if payload.get("customer_code") not in customers:
            return [], "customer not in CUSTOMERS"
        ip = parse_ip(payload.get("source_ip"))
        if ip is None:
            return [], "the alert has no source IP"
        why = refusal(ip, self.blocklist.never_block)
        if why:
            return [], f"{ip}: {why}"
        if self.blocklist.holds(ip):
            return [], f"{ip}: already on the list"
        score, reporters, whitelisted = self.ask(ip)
        facts = f"{ip}: AbuseIPDB score {score}, {reporters} reporters"
        if whitelisted or score < self.min_score or reporters < self.min_reporters:
            return [], f"{facts}{', whitelisted' if whitelisted else ''}: not enough to block"
        source = f"auto: {payload['customer_code']} alert {payload.get('alert_id')}, score {score}, {reporters} reporters"
        with self.lock:
            if self.blocklist.decided_since(time.time() - 3600) >= self.max_per_hour:
                log.error("%s: NOT blocked, AUTO_MAX_PER_HOUR (%s) is reached", facts, self.max_per_hour)
                return [], "AUTO_MAX_PER_HOUR is reached"
            new = self.blocklist.add([ip], source) if self.mode == "block" else []
            if self.mode == "block" and not new:
                return [], f"{ip}: the list is full"
            self.blocklist.record(ip, source, "blocked" if new else "would block")
        return new, None if new else f"{facts}: would block (AUTO_BLOCK=observe)"


class Blocklist:
    def __init__(self, data_dir, ttl=30 * 86400, max_entries=5000, never_block=()):
        self.file = Path(data_dir) / "blocklist.txt"
        self.db = Path(data_dir) / "blocklist.db"
        self.ttl = ttl
        self.max_entries = max_entries
        self.never_block = list(never_block)
        with self._connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS ip (ip TEXT PRIMARY KEY, source TEXT, added REAL, expires REAL)")
            db.execute("CREATE TABLE IF NOT EXISTS auto (at REAL, ip TEXT, source TEXT, did TEXT)")

    def _connect(self):
        return sqlite3.connect(self.db, timeout=10)

    def add(self, ips, source, duration=None):
        """Adds each IP, or renews it. Returns the ones that were new.

        `duration` (seconds) sets the end of an entry already listed too. Without it the default
        applies, which never shortens one: an approved report can't undo a longer block.
        """
        now, new = time.time(), []
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            count = db.execute("SELECT COUNT(*) FROM ip WHERE expires > ?", (now,)).fetchone()[0]
            for ip in map(str, ips):
                known = db.execute("SELECT expires FROM ip WHERE ip = ? AND expires > ?", (ip, now)).fetchone()
                expires = now + (self.ttl if duration is None else duration)
                if not known and count >= self.max_entries:
                    log.error("list is full (%s entries): %s not added", self.max_entries, ip)
                    continue
                if known and duration is None and known[0] >= expires:
                    continue
                db.execute("INSERT OR REPLACE INTO ip VALUES (?, ?, ?, ?)", (ip, source, now, expires))
                if not known:
                    count += 1
                    new.append(ip)
        return new

    def remove(self, ip):
        with self._connect() as db:
            return db.execute("DELETE FROM ip WHERE ip = ?", (str(ip),)).rowcount > 0

    def entries(self):
        """What is on the list now: unexpired, and not protected by a NEVER_BLOCK added since."""
        with self._connect() as db:
            rows = db.execute("SELECT ip, source, added, expires FROM ip WHERE expires > ?", (time.time(),)).fetchall()
        rows = [(ipaddress.ip_network(row[0]), row) for row in rows]
        rows = [(network, row) for network, row in rows if refusal(network, self.never_block) is None]
        return [row for _, row in sorted(rows, key=lambda pair: (pair[0].version, pair[0]))]

    def covering(self, target):
        """The listed networks that hold `target`."""
        target = ipaddress.ip_network(target)
        listed = [ipaddress.ip_network(row[0]) for row in self.entries()]
        return [str(n) for n in listed if n.version == target.version and n != target and target.subnet_of(n)]

    def holds(self, ip):
        return any(row[0] == str(ip) for row in self.entries()) or bool(self.covering(ip))

    def record(self, ip, source, did):
        with self._connect() as db:
            db.execute("DELETE FROM auto WHERE at < ?", (time.time() - 90 * 86400,))
            db.execute("INSERT INTO auto VALUES (?, ?, ?, ?)", (time.time(), str(ip), source, did))

    def decided_since(self, start):
        """How many different IPs the automatic blocking chose since `start`."""
        with self._connect() as db:
            return db.execute("SELECT COUNT(DISTINCT ip) FROM auto WHERE at > ?", (start,)).fetchone()[0]

    def decisions(self):
        with self._connect() as db:
            return db.execute("SELECT at, ip, source, did FROM auto ORDER BY at").fetchall()

    def render(self):
        return "".join(f"{row[0]}\n" for row in self.entries())


def upload(path, target, remote_path, port="22", key="/ssh/id_ed25519", known_hosts="/ssh/known_hosts"):
    """Uploads beside the old file, then renames over it: the FortiGate never reads half a list."""
    if not re.fullmatch(r"[A-Za-z0-9._/~-]+", remote_path):
        raise ValueError("SFTP_PATH may hold only letters, digits and . _ / ~ -")
    command = ["sftp", "-q", "-b", "-", "-P", str(port), "-i", key]
    command += ["-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=15"]
    command += ["-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known_hosts}", "--", target]
    batch = f'put "{path}" "{remote_path}.tmp"\nrename "{remote_path}.tmp" "{remote_path}"\n'
    subprocess.run(command, input=batch, text=True, check=True, capture_output=True, timeout=120)


def publish_forever(blocklist, send, wake, retry_seconds=RETRY_SECONDS):
    """Uploads the list whenever it differs from what was last uploaded; a failure is tried again."""
    published = None
    while True:
        try:
            text = blocklist.render()
            if text != published:
                blocklist.file.write_text(text)
                send(blocklist.file)
                published = text
                log.info("published %s address(es)", text.count("\n"))
        except subprocess.CalledProcessError as e:
            log.error("upload failed, trying again in %ss: %s", retry_seconds, (e.stderr or "").strip()[-500:])
        except Exception as e:
            log.error("upload failed, trying again in %ss: %s", retry_seconds, e)
        wake.wait(retry_seconds)
        wake.clear()


def make_handler(blocklist, token, customers, wake, approval_is_enough=False, auto=None):
    class Handler(BaseHTTPRequestHandler):
        timeout = 15

        def answer(self, status, **body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            given = self.headers.get("Authorization", "").encode()
            if not hmac.compare_digest(given, f"Bearer {token}".encode()):
                return self.answer(401, error="unauthorized")
            try:
                size = int(self.headers.get("Content-Length", ""))
            except ValueError:
                size = -1
            if not 0 <= size <= MAX_BODY_BYTES:
                return self.answer(413, error="bad size")
            try:
                payload = json.loads(self.rfile.read(size))
            except ValueError:
                return self.answer(400, error="not JSON")
            if isinstance(payload, dict) and payload.get("schema") == AUTO_SCHEMA:
                return self.alert(payload)
            ips, skipped = ips_to_block(payload, customers, blocklist.never_block, approval_is_enough)
            if skipped:
                log.info("ignored: %s", skipped)
                return self.answer(200, added=[], ignored=skipped)
            source = f"{payload['customer_code']} alert {payload.get('alert_id')}"
            new = blocklist.add(ips, source)
            log.info("%s: %s to block, new: %s", source, len(ips), ", ".join(new) or "none")
            wake.set()
            self.answer(200, added=new)

        def alert(self, payload):
            if auto is None:
                return self.answer(200, added=[], ignored="AUTO_BLOCK is off")
            try:
                new, skipped = auto.handle(payload, customers)
            except Exception as e:
                # CoPilot sends a notification answered 503 again, for about a day.
                log.error("alert %s: AbuseIPDB can't be asked, CoPilot will try again: %s", payload.get("alert_id"), e)
                return self.answer(503, error="AbuseIPDB can't be asked")
            log.info("auto, alert %s: %s", payload.get("alert_id"), skipped or f"blocked {new[0]}")
            if new:
                wake.set()
            self.answer(200, added=new, **({"ignored": skipped} if skipped else {}))

        def log_message(self, *args):
            pass

    return Handler


def until(expires):
    return "forever" if expires == math.inf else time.strftime("until %Y-%m-%d %H:%M UTC", time.gmtime(expires))


def from_env():
    ttl = parse_duration(os.environ.get("TTL_DAYS") or "30")
    if ttl is None:
        sys.exit("TTL_DAYS is a number of days, 12h or forever")
    never_block = [ipaddress.ip_network(n, strict=False) for n in split(os.environ.get("NEVER_BLOCK"))]
    return Blocklist(
        os.environ.get("DATA_DIR", "/data"),
        ttl,
        int(os.environ.get("MAX_ENTRIES") or 5000),
        never_block,
    )


def auto_from_env(blocklist):
    mode, key = os.environ.get("AUTO_BLOCK") or "off", os.environ.get("ABUSEIPDB_KEY", "")
    if mode not in ("off", "observe", "block"):
        sys.exit("AUTO_BLOCK is off, observe or block")
    if mode != "off" and not key:
        sys.exit("AUTO_BLOCK needs ABUSEIPDB_KEY")
    limits = []
    for name, default, highest in (("AUTO_MIN_SCORE", 90, 100), ("AUTO_MIN_REPORTERS", 10, 10000), ("AUTO_MAX_PER_HOUR", 20, 10000)):
        value = os.environ.get(name) or str(default)
        if not re.fullmatch(r"[0-9]{1,5}", value, re.ASCII) or not 1 <= int(value) <= highest:
            sys.exit(f"{name} is a number from 1 to {highest}")
        limits.append(int(value))
    return AutoBlock(blocklist, lambda ip: ask_abuseipdb(ip, key), mode, *limits)


def serve():
    token, customers = os.environ.get("WEBHOOK_TOKEN", ""), split(os.environ.get("CUSTOMERS"))
    target, remote_path = os.environ.get("SFTP_TARGET", ""), os.environ.get("SFTP_PATH", "")
    if len(token) < 32 or not customers or not target or not remote_path:
        sys.exit("Set WEBHOOK_TOKEN (at least 32 characters), CUSTOMERS, SFTP_TARGET and SFTP_PATH")
    block_iocs = os.environ.get("BLOCK_IOCS") or "recommended"
    if block_iocs not in ("recommended", "all"):
        sys.exit("BLOCK_IOCS is recommended or all")
    blocklist, wake = from_env(), threading.Event()
    auto = auto_from_env(blocklist)

    def send(path):
        upload(path, target, remote_path, os.environ.get("SFTP_PORT") or "22")

    threading.Thread(target=publish_forever, args=(blocklist, send, wake), daemon=True).start()
    log.info("listening on 8080 for %s, BLOCK_IOCS=%s, AUTO_BLOCK=%s", ", ".join(customers), block_iocs, auto.mode)
    handler = make_handler(blocklist, token, customers, wake, block_iocs == "all", auto)
    ThreadingHTTPServer(("0.0.0.0", 8080), handler).serve_forever()


def main(args):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if args == ["serve"]:
        return serve()
    if args == ["list"]:
        for ip, source, _, expires in from_env().entries():
            print(f"{ip}\t{source}\t{until(expires)}")
        return None
    if args == ["auto"]:
        for at, ip, source, did in from_env().decisions():
            print(f"{time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(at))}\t{did}\t{ip}\t{source}")
        return None
    if (len(args) == 2 and args[0] in ("add", "remove")) or (len(args) == 3 and args[0] == "add"):
        duration = parse_duration(args[2]) if len(args) == 3 else None
        if len(args) == 3 and duration is None:
            sys.exit("Not a duration: use 12h, 7d or forever")
        target, blocklist = parse_target(args[1]), from_env()
        if target is None:
            sys.exit("Not an IP address or network")
        if args[0] == "remove":
            print(f"{target} removed" if blocklist.remove(target) else f"{target} was not on the list")
            for network in blocklist.covering(target):
                print(f"still blocked by {network}")
            return None
        why = refusal(target, blocklist.never_block)
        if why:
            sys.exit(f"Not added: {why}")
        new = blocklist.add([target], "manual", duration)
        listed = [row for row in blocklist.entries() if row[0] == str(target)]
        if not listed:
            sys.exit("Not added: the list is full")
        print(f"{target} {'added' if new else 'was on the list, now blocked'} {until(listed[0][3])}")
        return None
    sys.exit("Usage: blocklist.py serve | list | auto | add IP[/PREFIX] [12h | 7d | forever] | remove IP[/PREFIX]")


if __name__ == "__main__":
    main(sys.argv[1:])
