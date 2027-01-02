"""Turns AI reports an analyst approved in CoPilot into an IP list a FortiGate can read.

CoPilot posts the "An AI report is reviewed" notification here. Each public IP the approved
report calls malicious, or recommends blocking, goes into blocklist.txt (one IP a line), which
is uploaded over SFTP. Entries expire. Standard library only; see README.md.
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
from http.server import BaseHTTPRequestHandler
from http.server import ThreadingHTTPServer
from pathlib import Path

SCHEMA = "copilot.notification.v1"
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


class Blocklist:
    def __init__(self, data_dir, ttl=30 * 86400, max_entries=5000, never_block=()):
        self.file = Path(data_dir) / "blocklist.txt"
        self.db = Path(data_dir) / "blocklist.db"
        self.ttl = ttl
        self.max_entries = max_entries
        self.never_block = list(never_block)
        with self._connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS ip (ip TEXT PRIMARY KEY, source TEXT, added REAL, expires REAL)")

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


def make_handler(blocklist, token, customers, wake, approval_is_enough=False):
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
            ips, skipped = ips_to_block(payload, customers, blocklist.never_block, approval_is_enough)
            if skipped:
                log.info("ignored: %s", skipped)
                return self.answer(200, added=[], ignored=skipped)
            source = f"{payload['customer_code']} alert {payload.get('alert_id')}"
            new = blocklist.add(ips, source)
            log.info("%s: %s to block, new: %s", source, len(ips), ", ".join(new) or "none")
            wake.set()
            self.answer(200, added=new)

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


def serve():
    token, customers = os.environ.get("WEBHOOK_TOKEN", ""), split(os.environ.get("CUSTOMERS"))
    target, remote_path = os.environ.get("SFTP_TARGET", ""), os.environ.get("SFTP_PATH", "")
    if len(token) < 32 or not customers or not target or not remote_path:
        sys.exit("Set WEBHOOK_TOKEN (at least 32 characters), CUSTOMERS, SFTP_TARGET and SFTP_PATH")
    block_iocs = os.environ.get("BLOCK_IOCS") or "recommended"
    if block_iocs not in ("recommended", "all"):
        sys.exit("BLOCK_IOCS is recommended or all")
    blocklist, wake = from_env(), threading.Event()

    def send(path):
        upload(path, target, remote_path, os.environ.get("SFTP_PORT") or "22")

    threading.Thread(target=publish_forever, args=(blocklist, send, wake), daemon=True).start()
    log.info("listening on 8080 for %s, BLOCK_IOCS=%s", ", ".join(customers), block_iocs)
    handler = make_handler(blocklist, token, customers, wake, block_iocs == "all")
    ThreadingHTTPServer(("0.0.0.0", 8080), handler).serve_forever()


def main(args):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if args == ["serve"]:
        return serve()
    if args == ["list"]:
        for ip, source, _, expires in from_env().entries():
            print(f"{ip}\t{source}\t{until(expires)}")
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
    sys.exit("Usage: blocklist.py serve | list | add IP[/PREFIX] [12h | 7d | forever] | remove IP[/PREFIX]")


if __name__ == "__main__":
    main(sys.argv[1:])
