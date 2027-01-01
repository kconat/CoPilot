"""Turns AI reports an analyst approved in CoPilot into an IP list a FortiGate can read.

CoPilot posts the "An AI report is reviewed" notification here. Each public IP the approved
report calls malicious, or recommends blocking, goes into blocklist.txt (one IP a line), which
is uploaded over SFTP. Entries expire. Standard library only; see README.md.
"""

import hmac
import ipaddress
import json
import logging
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


def parse_ip(text):
    """The address `text` is, `[.]` read as `.`; None for anything else."""
    try:
        ip = ipaddress.ip_address(str(text).strip().replace("[.]", "."))
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def refusal(ip, never_block):
    """Why `ip` may never be on the list, or None."""
    if not ip.is_global or ip.is_multicast or getattr(ip, "scope_id", None):
        return "not a public address"
    for network in never_block:
        if ip.version == network.version and ip in network:
            return f"protected by NEVER_BLOCK ({network})"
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
    def __init__(self, data_dir, ttl_days=30, max_entries=5000, never_block=()):
        self.file = Path(data_dir) / "blocklist.txt"
        self.db = Path(data_dir) / "blocklist.db"
        self.ttl = ttl_days * 86400
        self.max_entries = max_entries
        self.never_block = list(never_block)
        with self._connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS ip (ip TEXT PRIMARY KEY, source TEXT, added REAL, expires REAL)")

    def _connect(self):
        return sqlite3.connect(self.db, timeout=10)

    def add(self, ips, source):
        """Adds each IP, or renews it. Returns the ones that were new."""
        now, new = time.time(), []
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            count = db.execute("SELECT COUNT(*) FROM ip WHERE expires > ?", (now,)).fetchone()[0]
            for ip in map(str, ips):
                known = db.execute("SELECT 1 FROM ip WHERE ip = ? AND expires > ?", (ip, now)).fetchone()
                if not known and count >= self.max_entries:
                    log.error("list is full (%s entries): %s not added", self.max_entries, ip)
                    continue
                db.execute("INSERT OR REPLACE INTO ip VALUES (?, ?, ?, ?)", (ip, source, now, now + self.ttl))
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
        rows = [row for row in rows if refusal(ipaddress.ip_address(row[0]), self.never_block) is None]
        return sorted(rows, key=lambda row: (ipaddress.ip_address(row[0]).version, int(ipaddress.ip_address(row[0]))))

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


def from_env():
    never_block = [ipaddress.ip_network(n, strict=False) for n in split(os.environ.get("NEVER_BLOCK"))]
    return Blocklist(
        os.environ.get("DATA_DIR", "/data"),
        int(os.environ.get("TTL_DAYS") or 30),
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
            print(f"{ip}\t{source}\tuntil {time.strftime('%Y-%m-%d', time.gmtime(expires))}")
        return None
    if len(args) == 2 and args[0] in ("add", "remove"):
        ip, blocklist = parse_ip(args[1]), from_env()
        if ip is None:
            sys.exit("Not an IP address")
        if args[0] == "remove":
            print("removed" if blocklist.remove(ip) else "was not on the list")
            return None
        why = refusal(ip, blocklist.never_block)
        if why:
            sys.exit(f"Not added: {why}")
        print("added" if blocklist.add([ip], "manual") else "already on the list (or the list is full)")
        return None
    sys.exit("Usage: blocklist.py serve | list | add IP | remove IP")


if __name__ == "__main__":
    main(sys.argv[1:])
