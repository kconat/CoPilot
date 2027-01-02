# FortiGate blocklist from approved AI reports

An analyst approves a Talon report in CoPilot (thumbs-up) → CoPilot posts it here → the report's
bad public IPs go into `blocklist.txt` → uploaded to a webspace over SFTP → the FortiGate reads it
as an external threat feed.

An IP is added only when **all** of these hold:

- the report was reviewed with a thumbs-up and nobody gave it a thumbs-down, for a customer in `CUSTOMERS`;
- it is one of the report's IP indicators, with the verdict `malicious`, or the recommended
  actions plainly say to block it ("Block 45.0.0.1 at the firewall") and its verdict isn't `clean`;
- it is a public address outside `NEVER_BLOCK`.

With `BLOCK_IOCS=all` the thumbs-up is enough: every public IP among the report's indicators is added,
except one rated `clean` or in `NEVER_BLOCK`. A report can also list a victim's or a shared address, so
read its IOCs first and keep `NEVER_BLOCK` complete.

It leaves the list after `TTL_DAYS`, unless another approved report names it again. A thumbs-down
given later doesn't take it off: use `remove`.

## Install (on the CoPilot host)

```bash
cp .env.example .env && chmod 600 .env     # fill it in
mkdir -p ssh && ssh-keygen -t ed25519 -N '' -C fortigate-blocklist -f ssh/id_ed25519
ssh-keyscan -p 22 webspace.example.com > ssh/known_hosts   # compare with the host's published fingerprint
chown -R 10001 ssh && chmod 700 ssh && chmod 600 ssh/id_ed25519
docker compose up -d --build && docker compose logs -f
```

Add `ssh/id_ed25519.pub` to the webspace's SSH keys. The folder in `SFTP_PATH` must exist.
The network is `copilot_default`; change it in `docker-compose.yml` if CoPilot's has another name.

## CoPilot: an internal route

*Notifications → Internal Routes → Add route*: trigger **An AI report is reviewed**, minimum
severity *Informational and above*, channel **Webhook**, URL `http://fortigate-blocklist:8080/`,
header `Authorization: Bearer <WEBHOOK_TOKEN>`, **Include full AI report** on, no template. It must
be an internal route: a customer route doesn't carry the review's verdict, so nothing is blocked.

## Automatic blocking (optional)

With `AUTO_BLOCK=observe` or `block`, a new alert's source IP is looked up at AbuseIPDB (only the IP is
sent) and blocked for `TTL_DAYS`, without a review, when its score is at least `AUTO_MIN_SCORE`, at least
`AUTO_MIN_REPORTERS` people reported it in 90 days, AbuseIPDB doesn't whitelist it, and it is public and
outside `NEVER_BLOCK`. At most `AUTO_MAX_PER_HOUR` IPs an hour. Start with `observe`, read what it would
have blocked (`blocklist.py auto`), then change it to `block`.

It needs a **customer** route (*Customers → customer → Notifications*; internal routes don't offer the
trigger), one per customer: trigger **An alert is created**, the same URL and header, **Include
full AI report** off, and this custom template:

```jinja
{"schema": "fortigate-blocklist.alert.v1", "customer_code": {{ customer_code | tojson }}, "alert_id": {{ entity_id }}, "source_ip": {{ context.source_ip | tojson }}}
```

- `context.source_ip` needs a CoPilot from January 2027 or later; before it, every alert has "no source IP".
- CoPilot notifies once per alert. While an alert is open, later events with the same title join it, and
  their source IPs aren't looked up: close handled alerts.
- An IP you `remove` comes back with its next alert. To keep it off, add it to `NEVER_BLOCK`.

## FortiGate

```
config system external-resource
    edit "copilot-blocklist"
        set type address
        set resource "https://webspace.example.com/CHANGE-ME/blocklist.txt"
        set refresh-rate 5
    next
end
```

Use it as the source (inbound) or destination (outbound) of a deny policy above the allow rules.
Start with logging only, and protect the file: it shows what you block.

## Day to day

```bash
docker compose exec fortigate-blocklist python /app/blocklist.py list
docker compose exec fortigate-blocklist python /app/blocklist.py auto    # what the automatic blocking chose
docker compose exec fortigate-blocklist python /app/blocklist.py remove 45.0.0.1
docker compose exec fortigate-blocklist python /app/blocklist.py add 45.0.0.0/24
docker compose exec fortigate-blocklist python /app/blocklist.py add 45.0.0.1 forever   # or 12h, 7d
```

Without a duration `TTL_DAYS` applies (days, or `forever`), and never shortens a longer block. With one,
the entry ends exactly then, an existing one too.

By hand you can add networks too, up to /16 (IPv6: /48); a report only ever adds single addresses.
A network that overlaps `NEVER_BLOCK` is refused, and isn't published if the overlap comes later.

A change is uploaded within a minute; a failed upload is tried again every minute.

Tests: `python3 -m unittest` in this folder.
