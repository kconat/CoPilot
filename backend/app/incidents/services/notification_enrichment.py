"""Shared helpers for enriching CoPilot → Shuffle notification payloads.

Both the automatic alert path (`app/incidents/services/incident_alert.py`) and
the analyst-driven case path (`app/incidents/services/incident_case.py`) send
payloads to a customer's Shuffle workflow. Downstream consumers (Teams Adaptive
Cards, ticketing) benefit from a couple of normalized fields that neither path
guaranteed before — a numeric `rule_level` and a human-readable `severity`
label. Keeping the derivation here means both paths map identically. See
GitHub issue #980.
"""

import unicodedata
from typing import Any
from typing import Dict
from typing import Optional
from typing import Tuple


def extract_rule_level(context: Optional[dict]) -> Optional[int]:
    """Pull the Wazuh rule level (1-15) out of an alert context dict.

    Tries the Graylog-flat convention (`rule_level`) first, then the nested
    Wazuh-vanilla shape (`rule.level`). Returns None when neither is present or
    the value can't be coerced to an int, so callers can leave the field null
    rather than guess.
    """
    if not context:
        return None

    candidate: Any = context.get("rule_level")
    if candidate is None:
        rule = context.get("rule")
        if isinstance(rule, dict):
            candidate = rule.get("level")

    if candidate is None:
        return None

    try:
        return int(candidate)
    except (TypeError, ValueError):
        return None


def severity_from_rule_level(rule_level: Optional[int]) -> Optional[str]:
    """Map a Wazuh rule level to a normalized severity label.

    | rule_level | severity  |
    |------------|-----------|
    | 12-15      | Critical  |
    | 8-11       | High      |
    | 4-7        | Medium    |
    | 1-3        | Low       |

    Returns None when `rule_level` is None so downstream tools can distinguish
    "no level available" from a real severity band.
    """
    if rule_level is None:
        return None
    if rule_level >= 12:
        return "Critical"
    if rule_level >= 8:
        return "High"
    if rule_level >= 4:
        return "Medium"
    return "Low"


#: What a new alert's notification template can read from the alert's event, as `context.<name>`:
#: the first of the source fields that has a value. Written the way Wazuh nests them; Graylog's flat
#: form (`data.srcip` -> `data_srcip`) is read first. A fixed list, so nothing else in an event can
#: reach a customer's channel.
NOTIFICATION_FIELDS: Dict[str, Tuple[str, ...]] = {
    "event_time": ("timestamp_utc", "timestamp"),
    "rule_id": ("rule.id",),
    "rule_groups": ("rule.groups",),
    "mitre_id": ("rule.mitre.id",),
    "mitre_tactic": ("rule.mitre.tactic",),
    "mitre_technique": ("rule.mitre.technique",),
    "agent_ip": ("agent.ip",),
    "source_ip": ("data.srcip", "data.src_ip", "data.win.eventdata.ipAddress", "data.win.eventdata.sourceIp"),
    "destination_ip": ("data.dstip", "data.dest_ip", "data.win.eventdata.destinationIp"),
    "user": ("data.dstuser", "data.srcuser", "data.win.eventdata.targetUserName", "data.win.eventdata.user"),
    "url": ("data.url",),
    "process": ("data.win.eventdata.image", "data.audit.exe"),
    "command_line": ("data.win.eventdata.commandLine",),
    "file_path": ("syscheck.path", "data.win.eventdata.targetFilename"),
    "log_location": ("location",),
    "full_log": ("full_log",),
}

#: Only Wazuh's web access log decoder puts these in `protocol` and `id`; elsewhere they mean other things.
WEB_ACCESS_FIELDS: Dict[str, Tuple[str, ...]] = {
    "http_method": ("data.protocol",),
    "http_status": ("data.id",),
}

#: The event is stored with the queued notification, so each value is bounded.
MAX_FIELD_CHARS = 500
MAX_FULL_LOG_CHARS = 2000


def _source_value(source: dict, path: str) -> Any:
    """`path` in an event: its flat Graylog name, else Wazuh's nested objects."""
    flat = source.get(path.replace(".", "_"))
    if flat not in (None, "", []):
        return flat
    value: Any = source
    for part in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def _field_text(value: Any, limit: int) -> str:
    """A value as bounded text without control, invisible or unencodable characters; "" for an object."""
    if isinstance(value, (list, tuple)):
        value = ", ".join(str(item) for item in value if isinstance(item, (str, int, float)))
    if not isinstance(value, (str, int, float)):
        return ""
    # Cut before the clean-up too: it reads every character, and a log line can be very long.
    text = str(value)[: limit * 2]
    text = "".join(c for c in text if c in "\n\t" or unicodedata.category(c) not in {"Cc", "Cf", "Cs"}).strip()
    return text if len(text) <= limit else f"{text[: limit - 1]}…"


def notification_fields(source: Optional[dict]) -> Dict[str, str]:
    """The fields of an alert's event its notification may show, leaving out those it doesn't have.

    Whoever can make a monitored host log a line chooses these values: they are plain text, never markup.
    """
    if not source:
        return {}
    wanted = dict(NOTIFICATION_FIELDS)
    if _source_value(source, "decoder.name") == "web-accesslog":
        wanted.update(WEB_ACCESS_FIELDS)
    found: Dict[str, str] = {}
    for name, paths in wanted.items():
        limit = MAX_FULL_LOG_CHARS if name == "full_log" else MAX_FIELD_CHARS
        for path in paths:
            text = _field_text(_source_value(source, path), limit)
            if text:
                found[name] = text
                break
    return found
