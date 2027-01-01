"""What a new alert's event says, in its notification's template (`context.source_ip` and the like).

No database, no network.
"""

import json
import os
import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock
from unittest.mock import patch

import pytest

os.environ.setdefault("JWT_SECRET", "test-only-secret-not-the-compromised-default")

import app.incidents.services.incident_alert as incident_alert  # noqa: E402
import app.notifications.services.notifications as svc  # noqa: E402
from app.incidents.services.notification_enrichment import (  # noqa: E402
    MAX_FULL_LOG_CHARS,
)
from app.incidents.services.notification_enrichment import (  # noqa: E402
    NOTIFICATION_FIELDS,
)
from app.incidents.services.notification_enrichment import (  # noqa: E402
    WEB_ACCESS_FIELDS,
)
from app.incidents.services.notification_enrichment import (  # noqa: E402
    notification_fields,
)
from app.notifications.services.event_builders import alert_created_event  # noqa: E402
from app.notifications.services.rendering import render  # noqa: E402

WEB = {
    "timestamp": "2027-01-01 19:13:49.629",
    "timestamp_utc": "2027-01-01T19:13:48.649+0000",
    "agent_name": "web-01",
    "agent_ip": "192.0.2.3",
    "data_id": "403",
    "data_protocol": "GET",
    "data_srcip": "203.0.113.10",
    "data_url": "/?q=PROBE",
    "decoder_name": "web-accesslog",
    "full_log": '203.0.113.10 - - "GET /?q=PROBE HTTP/1.1" 403',
    "location": "/var/log/apache2/access.log",
    "rule_description": "Probe",
    "rule_groups": "web, accesslog",
    "rule_id": "213007",
    "rule_level": 12,
    "rule_mitre_id": "T1595.002, T1190",
    "rule_mitre_tactic": "Reconnaissance, Initial Access",
}


def test_a_web_alert_gives_its_fields():
    fields = notification_fields(WEB)
    assert fields["event_time"] == "2027-01-01T19:13:48.649+0000"
    assert (fields["source_ip"], fields["url"]) == ("203.0.113.10", "/?q=PROBE")
    assert (fields["http_method"], fields["http_status"]) == ("GET", "403")
    assert (fields["rule_id"], fields["mitre_id"]) == ("213007", "T1595.002, T1190")
    assert "command_line" not in fields


def test_nested_wazuh_fields_are_read_too():
    nested = {"rule": {"id": 5710, "mitre": {"id": ["T1110", "T1078"]}}, "data": {"srcip": "203.0.113.9"}}
    assert notification_fields(nested) == {"rule_id": "5710", "mitre_id": "T1110, T1078", "source_ip": "203.0.113.9"}


def test_status_and_method_only_come_from_a_web_access_log():
    fields = notification_fields({**WEB, "decoder_name": "suricata"})
    assert "http_method" not in fields and "http_status" not in fields


def test_values_are_bounded_and_cleaned():
    fields = notification_fields({"full_log": "a" * 100_000, "data_url": "/x\u202egnp\x00\ud800", "data_srcip": {"a": 1}})
    assert len(fields["full_log"]) == MAX_FULL_LOG_CHARS
    assert fields["url"] == "/xgnp"
    assert "source_ip" not in fields
    assert notification_fields(None) == {}


@pytest.mark.asyncio
async def test_ingest_fills_them_and_no_other_receiver_gets_them():
    names = SimpleNamespace(
        field_names=["rule_mitre_id"],
        asset_name="agent_name",
        timefield_name="timestamp_utc",
        alert_title_name="rule_description",
        ioc_field_names=[],
    )
    with patch.object(incident_alert, "get_all_field_names", AsyncMock(return_value=names)), patch.object(
        incident_alert,
        "build_ioc_payload",
        AsyncMock(return_value=None),
    ):
        payload = await incident_alert.build_alert_payload("wazuh", "i", "1", dict(WEB), None)
    assert payload.notification_fields == notification_fields(WEB)
    assert "notification_fields" not in payload.model_dump()


def _event(**extra):
    return alert_created_event(alert_id=1, customer_code="A", alert_title="Probe", rule_level=12, **extra)


def test_a_template_reads_them_and_a_missing_one_is_empty():
    event = _event(source="wazuh", fields=notification_fields({**WEB, "data_url": '/"<!channel>'}))
    out = render('{"text": {{ (context.source_ip ~ context.url ~ context.command_line) | tojson }}}', event)
    assert json.loads(out) == {"text": '203.0.113.10/"<!channel>'}


def test_the_default_body_stays_as_it_was_and_fields_never_replace_the_alerts_own():
    assert svc._format_default_body(_event(fields=notification_fields(WEB))) == svc._format_default_body(_event())
    assert _event(fields={"alert_name": "x", "rule_level": "1"}).context["rule_level"] == 12


def test_the_editor_and_the_docs_list_every_field():
    root = Path(__file__).resolve().parents[2]
    editor = (root / "frontend/src/components/notifications/templateVariables.ts").read_text()
    block = editor.split("const ALERT_EVENT_VARIABLES")[1].split("\n]")[0]
    expected = {"source", *NOTIFICATION_FIELDS, *WEB_ACCESS_FIELDS}
    assert set(re.findall(r'name: "context\.(\w+)"', block)) == expected
    docs = (root / "docs/user/notifications.md").read_text()
    assert not [name for name in expected if f"{{{{ context.{name} }}}}" not in docs]
