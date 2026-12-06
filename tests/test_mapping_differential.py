"""Synthetic Windows XML and equivalent offline observations."""

import json
from collections import Counter
from collections.abc import Generator
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from threading import Event
from typing import Any

import pytest

from humohunt.data.model import NormalizedEvent
from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.data.streaming import stream_windows_ndjson
from humohunt.privacy import PrivacyMode
from humohunt.sensor import PROVIDERS, collect
from humohunt.windows_subscription import CHANNELS

SYSMON = next(iter(CHANNELS))
CASES = [
    (SYSMON, 1, {"Image": "fixture.exe", "ProcessId": "42", "CommandLine": "x --password secret"}),
    (SYSMON, 3, {"SourceIp": "127.0.0.1", "DestinationPort": "443", "Initiated": "true"}),
    (SYSMON, 5, {"Image": "fixture.exe", "ProcessId": "42"}),
    (SYSMON, 10, {"SourceProcessId": "42", "TargetProcessId": "43"}),
    (SYSMON, 11, {"TargetFilename": "fixture.exe", "ProcessId": "42"}),
    (SYSMON, 22, {"QueryName": "example.test", "ProcessId": "42"}),
    ("Security", 1102, {"SubjectUserSid": "S-1-5-18", "SubjectUserName": "fixture"}),
    ("Security", 4624, {"TargetUserName": "fixture", "LogonType": "3"}),
    ("Security", 4625, {"TargetUserName": "fixture", "Status": "0xc000006d"}),
    ("Security", 4688, {"NewProcessName": "fixture.exe", "NewProcessId": "0x42"}),
    ("Security", 4689, {"ProcessName": "fixture.exe", "ProcessId": "0x42"}),
]


@pytest.mark.parametrize("channel,code,fields", CASES)
@pytest.mark.parametrize("mode", list(PrivacyMode))
def test_mapping_parity(
    tmp_path: Path, channel: str, code: int, fields: dict[str, str], mode: PrivacyMode
) -> None:
    provider = "Microsoft-Windows-Eventlog" if code == 1102 else PROVIDERS[channel]
    timestamp = "2020-01-01T00:00:00+00:00"
    if code == 1102:
        data = "".join(f"<{key}>{value}</{key}>" for key, value in fields.items())
        payload = (
            '<UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">'
            f"{data}</LogFileCleared></UserData>"
        )
    else:
        data = "".join(f'<Data Name="{key}">{value}</Data>' for key, value in fields.items())
        payload = f"<EventData>{data}</EventData>"
    xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        f'<Provider Name="{provider}"/><EventID>{code}</EventID><Version>0</Version>'
        f"<Channel>{channel}</Channel><EventRecordID>42</EventRecordID><Computer>fixture</Computer>"
        f'<TimeCreated SystemTime="{timestamp}"/></System>{payload}</Event>'
    )
    record = {
        **fields,
        "Channel": channel,
        "EventID": code,
        "Version": "0",
        "EventRecordID": 42,
        "TimeCreated": timestamp,
        "SourceName": provider,
        "Hostname": "fixture",
    }
    line = json.dumps(record).encode() + b"\n"

    def source(
        channel: str, position: str | None, stop: Event
    ) -> Generator[tuple[str, str], None, None]:
        yield xml, "position"

    output: list[dict[str, Any]] = []
    collect(
        channel,
        tmp_path / "bookmark",
        mode,
        Event(),
        output.append,
        counts=Counter(),
        source=source,
    )
    assert output[0]["status"] == "accepted"
    live = NormalizedEvent.model_validate(output[0]["event"])
    ingest = datetime.fromisoformat(output[0]["collected_at"]).astimezone(UTC)
    batch = normalize_windows_ndjson(
        BytesIO(line), source=channel, tenant_id="local", ingest_time=ingest, privacy_mode=mode
    )
    streamed: list[Any] = []
    stream_windows_ndjson(
        BytesIO(line),
        lambda _, item: streamed.append(item),
        source=channel,
        tenant_id="local",
        ingest_time=ingest,
        privacy_mode=mode,
    )
    assert batch.events == streamed
    assert batch.events[0].ocsf == live.ocsf
    assert live.ocsf is not None
    assert batch.events[0].quality == live.quality
    assert batch.events[0].event_time == live.event_time

    assert live.quality is not None
    if "CommandLine" in fields:
        assert live.quality.field_actions["CommandLine"] == (
            "removed" if mode is PrivacyMode.STRICT else "redacted"
        )
    if mode is PrivacyMode.STRICT:
        assert live.quality.field_actions["Hostname"] == "removed"
