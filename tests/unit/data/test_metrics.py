"""The two ingestion metrics are defined precisely and never conflated."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime

from huntagent.data.pipeline import normalize_windows_ndjson

SYSMON = "Microsoft-Windows-Sysmon/Operational"
SYSMON_1 = {"EventID": 1, "Channel": SYSMON, "Hostname": "h", "ProcessId": "1",
            "UtcTime": "2020-10-19 02:56:14.283", "Image": "C:\\a.exe"}  # fmt: skip
SYSMON_7 = {"EventID": 7, "Channel": SYSMON, "Hostname": "h",
            "UtcTime": "2020-10-19 02:56:15.000", "ImageLoaded": "C:\\x.dll"}  # fmt: skip


def test_parse_rate_and_ocsf_mapping_rate_are_distinct() -> None:
    lines = [
        json.dumps(SYSMON_1),
        json.dumps(SYSMON_1),  # exact duplicate: parsed, counted once
        json.dumps(SYSMON_7),  # valid but not mapped to OCSF
        json.dumps(dict(SYSMON_7, ImageLoaded="C:\\y.dll")),
        "{broken json",  # quarantined: not parsed
        "",  # blank: not a record
    ]
    r = normalize_windows_ndjson(
        io.BytesIO("\n".join(lines).encode()), source="t", tenant_id="t",
        ingest_time=datetime(2026, 1, 1, tzinfo=UTC),
    )  # fmt: skip
    assert r.records == 5
    assert len(r.events) == 3 and r.duplicate_count == 1 and len(r.quarantine) == 1
    assert r.parse_rate == 4 / 5  # 3 unique + 1 recognized duplicate, of 5 records
    assert r.ocsf_mapped == 1
    assert r.ocsf_mapping_rate == 1 / 3  # of unique events, duplicates counted once
    assert sum(r.unmapped_by_code.values()) == 2


def test_empty_input_rates() -> None:
    r = normalize_windows_ndjson(io.BytesIO(b""), source="t", tenant_id="t")
    assert r.parse_rate == 1.0 and r.ocsf_mapping_rate == 0.0
