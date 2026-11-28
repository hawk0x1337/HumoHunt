"""
Normalization tests on real OTRF Security-Datasets records (tests/fixtures/otrf, MIT license).

Expected values are taken from the raw records (independently of the pipeline under test).
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Any

import pytest

from huntagent.data.model import MappingStatus, NormalizedEvent, TimeBasis
from huntagent.data.ocsf import validate_event
from huntagent.data.pipeline import NormalizationResult, normalize_windows_ndjson

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "otrf"
ALL = sorted(p.stem for p in FIXTURES.glob("*.ndjson"))
INGEST = datetime(2026, 11, 28, tzinfo=UTC)


@cache
def run(name: str) -> NormalizationResult:
    with (FIXTURES / f"{name}.ndjson").open("rb") as f:
        return normalize_windows_ndjson(f, source=name, tenant_id="t1", ingest_time=INGEST)


@cache
def raw_records(name: str) -> list[dict[str, Any]]:
    lines = (FIXTURES / f"{name}.ndjson").read_bytes().split(b"\n")
    return [json.loads(line) for line in lines if line.strip()]


def by_line(name: str) -> dict[int, NormalizedEvent]:
    """line number -> event; exact-duplicate lines resolve to their first occurrence."""
    r = run(name)
    out = {e.line_no: e for e in r.events}
    by_id = {e.event_id: e for e in r.events}
    for event_id, lines in r.duplicates.items():
        for line in lines:
            out[line] = by_id[event_id]
    return out


def test_fixture_manifest_hashes_match() -> None:
    manifest = json.loads((FIXTURES / "MANIFEST.json").read_text(encoding="utf-8"))
    assert set(manifest["files"]) == {f"{n}.ndjson" for n in ALL}
    for file_name, meta in manifest["files"].items():
        digest = hashlib.sha256((FIXTURES / file_name).read_bytes()).hexdigest()
        assert digest == meta["fixture_sha256"], file_name


@pytest.mark.parametrize("name", ALL)
def test_every_line_is_parsed_and_nothing_is_lost(name: str) -> None:
    r = run(name)
    assert r.quarantine == []
    assert r.parse_rate == 1.0
    assert len({e.event_id for e in r.events}) == len(r.events)  # evidence IDs are unique
    lines = [ln.rstrip(b"\r") for ln in (FIXTURES / f"{name}.ndjson").read_bytes().split(b"\n")]
    unique_lines = {ln for ln in lines if ln.strip()}
    assert len(r.events) == len(unique_lines)
    assert len(r.events) + r.duplicate_count == len(raw_records(name))


EXACT_DUPLICATES = {  # counted directly from the raw fixture bytes
    "cmd_lsass_memory_dumpert_syscalls": 8,
    "psh_lsass_memory_dump_comsvcs": 9,
    "covenant_sharpwmi_create_dcerpc_wmi": 0,
    "schtask_create": 0,
}


@pytest.mark.parametrize("name", ALL)
def test_exact_duplicates_are_deduplicated_and_recorded(name: str) -> None:
    r = run(name)
    assert r.duplicate_count == EXACT_DUPLICATES[name]
    first = {e.event_id: e.line_no for e in r.events}
    for event_id, later_lines in r.duplicates.items():
        assert all(line > first[event_id] for line in later_lines)


@pytest.mark.parametrize("name", ALL)
def test_every_mapped_event_is_valid_ocsf(name: str) -> None:
    mapped = [e for e in run(name).events if e.mapping is MappingStatus.MAPPED]
    assert mapped
    for event in mapped:
        assert event.ocsf is not None
        assert validate_event(event.ocsf) == [], (event.event_code, event.line_no)


def test_evidence_ids_are_deterministic() -> None:
    name = "cmd_lsass_memory_dumpert_syscalls"
    with (FIXTURES / f"{name}.ndjson").open("rb") as f:
        again = normalize_windows_ndjson(f, source=name, tenant_id="t1", ingest_time=INGEST)
    assert [e.event_id for e in again.events] == [e.event_id for e in run(name).events]
    with (FIXTURES / f"{name}.ndjson").open("rb") as f:
        other = normalize_windows_ndjson(f, source=name, tenant_id="t2", ingest_time=INGEST)
    assert not {e.event_id for e in other.events} & {e.event_id for e in run(name).events}


# Time: local offsets, correction and skew ------------------------------------------------------


def test_timecreated_local_offset_is_estimated_and_applied() -> None:
    name = "cmd_lsass_memory_dumpert_syscalls"
    offset = run(name).time.offsets[("WORKSTATION5", "TimeCreated")]
    assert offset.offset_seconds == 16 * 3600
    assert offset.snapped_to_timezone

    raws = raw_records(name)
    sec = next(r for r in raws if r["EventID"] == 4688)
    sysmon = next(
        r for r in raws if r["EventID"] == 1 and r["Channel"].endswith("Sysmon/Operational")
    )
    # Same process seen by both sources: Security pid in hex, Sysmon pid in decimal.
    assert int(sec["NewProcessId"], 16) == int(sysmon["ProcessId"])

    events = run(name).events
    sec_ev = next(e for e in events if e.source_type == "windows.security" and e.event_code == 4688)
    sys_ev = next(e for e in events if e.source_type == "windows.sysmon" and e.event_code == 1)
    assert sec_ev.time_basis is TimeBasis.LOCAL_CORRECTED
    assert sys_ev.time_basis is TimeBasis.HOST_UTC
    expected = datetime.fromisoformat(sysmon["UtcTime"]).replace(tzinfo=UTC)
    assert abs((sec_ev.event_time - expected).total_seconds()) < 0.01
    assert sec_ev.ocsf is not None and sys_ev.ocsf is not None
    assert (
        sec_ev.ocsf["process"]["pid"] == sys_ev.ocsf["process"]["pid"] == int(sysmon["ProcessId"])
    )


def test_eventtime_offset_is_estimated_per_host() -> None:
    offsets = run("covenant_sharpwmi_create_dcerpc_wmi").time.offsets
    hosts = {h for h, f in offsets if f == "EventTime"}
    assert hosts == {"WORKSTATION5.theshire.local", "WORKSTATION6.theshire.local",
                     "MORDORDC.theshire.local"}  # fmt: skip
    assert all(o.offset_seconds == 4 * 3600 for o in offsets.values())


def test_clock_skew_between_host_and_collector_is_reported() -> None:
    skews = run("schtask_create").time.skews
    found = {(s.host, s.kind) for s in skews}
    for host in ("WORKSTATION5.theshire.local", "WORKSTATION6.theshire.local"):
        assert (host, "clock_skew_vs_collector") in found
        assert (host, "time_sources_disagree") in found
    for s in skews:
        assert abs(s.median_lag_seconds + 5 * 3600) < 120  # ~ -5 h


def test_events_without_skew_get_no_findings() -> None:
    assert run("cmd_lsass_memory_dumpert_syscalls").time.skews == []


# Field mapping against raw values --------------------------------------------------------------


def test_logon_mapping_matches_raw() -> None:
    name = "covenant_sharpwmi_create_dcerpc_wmi"
    events = by_line(name)
    checked = 0
    for line_no, rec in enumerate(raw_records(name), start=1):
        if str(rec.get("EventID")) != "4624":
            continue
        ocsf = events[line_no].ocsf
        assert ocsf is not None
        assert ocsf["class_uid"] == 3002 and ocsf["activity_id"] == 1 and ocsf["status_id"] == 1
        assert ocsf["user"]["name"] == rec["TargetUserName"]
        assert ocsf["session"]["uid"] == hex(int(rec["TargetLogonId"], 16))
        windows_type = int(rec["LogonType"])
        assert ocsf["logon_type_id"] == (1 if windows_type == 0 else windows_type)
        if rec["AuthenticationPackageName"] == "Kerberos":
            assert ocsf["auth_protocol_id"] == 2
        assert ocsf["metadata"]["profiles"] == ["host"]
        checked += 1
    assert checked >= 10


@pytest.mark.parametrize("name", ALL)
def test_process_access_permissions_match_raw(name: str) -> None:
    events = by_line(name)
    for line_no, rec in enumerate(raw_records(name), start=1):
        if str(rec.get("EventID")) != "10" or "Sysmon" not in str(rec.get("Channel")):
            continue
        ocsf = events[line_no].ocsf
        assert ocsf is not None
        assert ocsf["actual_permissions"] == int(rec["GrantedAccess"], 16)
        assert ocsf["process"]["path"] == rec["TargetImage"]
        assert ocsf["actor"]["process"]["pid"] == int(rec["SourceProcessId"])


def test_sysmon_hashes_become_ocsf_fingerprints() -> None:
    name = "cmd_lsass_memory_dumpert_syscalls"
    rec = next(r for r in raw_records(name) if r["EventID"] == 1)
    expected = dict(part.split("=", 1) for part in rec["Hashes"].split(","))
    ev = next(
        e for e in run(name).events if e.event_code == 1 and e.source_type == "windows.sysmon"
    )
    assert ev.ocsf is not None
    got = {h["algorithm_id"]: h["value"] for h in ev.ocsf["process"]["file"]["hashes"]}
    assert got[1] == expected["MD5"].lower()
    assert got[2] == expected["SHA1"].lower()
    assert got[3] == expected["SHA256"].lower()


def test_security_log_cleared_maps_to_event_log_clear() -> None:
    events = [e for e in run("psh_lsass_memory_dump_comsvcs").events if e.event_code == 1102]
    assert len(events) == 1
    ocsf = events[0].ocsf
    assert ocsf is not None
    assert (ocsf["class_uid"], ocsf["activity_id"]) == (1008, 1)


def test_unmapped_event_types_are_kept_with_raw_hash() -> None:
    r = run("covenant_sharpwmi_create_dcerpc_wmi")
    unmapped = [e for e in r.events if e.mapping is MappingStatus.UNMAPPED_EVENT_TYPE]
    assert unmapped
    assert all(e.ocsf is None and len(e.raw_sha256) == 64 for e in unmapped)
    assert sum(r.unmapped_by_code.values()) == len(unmapped)
