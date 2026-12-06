import json
from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest

from humohunt.context.entities import Authority
from humohunt.correlation.context import Analytics
from humohunt.correlation.engine import Config, Correlator, Disposition, Finding
from humohunt.correlation.rules import RuleError, load_rules
from humohunt.data.model import NormalizedEvent
from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.detection.engine import Detector
from humohunt.detection.rules import load_rules as load_detection
from humohunt.privacy import PrivacyMode

ROOT = Path(__file__).parents[1]
RULES = ROOT / "src/humohunt/correlation/starter-v1.json"
DETECTIONS = ROOT / "src/humohunt/detection/starter-v1.json"
BASE = datetime(2026, 1, 1, tzinfo=UTC)
SYS = "Microsoft-Windows-Sysmon/Operational"
GUID = "{01234567-89ab-cdef-0123-456789abcdef}"
OTHER_GUID = "{11234567-89ab-cdef-0123-456789abcdef}"
AUTH = Authority("tenant", "asset", "boot", "realm")


def event(
    second: int,
    code: int,
    fields: dict[str, Any],
    *,
    channel: str = SYS,
    tenant: str = "tenant",
    mode: PrivacyMode = PrivacyMode.STANDARD,
) -> NormalizedEvent:
    stamp = BASE + timedelta(seconds=second)
    frame = {"Channel": channel, "EventID": code, "TimeCreated": stamp.isoformat(), **fields}
    result = normalize_windows_ndjson(
        BytesIO(json.dumps(frame).encode() + b"\n"),
        source="synthetic",
        tenant_id=tenant,
        privacy_mode=mode,
        ingest_time=stamp + timedelta(seconds=1),
    )
    assert len(result.events) == 1
    return result.events[0]


def launch(second: int = 1, guid: str = GUID, **kwargs: Any) -> NormalizedEvent:
    return event(
        second, 1, {"ProcessId": 42, "ProcessGuid": guid, "Image": "powershell.exe"}, **kwargs
    )


def network(second: int = 2, guid: str = GUID, **kwargs: Any) -> NormalizedEvent:
    return event(
        second,
        3,
        {"ProcessId": 42, "ProcessGuid": guid, "SourceIp": "127.0.0.1", "DestinationPort": 443},
        **kwargs,
    )


def replay(
    engine: Correlator, entries: list[tuple[NormalizedEvent, Authority, Analytics]]
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for record, authority, analytics in entries:
        findings.extend(engine.push(record, authority, analytics).findings)
    findings.extend(engine.finish().findings)
    return tuple(findings)


@pytest.mark.parametrize(
    ("scenario", "expected"),
    [
        ("complete", True),
        ("wrong_guid", False),
        ("wrong_boot", False),
        ("wrong_asset", False),
        ("wrong_tenant", False),
        ("tie", False),
        ("expired", False),
        ("wrong_event_order", False),
        ("reordered_arrival", True),
        ("incomplete", False),
    ],
)
def test_independent_sequence_scenarios(scenario: str, expected: bool) -> None:
    engine = Correlator(load_rules(RULES), Config(lateness_ms=3000))
    first = launch()
    next_authority = AUTH
    second = network()
    if scenario == "wrong_guid":
        second = network(guid=OTHER_GUID)
    elif scenario == "wrong_boot":
        next_authority = Authority("tenant", "asset", "next", "realm")
    elif scenario == "wrong_asset":
        next_authority = Authority("tenant", "other", "boot", "realm")
    elif scenario == "wrong_tenant":
        second = network(tenant="other")
        next_authority = Authority("other", "asset", "boot", "realm")
    elif scenario in ("tie", "wrong_event_order", "expired"):
        second = network({"tie": 1, "wrong_event_order": 0, "expired": 40}[scenario])
    inputs = [(first, AUTH, Analytics()), (second, next_authority, Analytics())]
    if scenario == "incomplete":
        inputs.pop()
    if scenario == "reordered_arrival":
        inputs.reverse()
    findings = replay(engine, inputs)
    assert any(finding.rule_id == "interpreter-then-network" for finding in findings) is expected
    engine.reset()
    assert replay(engine, inputs) == findings


def test_failure_threshold_and_authority_scope() -> None:
    def auth(second: int, code: int, sid: str = "S-1-5-18") -> NormalizedEvent:
        return event(
            second, code, {"TargetUserSid": sid, "TargetUserName": "fixture"}, channel="Security"
        )

    failures = [(auth(index, 4625), AUTH, Analytics()) for index in range(3)]
    success = (auth(4, 4624), AUTH, Analytics())
    engine = Correlator(load_rules(RULES))
    assert len(replay(engine, [*failures, success])) == 1
    engine.reset()
    assert not replay(engine, [*failures[:2], success])
    engine.reset()
    assert not replay(engine, [*failures, (auth(4, 4624, "S-1-5-19"), AUTH, Analytics())])


def test_file_and_audit_hypotheses_use_evidence_and_analytical_ids() -> None:
    engine = Correlator(load_rules(RULES))
    detector = Detector(load_detection(DETECTIONS))
    file_created = event(
        2, 11, {"ProcessId": 42, "ProcessGuid": GUID, "TargetFilename": "sample.txt"}
    )
    assert any(
        f.rule_id == "execution-then-file"
        for f in replay(engine, [(launch(), AUTH, Analytics()), (file_created, AUTH, Analytics())])
    )
    engine.reset()
    script = event(
        3, 4688, {"NewProcessId": 42, "NewProcessName": "wscript.exe"}, channel="Security"
    )
    detection = detector.evaluate(script)[0].finding
    assert detection is not None
    cleared = event(4, 1102, {}, channel="Security")
    findings = replay(engine, [(script, AUTH, Analytics(detection)), (cleared, AUTH, Analytics())])
    assert findings[0].sequence[0].analytical_ids == (detection.finding_id,)


def test_clock_privacy_duplicate_and_late() -> None:
    engine = Correlator(load_rules(RULES), Config(lateness_ms=100))
    assert engine.push(launch(mode=PrivacyMode.STRICT), AUTH).disposition is Disposition.UNKNOWN
    record = launch()
    assert record.quality is not None
    uncertain = record.model_copy(
        update={"quality": record.quality.model_copy(update={"clock_uncertain": True})}
    )
    assert engine.push(uncertain, AUTH).disposition is Disposition.UNKNOWN
    assert engine.push(record, AUTH).disposition is Disposition.BUFFERED
    assert engine.push(record, AUTH).disposition is Disposition.DUPLICATE
    assert engine.push(network(2), AUTH).disposition is Disposition.BUFFERED
    assert engine.push(network(0), AUTH).disposition is Disposition.LATE
    assert engine.finish().findings
    assert engine.push(network(3), AUTH).disposition is Disposition.CLOSED


def test_reorder_overlap_scope_and_partial_limits() -> None:
    rules = load_rules(RULES)
    engine = Correlator(rules, Config(lateness_ms=1000, max_reorder=1))
    assert engine.push(launch(), AUTH).disposition is Disposition.BUFFERED
    assert engine.push(launch(guid=OTHER_GUID), AUTH).disposition is Disposition.DEGRADED
    engine = Correlator(rules, Config(lateness_ms=0, max_sequences=1, max_scopes=1, max_per_rule=1))
    for index in range(20):
        engine.push(launch(second=index + 1), AUTH)
    engine.push(launch(22, guid=OTHER_GUID), AUTH)
    completed = engine.push(network(23), AUTH)
    assert "drained_partial_capacity" in completed.limitations
    assert engine.diagnostics()["partial_matches"] <= 1
    assert engine.diagnostics()["overlap_suppressed"] >= 1
    assert engine.diagnostics()["partial_saturated"] >= 1


def test_rule_limits_and_absence_rejection(tmp_path: Path) -> None:
    path = tmp_path / "rules.json"
    path.write_bytes(b" " * 131073)
    with pytest.raises(RuleError, match="rule_document_limit"):
        load_rules(path)
    raw = json.loads(RULES.read_bytes())
    raw["rules"][0]["stages"][0]["absent"] = True
    path.write_text(json.dumps(raw))
    with pytest.raises(RuleError, match="invalid_rule_document"):
        load_rules(path)
    del raw["rules"][0]["stages"][0]["absent"]
    raw["rules"][0]["stages"][0]["family"] = ["windows.security", 4688]
    path.write_text(json.dumps(raw))
    with pytest.raises(RuleError, match="process_join_requires_guid"):
        Correlator(load_rules(path))


def test_broad_access_join_uses_the_target_process() -> None:
    engine = Correlator(load_rules(RULES))
    detector = Detector(load_detection(DETECTIONS))
    access = event(
        2,
        10,
        {
            "SourceProcessId": 43,
            "TargetProcessId": 42,
            "SourceProcessGUID": OTHER_GUID,
            "TargetProcessGUID": GUID,
            "GrantedAccess": "0x1fffff",
        },
    )
    detection = detector.evaluate(access)[0].finding
    assert detection is not None
    findings = replay(engine, [(launch(), AUTH, Analytics()), (access, AUTH, Analytics(detection))])
    assert [f.rule_id for f in findings] == ["execution-then-broad-access"]
    engine.reset()
    assert not replay(
        engine, [(launch(guid=OTHER_GUID), AUTH, Analytics()), (access, AUTH, Analytics(detection))]
    )


def test_behavior_reference_is_bound_to_threshold_crossing_event() -> None:
    from humohunt.behavior.engine import Analyzer, Scope  # noqa: PLC0415

    analyzer = Analyzer()
    detector = Detector(load_detection(DETECTIONS))
    anchor = None
    detection = None
    for bucket in range(3):
        for offset in range(2):
            record = event(
                bucket * 10 + offset, 3, {"SourceIp": "127.0.0.1", "DestinationPort": 445}
            )
            analyzer.ingest(record, Scope("asset", "boot"))
            anchor = record
            detection = detector.evaluate(record)[0].finding
    assert anchor is not None and detection is not None
    behavior = None
    previously_seen = None
    for offset in range(8):
        record = network(30 + offset)
        if offset == 0:
            previously_seen = record
        evaluated = analyzer.ingest(record, Scope("asset", "boot"))
        behavior = evaluated.features[0].finding or behavior
    assert behavior is not None and previously_seen is not None
    engine = Correlator(load_rules(RULES))
    attached = replay(
        engine, [(anchor, AUTH, Analytics(detection)), (record, AUTH, Analytics(behavior=behavior))]
    )
    assert attached[0].rule_id == "network-finding-then-burst"
    engine.reset()
    assert not replay(
        engine,
        [
            (anchor, AUTH, Analytics(detection)),
            (previously_seen, AUTH, Analytics(behavior=behavior)),
        ],
    )


def test_cross_tenant_authority_mismatch_is_unknown() -> None:
    engine = Correlator(load_rules(RULES))
    rejected = engine.push(launch(tenant="other"), AUTH)
    assert rejected.disposition is Disposition.UNKNOWN
    assert rejected.limitations == ("unqualified_authority",)
    assert engine.diagnostics()["reorder_depth"] == 0


def test_unverified_local_clock_basis_cannot_advance() -> None:
    from humohunt.data.model import TimeBasis  # noqa: PLC0415 - local scenario

    engine = Correlator(load_rules(RULES))
    record = launch().model_copy(update={"time_basis": TimeBasis.LOCAL_UNVERIFIED})
    result = engine.push(record, AUTH)
    assert result.disposition is Disposition.UNKNOWN
    assert result.limitations == ("unreliable_event_time",)
