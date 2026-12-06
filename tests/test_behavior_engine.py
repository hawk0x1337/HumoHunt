import json
from datetime import UTC, datetime, timedelta
from io import BytesIO
from typing import Any

import pytest

from humohunt.behavior.engine import Analyzer, Config, Outcome, Scope, as_record
from humohunt.behavior.features import FeatureKind, extract
from humohunt.data.model import NormalizedEvent
from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.privacy import PrivacyMode

START = datetime(2026, 1, 1, tzinfo=UTC)
SYSMON = "Microsoft-Windows-Sysmon/Operational"
SCOPE = Scope("asset-a", "boot-a")


def observation(
    second: int,
    index: int,
    *,
    channel: str = "Security",
    code: int = 4688,
    fields: dict[str, Any] | None = None,
    mode: PrivacyMode = PrivacyMode.STANDARD,
) -> NormalizedEvent:
    record = {
        "Channel": channel,
        "EventID": code,
        "EventRecordID": index,
        "TimeCreated": (START + timedelta(seconds=second)).isoformat(),
        **(fields or {}),
    }
    if code == 4688:
        record["NewProcessId"] = 42
    payload = json.dumps(record).encode() + b"\n"
    result = normalize_windows_ndjson(
        BytesIO(payload),
        source="synthetic",
        tenant_id="lab",
        ingest_time=START + timedelta(seconds=second + 1),
        privacy_mode=mode,
    )
    assert len(result.events) == 1
    return result.events[0]


@pytest.mark.parametrize(
    ("channel", "code", "fields", "expected"),
    [
        ("Security", 4688, {"NewProcessName": "pwsh.exe"}, FeatureKind.INTERPRETER),
        ("Security", 4625, {"TargetUserName": "fixture"}, FeatureKind.AUTH_FAILURE),
        (SYSMON, 10, {"SourceProcessId": 42, "TargetProcessId": 43}, FeatureKind.PROCESS_ACCESS),
        (SYSMON, 3, {"SourceIp": "127.0.0.1", "DestinationPort": 443}, FeatureKind.NETWORK),
        (SYSMON, 11, {"TargetFilename": "fixture.txt", "ProcessId": 42}, FeatureKind.FILE_CREATE),
        (SYSMON, 22, {"QueryName": "example.test"}, FeatureKind.DNS),
    ],
)
def test_qualified_features(
    channel: str, code: int, fields: dict[str, Any], expected: FeatureKind
) -> None:
    seen = extract(observation(1, 1, channel=channel, code=code, fields=fields))
    assert expected in {feature.kind for feature in seen.features}


def _series(kind: str) -> list[NormalizedEvent]:
    result = [
        observation(bucket * 10 + i, bucket * 100 + i) for bucket in range(3) for i in range(2)
    ]
    if kind == "burst":
        result += [observation(30 + i, 300 + i) for i in range(8)]
    elif kind == "normal":
        result += [observation(30 + i, 300 + i) for i in range(2)]
    return result


@pytest.mark.parametrize(
    ("scenario", "findings", "status"),
    [
        ("burst", 1, Outcome.DEVIATION),
        ("normal", 0, Outcome.OBSERVED),
        ("cold", 0, Outcome.INSUFFICIENT),
    ],
)
def test_labeled_short_window_scenarios(scenario: str, findings: int, status: Outcome) -> None:
    events = _series(scenario)
    analyzer = Analyzer()
    first = list(analyzer.stream((event, SCOPE) for event in events))
    assert (
        sum(feature.finding is not None for item in first for feature in item.features) == findings
    )
    assert first[-1].outcome is status
    analyzer.reset()
    assert list(analyzer.stream((event, SCOPE) for event in events)) == first
    if findings:
        assert analyzer.ingest(observation(40, 400), SCOPE).outcome is Outcome.INSUFFICIENT


def test_privacy_and_scoped_duplicate_behavior() -> None:
    analyzer = Analyzer()
    record = observation(
        1,
        1,
        channel=SYSMON,
        code=22,
        fields={"QueryName": "private.example.test"},
        mode=PrivacyMode.STRICT,
    )
    assert analyzer.ingest(record).outcome is Outcome.UNKNOWN
    first = analyzer.ingest(record, SCOPE)
    assert first.limitations == ("QueryName:redacted", "source_version_unverified")
    assert "private.example.test" not in json.dumps(as_record(first))
    assert analyzer.ingest(record, SCOPE).outcome is Outcome.DUPLICATE
    assert analyzer.ingest(record, Scope("asset-b", "boot-a")).outcome is Outcome.INSUFFICIENT
    assert analyzer.ingest(observation(0, 2), SCOPE).outcome is Outcome.LATE


def test_capacity_expiry_and_unreliable_time() -> None:
    analyzer = Analyzer(Config(max_scopes=1, max_seen=2))
    for i in (1, 2):
        assert analyzer.ingest(observation(i, i), SCOPE).outcome is Outcome.INSUFFICIENT
    assert analyzer.ingest(observation(3, 3), SCOPE).outcome is Outcome.SATURATED
    assert analyzer.diagnostics().active_scopes == 0
    assert analyzer.ingest(observation(100, 4), SCOPE).outcome is Outcome.INSUFFICIENT
    assert analyzer.diagnostics().expired_keys == 2
    assert (
        analyzer.ingest(observation(101, 5), Scope("asset-b", "boot-a")).outcome
        is Outcome.SATURATED
    )
    uncertain = observation(102, 6)
    future = uncertain.model_copy(update={"event_time": START + timedelta(seconds=10000)})
    assert analyzer.ingest(future, SCOPE).outcome is Outcome.UNKNOWN
    assert (
        analyzer.ingest(observation(170, 7), Scope("asset-b", "boot-a")).outcome
        is Outcome.INSUFFICIENT
    )
    assert analyzer.diagnostics().expired_scopes == 1


def test_novelty_and_category_saturation_produce_no_finding() -> None:
    analyzer = Analyzer(Config(max_categories=2, min_category_samples=3))
    for index in range(5):
        analyzer.ingest(
            observation(index, index, channel=SYSMON, code=3, fields={"DestinationPort": 443}),
            SCOPE,
        )
    for index, port in enumerate((80, 81, 82), start=10):
        result = analyzer.ingest(
            observation(index, index, channel=SYSMON, code=3, fields={"DestinationPort": port}),
            SCOPE,
        )
        assert result.features[0].finding is None
        if index == 10:
            assert result.features[0].category_observation == "novel_in_previous_observed_window"
        if index == 12:
            assert result.features[0].category_observation == "category_saturated"
    assert analyzer.diagnostics().category_saturated == 1


def test_authentication_deviation_stays_in_its_boot_scope() -> None:
    analyzer = Analyzer()
    for bucket, count in enumerate((2, 3, 2)):
        for attempt in range(count):
            event = observation(
                bucket * 10 + attempt,
                bucket * 100 + attempt,
                code=4625,
                fields={"TargetUserName": f"fixture-{attempt}"},
            )
            analyzer.ingest(event, SCOPE)
    finding = None
    for attempt in range(8):
        event = observation(
            30 + attempt, 300 + attempt, code=4625, fields={"TargetUserName": "fixture"}
        )
        scoped = analyzer.ingest(event, SCOPE)
        isolated = analyzer.ingest(event, Scope(SCOPE.asset, "different-boot"))
        assert isolated.outcome is Outcome.INSUFFICIENT
        finding = scoped.features[0].finding or finding
    assert finding is not None
    assert finding.feature is FeatureKind.AUTH_FAILURE
    assert finding.reference_median == 2
    assert finding.reference_mad == 0
    assert finding.count == 8
    assert len(finding.evidence_ids) < 8 + 7


def test_rare_category_is_observational_only() -> None:
    analyzer = Analyzer()
    for index in range(10):
        event = observation(
            index,
            index,
            channel=SYSMON,
            code=3,
            fields={"DestinationPort": 53 if index == 0 else 443},
        )
        analyzer.ingest(event, SCOPE)
    record = observation(10, 10, channel=SYSMON, code=3, fields={"DestinationPort": 53})
    result = analyzer.ingest(record, SCOPE)
    assert result.features[0].category_observation == "rare_in_previous_observed_window"
    assert result.features[0].finding is None


def test_missing_observation_window_resets_reference() -> None:
    analyzer = Analyzer()
    for event in _series("cold"):
        analyzer.ingest(event, SCOPE)
    for index in range(8):
        result = analyzer.ingest(observation(40 + index, 400 + index), SCOPE)
        assert result.outcome is Outcome.INSUFFICIENT
        assert all(feature.finding is None for feature in result.features)


def test_ambiguous_boot_never_creates_state() -> None:
    analyzer = Analyzer()
    assert analyzer.ingest(observation(1, 1), Scope("asset-a", "")).outcome is Outcome.UNKNOWN
    assert analyzer.diagnostics().active_scopes == 0
