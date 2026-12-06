import json
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest

from humohunt.data.model import MappingStatus, NormalizedEvent
from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.detection.engine import Detector, Outcome
from humohunt.detection.rules import RuleError, RuleSet, load_rules
from humohunt.privacy import PrivacyMode

STARTER = Path(__file__).parents[1] / "src/humohunt/detection/starter-v1.json"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
CASES = (
    ("Security", 4688, {"NewProcessId": 42}, "NewProcessName", "wscript.exe", "calc.exe"),
    (
        SYSMON,
        1,
        {"ProcessId": 42, "Image": "powershell.exe"},
        "CommandLine",
        "fixture -EncodedCommand synthetic",
        "fixture -NoProfile",
    ),
    (
        SYSMON,
        10,
        {"SourceProcessId": 42, "TargetProcessId": 43},
        "GrantedAccess",
        "0x1fffff",
        "0x10",
    ),
    (SYSMON, 3, {"SourceIp": "127.0.0.1"}, "DestinationPort", 445, 443),
    (SYSMON, 11, {"ProcessId": 42}, "TargetFilename", "fixture.ps1", "fixture.txt"),
    (SYSMON, 22, {"ProcessId": 42}, "QueryName", "fixture.duckdns.org", "fixture.test"),
)


def event(
    channel: str, code: int, fields: dict[str, Any], *, mode: PrivacyMode = PrivacyMode.STANDARD
) -> NormalizedEvent:
    payload = json.dumps({"Channel": channel, "EventID": code, **fields}).encode() + b"\n"
    result = normalize_windows_ndjson(
        BytesIO(payload),
        source="fixture",
        tenant_id="test",
        privacy_mode=mode,
        ingest_time=datetime(2026, 1, 1, tzinfo=UTC),
    )
    assert len(result.events) == 1
    return result.events[0]


@pytest.mark.parametrize(("channel", "code", "base", "key", "positive", "negative"), CASES)
def test_labeled_mapping(  # noqa: PLR0917 - explicit synthetic case columns
    channel: str,
    code: int,
    base: dict[str, Any],
    key: str,
    positive: Any,
    negative: Any,
) -> None:
    detector = Detector(load_rules(STARTER))
    observed = event(channel, code, {**base, key: positive})
    match = detector.evaluate(observed)[0]
    assert match.outcome is Outcome.MATCH
    assert match.finding is not None
    assert match.finding.evidence_id == observed.event_id
    restored = NormalizedEvent.model_validate_json(observed.model_dump_json())
    assert detector.evaluate(restored)[0] == match
    assert (
        detector.evaluate(event(channel, code, {**base, key: negative}))[0].outcome
        is Outcome.NO_MATCH
    )
    assert (
        detector.evaluate(
            observed.model_copy(update={"mapping": MappingStatus.UNMAPPED_EVENT_TYPE})
        )[0].outcome
        is Outcome.UNKNOWN
    )


def test_audit_and_authentication_coverage() -> None:
    detector = Detector(load_rules(STARTER))
    assert detector.evaluate(event("Security", 1102, {}))[0].outcome is Outcome.MATCH
    assert (
        detector.evaluate(event("Security", 4625, {"TargetUserName": "fixture"}))[0].outcome
        is Outcome.MATCH
    )
    assert not detector.evaluate(event("Security", 4624, {"TargetUserName": "fixture"}))
    unsupported = detector.evaluate(event("Security", 4625, {"Version": 255}))[0]
    assert unsupported.outcome is Outcome.UNKNOWN
    assert unsupported.limitations == ("unsupported_source_version",)


@pytest.mark.parametrize(
    ("mode", "fields", "reason"),
    [
        (
            PrivacyMode.STANDARD,
            {"ProcessId": 42, "Image": "powershell.exe"},
            "command_line:missing",
        ),
        (
            PrivacyMode.STANDARD,
            {
                "ProcessId": 42,
                "Image": "powershell.exe",
                "CommandLine": "fixture --password marker-value",
            },
            "command_line:redacted",
        ),
    ],
)
def test_unavailable_is_not_negative(
    mode: PrivacyMode, fields: dict[str, Any], reason: str
) -> None:
    evaluated = Detector(load_rules(STARTER)).evaluate(event(SYSMON, 1, fields, mode=mode))[0]
    assert evaluated.outcome is Outcome.UNKNOWN
    assert reason in evaluated.limitations
    assert "marker-value" not in repr(evaluated)


def test_strict_and_invalid_network_evidence() -> None:
    detector = Detector(load_rules(STARTER))
    strict = event(
        SYSMON, 22, {"QueryName": "fixture.duckdns.org", "ProcessId": 42}, mode=PrivacyMode.STRICT
    )
    assert detector.evaluate(strict)[0].outcome is Outcome.UNKNOWN
    invalid = event(SYSMON, 3, {"SourceIp": "127.0.0.1", "DestinationPort": 65536})
    result = detector.evaluate(invalid)[0]
    assert result.outcome is Outcome.UNKNOWN
    assert "destination_port:invalid" in result.limitations


def test_rule_replacement_and_limits(tmp_path: Path) -> None:
    rules = load_rules(STARTER)
    audit = next(rule for rule in rules.rules if rule.id == "security-log-cleared")
    observed = event("Security", 1102, {})
    before = Detector(rules).evaluate(observed)[0].finding
    modified = audit.model_copy(update={"version": 2})
    new_rules = RuleSet(schema_version=1, rules=(modified,))
    after = Detector(new_rules).evaluate(observed)[0].finding
    assert before and after and before.finding_id != after.finding_id
    assert not Detector(
        RuleSet(schema_version=1, rules=(audit.model_copy(update={"enabled": False}),))
    ).evaluate(observed)
    with pytest.raises(RuleError, match="duplicate_rule_id"):
        Detector(RuleSet(schema_version=1, rules=(audit, audit)))
    with pytest.raises(RuleError, match="invalid_expression"):
        Detector(
            RuleSet(schema_version=1, rules=(audit.model_copy(update={"expression": ("not",)}),))
        )
    invalid = tmp_path / "rules.json"
    invalid.write_bytes(b" " * (256 * 1024 + 1))
    with pytest.raises(RuleError, match="rule_file_limit"):
        load_rules(invalid)
    invalid.write_text('{"schema_version":1,"rules":[]}', encoding="utf-8")
    with pytest.raises(RuleError, match="invalid_rule_document"):
        load_rules(invalid)


def test_checked_rule_replacement_preserves_snapshot() -> None:
    rules = load_rules(STARTER)
    old = Detector(rules)
    audit = next(rule for rule in rules.rules if rule.id == "security-log-cleared")
    observed = event("Security", 1102, {})
    changed = audit.model_copy(update={"description": "changed"})
    with pytest.raises(RuleError, match="rule_version_conflict"):
        old.replacement(RuleSet(schema_version=1, rules=(changed,)))
    disabled = old.replacement(
        RuleSet(schema_version=1, rules=(audit.model_copy(update={"enabled": False}),))
    )
    assert not disabled.evaluate(observed)
    assert old.evaluate(observed)[0].outcome is Outcome.MATCH


def test_invalid_patterns_and_expression_budget(tmp_path: Path) -> None:
    rules = load_rules(STARTER)
    rule = rules.rules[0].model_dump(mode="json")
    path = tmp_path / "rules.json"
    for expression in (
        [{"field": "process_name", "op": "glob", "value": "**x"}],
        [{"field": "process_name", "op": "eq", "value": "x"}] * 33,
        [{"field": "process_name", "op": "eval", "value": "x"}],
    ):
        path.write_text(
            json.dumps({"schema_version": 1, "rules": [{**rule, "expression": expression}]}),
            encoding="utf-8",
        )
        with pytest.raises(RuleError, match="invalid_rule_document"):
            load_rules(path)


@pytest.mark.parametrize(
    ("op", "operand", "expected"),
    [
        ("eq", "wscript.exe", Outcome.MATCH),
        ("ne", "wscript.exe", Outcome.NO_MATCH),
        ("exists", None, Outcome.MATCH),
        ("prefix", "wscript", Outcome.MATCH),
        ("suffix", ".exe", Outcome.MATCH),
        ("glob", "w*.exe", Outcome.MATCH),
        ("contains", "script", Outcome.MATCH),
        ("in", ["calc.exe", "wscript.exe"], Outcome.MATCH),
    ],
)
def test_supported_string_operator(
    op: str,
    operand: Any,
    expected: Outcome,
    tmp_path: Path,
) -> None:
    original = next(rule for rule in load_rules(STARTER).rules if rule.id == "script-host-process")
    payload = original.model_dump(mode="json")
    payload["expression"] = [{"field": "process_name", "op": op, "value": operand}]
    path = tmp_path / "custom.json"
    path.write_text(json.dumps({"schema_version": 1, "rules": [payload]}), encoding="utf-8")
    observed = event("Security", 4688, {"NewProcessId": 42, "NewProcessName": "wscript.exe"})
    assert Detector(load_rules(path)).evaluate(observed)[0].outcome is expected


def test_boolean_unknown_is_preserved_under_negation(tmp_path: Path) -> None:
    original = next(rule for rule in load_rules(STARTER).rules if rule.id == "script-host-process")
    payload = original.model_dump(mode="json")
    payload["expression"] = [
        {"field": "process_name", "op": "prefix", "value": "w"},
        {"field": "command_line", "op": "exists"},
        "not",
        "and",
    ]
    path = tmp_path / "custom.json"
    path.write_text(json.dumps({"schema_version": 1, "rules": [payload]}), encoding="utf-8")
    observed = event("Security", 4688, {"NewProcessId": 42, "NewProcessName": "wscript.exe"})
    assert Detector(load_rules(path)).evaluate(observed)[0].outcome is Outcome.UNKNOWN
    payload["expression"][-1] = "or"
    path.write_text(json.dumps({"schema_version": 1, "rules": [payload]}), encoding="utf-8")
    assert Detector(load_rules(path)).evaluate(observed)[0].outcome is Outcome.MATCH
