import json
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest

from humohunt.behavior.engine import Analyzer, Scope
from humohunt.behavior.features import FeatureKind
from humohunt.context.contract import Assessment, AssessmentKind, Lifecycle
from humohunt.correlation.engine import Correlator
from humohunt.correlation.rules import load_rules as sequence_rules
from humohunt.data.model import TimeBasis
from humohunt.detection.engine import Detector
from humohunt.detection.rules import load_rules
from humohunt.hunting.engine import Engine as Hunt
from humohunt.hunting.model import Capability, Query
from humohunt.hypothesis.engine import Engine
from humohunt.hypothesis.grounding import BaselineContext, Inputs, IntelContext
from humohunt.hypothesis.model import (
    Availability,
    Disposition,
    HypothesisError,
    Policy,
    Profile,
    State,
    serialize,
)
from humohunt.hypothesis.templates import load_catalog
from humohunt.intelligence.match import match
from humohunt.intelligence.model import Source
from humohunt.intelligence.store import Store
from humohunt.privacy import PrivacyMode
from test_correlation_engine import AUTH, BASE, DETECTIONS, RULES, event, launch, network

NOW = BASE + timedelta(minutes=2)
CAPABILITIES = (
    Capability("spool", True, ("evidence",), "test", ()),
    Capability("graph", True, ("entity",), "test", ()),
)


def audit(second=1, **kwargs):
    return event(second, 1102, {}, channel="Security", **kwargs)


def detections(record):
    return tuple(
        item.finding
        for item in Detector(load_rules(DETECTIONS)).evaluate(record)
        if item.finding is not None
    )


@pytest.mark.parametrize(
    ("record", "profile"),
    [
        (
            event(
                1, 4688, {"NewProcessName": "wscript.exe", "NewProcessId": 10}, channel="Security"
            ),
            Profile.INTERPRETER,
        ),
        (event(2, 3, {"SourceIp": "192.0.2.7", "DestinationPort": 445}), Profile.NETWORK),
        (
            event(
                2, 10, {"GrantedAccess": "0x1fffff", "SourceProcessId": 42, "TargetProcessId": 43}
            ),
            Profile.ACCESS,
        ),
        (event(2, 4625, {"TargetUserName": "fixture"}, channel="Security"), Profile.AUTH),
        (
            event(2, 11, {"TargetFilename": "C:\\synthetic\\fixture.ps1", "ProcessId": 42}),
            Profile.FILE,
        ),
        (audit(), Profile.AUDIT),
    ],
)
def test_grounded_single_observations(record, profile) -> None:
    engine = Engine(AUTH.tenant, capabilities=CAPABILITIES)
    signals = detections(record)
    assert signals
    result = engine.generate(AUTH, Inputs((record,), signals), NOW)
    assert result.disposition is Disposition.GENERATED
    (candidate,) = result.hypotheses
    assert candidate.profile is profile
    assert candidate.support == (record.event_id,)
    assert candidate.findings == tuple(item.finding_id for item in signals)
    assert "C:\\synthetic" not in serialize(candidate)
    if profile is Profile.AUDIT:
        assert candidate.attack == ("T1070.001",)


def test_benign_coincidence_and_forged_finding() -> None:
    first, second = launch(), network()
    engine = Engine(AUTH.tenant)
    assert (
        engine.generate(AUTH, Inputs((first, second)), NOW).disposition is Disposition.NO_CANDIDATE
    )
    access = event(
        2, 10, {"GrantedAccess": "0x1fffff", "SourceProcessId": 42, "TargetProcessId": 43}
    )
    (finding,) = detections(access)
    result = engine.generate(
        AUTH, Inputs((access,), (replace(finding, rationale="fabricated attribution"),)), NOW
    )
    assert (
        result.disposition is Disposition.NO_CANDIDATE and "detection_unverified" in result.reasons
    )


def test_duplicate_analytical_and_evidence_no_inflation() -> None:
    record = audit()
    (finding,) = detections(record)
    engine = Engine(AUTH.tenant, capabilities=CAPABILITIES)
    result = engine.generate(AUTH, Inputs((record,), (finding,)), NOW)
    duplicate = engine.generate(
        AUTH, Inputs((record, record), (finding, finding)), NOW + timedelta(seconds=1)
    )
    assert duplicate.disposition is Disposition.DUPLICATE
    assert duplicate.hypotheses == result.hypotheses
    assert engine.diagnostics()["duplicate"] == 1
    (deferred,) = Engine(AUTH.tenant).generate(AUTH, Inputs((record,)), NOW).hypotheses
    assert deferred.state is State.DEFERRED


def test_requirements_update_and_observation_provenance() -> None:
    record = audit()
    context = event(7, 4624, {"TargetUserName": "local"}, channel="Security")
    engine = Engine(AUTH.tenant, capabilities=CAPABILITIES)
    (first,) = engine.generate(AUTH, Inputs((record,)), NOW).hypotheses
    assert first.state is State.PENDING_EVIDENCE
    (missing,) = [item for item in first.requirements if item.availability is Availability.MISSING]
    assert missing.query is not None and missing.query.operation == "entity"
    assert Hunt(AUTH).explain(missing.query).strategy == "scoped_adjacency_then_evidence_id"
    (revised,) = engine.generate(
        AUTH, Inputs((record, context)), NOW + timedelta(seconds=1)
    ).hypotheses
    assert revised.identifier == first.identifier and revised.revision == 2
    assert revised.state is State.READY_FOR_PLANNING
    assert revised.support == (record.event_id,)
    (evidence,) = [item for item in revised.requirements if item.kind == "authentication"]
    assert evidence.evidence_ids == (context.event_id,)
    assert engine.history() == (first,)


def test_query_incompleteness_and_privacy_are_preserved() -> None:
    record = audit(mode=PrivacyMode.STRICT)
    assert record.quality is not None
    record = record.model_copy(
        update={
            "quality": record.quality.model_copy(
                update={"field_actions": {"SubjectUserName": "removed"}}
            )
        }
    )
    query = Hunt(AUTH).execute(Query(), NOW)
    (candidate,) = (
        Engine(AUTH.tenant, capabilities=CAPABILITIES)
        .generate(AUTH, Inputs((record,), query_result=query), NOW)
        .hypotheses
    )
    assert {item.availability for item in candidate.requirements} >= {
        Availability.RESTRICTED,
        Availability.INCOMPLETE,
    }
    assert "SubjectUserName" not in serialize(candidate)


def test_temporal_scope_identity_and_tenant_guards() -> None:
    record = audit()
    engine = Engine(AUTH.tenant)
    first = engine.generate(AUTH, Inputs((record,)), NOW)
    assert first.hypotheses
    other = replace(AUTH, tenant="other")
    rejected = engine.generate(other, Inputs(), NOW + timedelta(days=1))
    assert rejected.reasons == ("tenant_mismatch",)
    assert engine.get(first.hypotheses[0].identifier) is not None
    invalid = record.model_copy(update={"time_basis": TimeBasis.COLLECTOR})
    assert not engine.generate(AUTH, Inputs((invalid,)), NOW).hypotheses
    assert (
        engine.generate(replace(AUTH, asset=None), Inputs((record,)), NOW).disposition
        is Disposition.DEGRADED
    )
    assert not engine.generate(AUTH, Inputs((record,)), NOW + timedelta(days=2)).hypotheses


def test_operator_objective_is_explicit_and_empty_support() -> None:
    start, at = BASE, BASE + timedelta(seconds=1)
    with pytest.raises(HypothesisError, match="objective_not_authorized"):
        Engine(AUTH.tenant).objective(AUTH, Profile.AUTH, start, at, NOW)
    (first,) = (
        Engine(AUTH.tenant, Policy(allow_objectives=True), capabilities=CAPABILITIES)
        .objective(
            AUTH,
            Profile.AUTH,
            start,
            at,
            NOW,
        )
        .hypotheses
    )
    assert first.support == () and first.findings == ()
    assert first.state is State.PENDING_EVIDENCE
    assert "authorized_objective" in first.limitations


def test_correlation_replay_and_reject_cross_scope() -> None:
    first, second = launch(), network()
    sequence = Correlator(sequence_rules(RULES))
    for record in (first, second):
        sequence.push(record, AUTH)
    (finding,) = sequence.finish().findings
    engine = Engine(AUTH.tenant, capabilities=CAPABILITIES)
    (candidate,) = engine.generate(
        AUTH, Inputs((first, second), correlation=(finding,)), NOW
    ).hypotheses
    assert candidate.profile is Profile.SEQUENCE
    assert set(candidate.support) == {first.event_id, second.event_id}
    bad = engine.generate(
        replace(AUTH, boot="next"), Inputs((first, second), correlation=(finding,)), NOW
    )
    assert bad.disposition is Disposition.NO_CANDIDATE
    assert "sequence_unverified" in bad.reasons


def test_default_behavior_replay_with_distinct_local_support() -> None:
    all_records = tuple(
        event(bucket * 10 + pos, 3, {"SourceIp": "192.0.2.8", "DestinationPort": 445})
        for bucket in range(4)
        for pos in range(8 if bucket == 3 else 2)
    )
    analyzer = Analyzer()
    behavior = tuple(
        feature.finding
        for record in all_records
        for feature in analyzer.ingest(record, Scope("asset", "boot")).features
        if feature.finding is not None
    )
    assert behavior
    local = detections(all_records[-1])
    result = Engine(AUTH.tenant).generate(AUTH, Inputs(all_records, local, behavior), NOW)
    (candidate,) = (item for item in result.hypotheses if item.profile is Profile.BEHAVIOR)
    assert len(candidate.support) >= 2
    assert len(candidate.findings) >= 2
    assert "distinct_evidence_references" in candidate.rationale


def test_baseline_deviation_and_contradiction() -> None:
    record = event(4, 4625, {"TargetUserName": "fixture"}, channel="Security")
    stop = int(BASE.timestamp())
    expected = Assessment(
        1,
        AssessmentKind.EXPECTED,
        Lifecycle.ESTABLISHED,
        FeatureKind.AUTH_FAILURE,
        "fixture",
        1,
        1,
        3,
        1.0,
        0.0,
        0.0,
        (stop - 180, stop),
        "scoped_observation",
    )
    (plain,) = (
        Engine(AUTH.tenant).generate(AUTH, Inputs((record,), detections(record)), NOW).hypotheses
    )
    review = BaselineContext(expected, AUTH, (record.event_id,))
    (contrary,) = (
        Engine(AUTH.tenant)
        .generate(
            AUTH,
            Inputs((record,), detections(record), baseline=review),
            NOW,
        )
        .hypotheses
    )
    assert contrary.contradictions[0].evidence_ids == (record.event_id,)
    assert contrary.priority < plain.priority
    deviation = replace(
        expected, kind=AssessmentKind.DEVIATION, reference_median=6.0, deviation=-5.0
    )
    (target,) = (
        Engine(AUTH.tenant)
        .generate(
            AUTH,
            Inputs((record,), baseline=replace(review, assessment=deviation)),
            NOW,
        )
        .hypotheses
    )
    assert target.profile is Profile.BASELINE


def test_intelligence_grounded_and_no_shared_feed_inflation(tmp_path: Path) -> None:
    record = event(3, 22, {"QueryName": "alert.example"})
    a = Source(id="a", version="1", upstream="shared", trust="reviewed", handling="shareable")
    b = a.model_copy(update={"id": "b"})
    payload = json.dumps(
        {
            "schema_version": 1,
            "objects": [
                {
                    "id": "observable",
                    "kind": "domain",
                    "value": "alert.example",
                    "modified": BASE.isoformat(),
                    "valid_from": BASE.isoformat(),
                    "handling": "shareable",
                    "assertion": "suspicious",
                }
            ],
        }
    ).encode()
    with Store(tmp_path / "intel.sqlite", AUTH.tenant, (a, b)) as intel:
        for source in (a, b):
            intel.import_bytes(source.id, payload, "json", BASE)
        snapshot = intel.snapshot(NOW)
        hits = match(intel, record, snapshot).enrichments
        assert len(hits) == 2
        engine = Engine(AUTH.tenant)
        (first,) = engine.generate(
            AUTH, Inputs((record,), intelligence=IntelContext(intel, snapshot, hits[:1])), NOW
        ).hypotheses
        (second,) = engine.generate(
            AUTH, Inputs((record,), intelligence=IntelContext(intel, snapshot, hits)), NOW
        ).hypotheses
        assert first.support == second.support and first.priority == second.priority
        assert len(second.findings) == 2 and "alert.example" not in serialize(second)
        stale = engine.generate(
            AUTH,
            Inputs((record,), intelligence=IntelContext(intel, snapshot, hits)),
            NOW + timedelta(seconds=1),
        )
        assert (
            stale.disposition is Disposition.NO_CANDIDATE
            and "intelligence_stale_snapshot" in stale.reasons
        )


def test_lifecycle_explicit_terminal_and_bounded_history() -> None:
    engine = Engine(AUTH.tenant, Policy(max_history=1))
    record = audit()
    (item,) = engine.generate(AUTH, Inputs((record,)), NOW).hypotheses
    terminal = engine.transition(item.identifier, State.INVALIDATED, NOW)
    assert terminal.revision == 2
    assert engine.generate(AUTH, Inputs((record,)), NOW).disposition is Disposition.DUPLICATE
    engine.expire(BASE + timedelta(hours=2))
    assert engine.get(item.identifier) is None and len(engine.history()) == 1


def test_flood_capacity_and_deterministic_replay() -> None:
    policy = Policy(max_active=1, max_input_events=2, max_history=1)
    primary = audit()
    inputs = Inputs((primary,))
    other = replace(AUTH, asset="second")
    items = [(AUTH, inputs, NOW), (other, inputs, NOW), (AUTH, inputs, NOW)]
    first = list(Engine(AUTH.tenant, policy).replay(items))
    second = list(Engine(AUTH.tenant, policy).replay(items))
    assert first == second
    assert [item.disposition for item in first] == [
        Disposition.GENERATED,
        Disposition.DEGRADED,
        Disposition.DUPLICATE,
    ]
    assert Engine(AUTH.tenant, policy).generate(AUTH, Inputs((primary,) * 3), NOW).reasons == (
        "input_capacity",
    )


@pytest.mark.parametrize(
    "payload",
    [
        b'{"schema_version":1,"templates":[{"id":"inject","profile":"audit_log","python":"x"}]}',
        b'{"schema_version":1,"templates":[{"id":"one","profile":"audit_log"},{"id":"two","profile":"audit_log"}]}',
        b'{"schema_version":true,"templates":[{"id":"one","profile":"audit_log"}]}',
        b"[" * 300,
        b"x" * 9000,
    ],
)
def test_template_input_rejection(payload) -> None:
    with pytest.raises(HypothesisError):
        load_catalog(payload)


def test_correlated_accounts_do_not_merge_in_same_asset_window() -> None:
    streams = []
    findings = []
    for sid in ("S-1-5-18", "S-1-5-19"):
        engine = Correlator(sequence_rules(RULES))
        records = tuple(
            event(index, 4624 if index == 4 else 4625, {"TargetUserSid": sid}, channel="Security")
            for index in (0, 1, 2, 4)
        )
        for record in records:
            engine.push(record, AUTH)
        (finding,) = engine.finish().findings
        streams.extend(records)
        findings.append(finding)
    result = Engine(AUTH.tenant).generate(
        AUTH,
        Inputs(tuple(streams), correlation=tuple(findings)),
        NOW,
    )
    assert len(result.hypotheses) == 2
    assert len({item.identifier for item in result.hypotheses}) == 2
    assert {item.related_entities for item in result.hypotheses} == {
        (finding.entity_scope,) for finding in findings
    }
