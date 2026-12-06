"""Evidence-bound witnesses for the four Phase 17.2 comparison limits."""

import hashlib
import json
from contextlib import ExitStack
from dataclasses import replace
from datetime import timedelta
from threading import Event
from time import monotonic

import pytest

from humohunt.context.contract import AssessmentKind, Config, Lifecycle
from humohunt.context.entities import resolve
from humohunt.context.store import BaselineStore, candidate_token
from humohunt.counter_hypothesis.engine import Engine, Record
from humohunt.counter_hypothesis.model import Category, Review, Status
from humohunt.hunt_planner.model import SourceView
from humohunt.intelligence.match import match
from humohunt.intelligence.model import Outcome, State
from humohunt.intelligence.store import Store
from humohunt.investigation.admission import Context, intelligence_revision
from humohunt.privacy import PrivacyMode
from test_correlation_engine import (
    AUTH,
    BASE,
    GUID,
    OTHER_GUID,
    RULES,
    Correlator,
    event,
    launch,
    load_rules,
    network,
)
from test_counter_hypothesis_qualification import _execute, _setup
from test_intelligence import A, C, dns, feed, row
from test_investigation import (
    NOW,
    BaselineContext,
    FeatureKind,
    Graph,
    Hypotheses,
    Inputs,
    Planner,
    Profile,
    QueryEngine,
    Retained,
    SpoolReader,
    SQLiteSpool,
    audit_fixture,
)


def _compare_context(context, category, kind):
    planner = Planner()
    plan, payload, receipt = _execute(planner, context)
    reviews = tuple(
        Review(
            hypothesis_id=plan.hypothesis_id,
            hypothesis_revision=plan.hypothesis_revision,
            category=category,
            evidence_id=item.evidence_id,
            requirement=kind,
            query_id=origin.query_id,
            snapshots=origin.snapshots,
            direction=direction,
        )
        for item in receipt.evidence
        for origin in item.origins
        for direction in ("supports", "contradicts")
    )
    report = (
        Engine(
            lambda _: context,
            lambda _: Record(receipt, reviews),
            planner=planner,
            clock=lambda: NOW,
        )
        .assess(payload)
        .report
    )
    assert report
    verdict = next(item for item in report.propositions if item.category is category)
    assert verdict.assessment is Status.DEGRADED_CONTEXT
    assert not verdict.supporting and not verdict.contradicting and not report.qualified_reviews
    assert {item.evidence_id for item in report.evidence} <= {
        item.evidence_id for item in receipt.evidence
    }
    return plan, receipt, report


@pytest.mark.parametrize(
    "case", ["ordered", "wrong_process", "wrong_boot", "reversed", "simultaneous", "insufficient"]
)
def test_sequence_replay_validates_only_the_ordered_scoped_association(case):
    authority = AUTH
    first, second = launch(), network(guid=OTHER_GUID if case == "wrong_process" else GUID)
    if case == "reversed":
        first, second = launch(second=2), network(second=1)
    if case == "simultaneous":
        second = network(second=1)
    records = (first,) if case == "insufficient" else (first, second)
    correlator = Correlator(load_rules(RULES))
    findings = (
        tuple(
            finding
            for item in sorted(records, key=lambda row: row.event_time)
            for finding in correlator.push(
                item,
                replace(authority, boot="different-boot")
                if case == "wrong_boot" and item is second
                else authority,
            ).findings
        )
        + correlator.finish().findings
    )
    if case == "ordered":
        (finding,) = findings
        assert tuple(item.evidence_id for item in finding.sequence) == (
            first.event_id,
            second.event_id,
        )
        assert tuple(item.event_time for item in finding.sequence) == (
            first.event_time,
            second.event_time,
        )
        asset = resolve(authority, "asset")
        process = resolve(authority, "process", GUID)
        assert asset and process
        assert finding.tenant == authority.tenant
        assert (
            finding.entity_scope
            == hashlib.sha256(
                json.dumps([asset.key, process.kind, process.key]).encode()
            ).hexdigest()
        )
        assert tuple(item.time_basis for item in finding.sequence) == (
            first.time_basis,
            second.time_basis,
        )
        assert resolve(replace(authority, boot="different-boot"), "process", GUID) != resolve(
            authority, "process", GUID
        )
        assert finding.join == "process"
        assert "temporal_association_only" in finding.limitations
    else:
        assert not findings
    assert resolve(authority, "process", "42") is None


def test_opaque_sequence_cannot_create_a_reviewable_asset_wide_receipt(tmp_path):
    with ExitStack() as stack:
        _, _, context = _setup("sequence", Profile.SEQUENCE, "process_execution", stack, tmp_path)
        assert context.hypothesis.related_entities
        plan, receipt, report = _compare_context(context, Category.COINCIDENCE, "process_execution")
        assert not plan.steps and receipt.query_attempts == 0
        assert "identity_unresolved" in report.visibility
        assert not report.evidence


def _window(offset, size):
    return tuple(
        event(offset + index, 4625, {"TargetUserName": "fixture"}, channel="Security")
        for index in range(size)
    )


@pytest.mark.parametrize(
    ("history", "offset", "count", "expected", "center"),
    [
        ((2, 2, 2), 40, 2, AssessmentKind.EXPECTED, 2.0),
        ((2, 2, 2), 40, 8, AssessmentKind.DEVIATION, 2.0),
        ((8, 8, 8), 40, 8, AssessmentKind.EXPECTED, 8.0),
        ((2,), 40, 2, AssessmentKind.INSUFFICIENT_HISTORY, None),
        ((2, 2, 2), 200, 2, AssessmentKind.INSUFFICIENT_HISTORY, None),
        ((2, 2, 2), 40, 0, AssessmentKind.UNKNOWN, None),
    ],
)
def test_historical_closed_windows_and_sampling_sensitivity(  # noqa: PLR0917 - labeled dimensions
    tmp_path, history, offset, count, expected, center
):
    scope = resolve(AUTH, "asset")
    assert scope
    start = int(BASE.timestamp())
    with BaselineStore(
        tmp_path / "baseline.sqlite", Config(window_seconds=10, stale_seconds=100)
    ) as store:
        for index, sample in enumerate(history):
            store.observe(
                scope, FeatureKind.AUTH_FAILURE, start + index * 10, _window(index * 10, sample)
            )
        if len(history) == 3:
            profile = store.snapshot(scope, FeatureKind.AUTH_FAILURE)
            store.promote(scope, FeatureKind.AUTH_FAILURE, candidate_token(profile))
            assert [
                item.count for item in store.snapshot(scope, FeatureKind.AUTH_FAILURE).reference
            ] == list(history)
        rows = _window(offset, count) if count else _window(offset - 10, 2)
        result = store.observe(scope, FeatureKind.AUTH_FAILURE, start + offset, rows)
        assert result.kind is expected and result.reference_median == center
        if count and len(history) == 3:
            assert result.reference_period == (start, start + 30)
        if not count:
            assert "observation_outside_window" in result.limitations
        if offset == 200:
            assert result.lifecycle is Lifecycle.STALE


def test_store_derived_deviation_keeps_reference_investigation_boundary(tmp_path):
    scope = resolve(AUTH, "asset")
    assert scope
    start = int(BASE.timestamp())
    rows = _window(40, 8)
    with BaselineStore(tmp_path / "baseline.sqlite", Config(window_seconds=10)) as store:
        for offset in (0, 10, 20):
            store.observe(scope, FeatureKind.AUTH_FAILURE, start + offset, _window(offset, 2))
        store.promote(
            scope,
            FeatureKind.AUTH_FAILURE,
            candidate_token(store.snapshot(scope, FeatureKind.AUTH_FAILURE)),
        )
        stats = store.observe(scope, FeatureKind.AUTH_FAILURE, start + 40, rows)
    assert stats.kind is AssessmentKind.DEVIATION
    assert stats.reference_period == (start, start + 30) and stats.deviation == 6
    path = tmp_path / "spool.sqlite"
    with SQLiteSpool(path) as writer:
        writer.append_batch(rows)
        spool = SpoolReader(path, AUTH.tenant)
        try:
            query = QueryEngine(AUTH, spool)
            scoped = BaselineContext(stats, AUTH, tuple(item.event_id for item in rows))
            (hypothesis,) = (
                Hypotheses(AUTH.tenant, capabilities=query.capabilities())
                .generate(
                    AUTH,
                    Inputs(rows, baseline=scoped),
                    NOW,
                )
                .hypotheses
            )
            assert hypothesis.profile is Profile.BASELINE
            anchor = rows[0]
            _, sample = audit_fixture()
            grant = sample.model_copy(
                update={
                    "profile": Profile.BASELINE,
                    "hypothesis_id": hypothesis.identifier,
                    "requirements": ("authentication", "retained_evidence_freshness"),
                    "retained": (
                        Retained(
                            id=anchor.event_id, kind="authentication", observed=anchor.event_time
                        ),
                    ),
                    "evidence_anchor": anchor.event_id,
                }
            )
            plan, receipt, report = _compare_context(
                Context(hypothesis, grant, query), Category.TELEMETRY, "timely_evidence"
            )
            assert {item.evidence_id for item in receipt.evidence} == {anchor.event_id}
            assert "caller_bound_baseline_context" in plan.limitations
            assert "caller_bound_baseline_context" in report.visibility
            assert "unverified_discriminating_review" in report.visibility
        finally:
            spool.close()


def test_same_retained_window_has_different_assessments_against_two_reviewed_cohorts(tmp_path):
    scope = resolve(AUTH, "asset")
    assert scope
    start = int(BASE.timestamp())
    observed = _window(70, 8)
    timeline = tuple(_window(offset, 2 if offset < 30 else 8) for offset in range(0, 60, 10))
    for index, expected in enumerate((AssessmentKind.DEVIATION, AssessmentKind.EXPECTED)):
        begin = index * 30
        with BaselineStore(tmp_path / f"cohort-{index}.sqlite", Config(window_seconds=10)) as store:
            for offset in range(begin, begin + 30, 10):
                store.observe(
                    scope, FeatureKind.AUTH_FAILURE, start + offset, timeline[offset // 10]
                )
            store.promote(
                scope,
                FeatureKind.AUTH_FAILURE,
                candidate_token(store.snapshot(scope, FeatureKind.AUTH_FAILURE)),
            )
            result = store.observe(scope, FeatureKind.AUTH_FAILURE, start + 70, observed)
        assert result.kind is expected and result.count == 8
        assert result.reference_period == (start + begin, start + begin + 30)


@pytest.mark.parametrize("case", ["delivered", "missing", "interrupted", "privacy", "graph_only"])
def test_behavior_context_does_not_equate_observation_and_coverage(tmp_path, case):
    with ExitStack() as stack:
        _, unavailable, live = _setup(
            "behavior", Profile.BEHAVIOR, "network_activity", stack, tmp_path
        )
        context = unavailable if case == "missing" else live
        if case in ("privacy", "graph_only"):
            raw = event(
                36, 3, {"SourceIp": "192.0.2.9", "DestinationPort": 445}, mode=PrivacyMode.STRICT
            )
            graph = stack.enter_context(Graph(tmp_path / "graph.sqlite", AUTH.tenant))
            graph.ingest(raw, AUTH)
            if case == "privacy":
                stack.enter_context(SQLiteSpool(tmp_path / "evidence.sqlite")).append(raw)
                assert raw.quality and raw.quality.privacy_mode == PrivacyMode.STRICT
        if case == "interrupted":
            spool = context.query_engine._spool
            assert spool
            stack.enter_context(spool.read(monotonic() + 5, Event()))
        _, receipt, report = _compare_context(
            context, Category.TELEMETRY, "qualified_field_context"
        )
        if case == "missing":
            assert receipt.query_attempts == 0 and "source_unavailable" in report.visibility
        elif case == "interrupted":
            assert any("source_busy" in step.limitations for step in receipt.steps)
            assert "source_busy" in report.visibility
        else:
            assert receipt.query_attempts > 0 and "graph_coverage_unverified" in report.visibility
            if case == "graph_only":
                assert any(
                    "graph_reference_unavailable_in_spool" in step.limitations
                    for step in receipt.steps
                )
                assert "graph_reference_unavailable_in_spool" in report.visibility
                assert raw.event_id not in {item.evidence_id for item in receipt.evidence}
                stack.enter_context(SQLiteSpool(tmp_path / "evidence.sqlite")).append(raw)
                _, recovered, updated = _compare_context(
                    context, Category.TELEMETRY, "qualified_field_context"
                )
                assert raw.event_id in {item.evidence_id for item in recovered.evidence}
                assert "graph_reference_unavailable_in_spool" not in updated.visibility
                assert "graph_coverage_unverified" in updated.visibility
            if case == "privacy":
                assert raw.event_id in {item.evidence_id for item in receipt.evidence}
                assert "192.0.2.9" not in report.export()


@pytest.mark.parametrize(
    "case", ["current", "expired", "revoked", "conflicting", "unknown", "unverified"]
)
def test_intelligence_temporal_lineage_witness(tmp_path, case):
    first = dns()
    primary = A.model_copy(update={"trust": "unverified"}) if case == "unverified" else A
    with Store(tmp_path / "intel.sqlite", AUTH.tenant, (primary, C)) as store:
        valid_until = (BASE + timedelta(seconds=4)).isoformat() if case == "expired" else None
        options = {"valid_until": valid_until} if valid_until else {}
        store.import_bytes(A.id, feed(row(assertion="suspicious", **options)), "json", BASE)
        pinned = store.snapshot(NOW)
        if case == "conflicting":
            store.import_bytes(C.id, feed(row(assertion="benign")), "json", BASE)
        if case == "revoked":
            store.import_bytes(
                A.id,
                feed(row(modified=(BASE + timedelta(seconds=5)).isoformat(), revoked=True)),
                "json",
                NOW,
            )
        current_snapshot = store.snapshot(NOW)
        observed = dns(mode=PrivacyMode.STRICT) if case == "unknown" else first
        result = match(store, observed, current_snapshot)
        wanted = {
            "current": Outcome.MATCH,
            "expired": Outcome.MATCH,
            "revoked": Outcome.NO_MATCH,
            "conflicting": Outcome.CONFLICTED,
            "unknown": Outcome.UNKNOWN,
            "unverified": Outcome.MATCH,
        }
        assert result.outcome is wanted[case]
        assert {item.evidence_id for item in result.enrichments} <= {observed.event_id}
        if case in ("current", "expired"):
            (hit,) = result.enrichments
            assert hit.attribution.source.id == A.id and hit.attribution.object_id == "observable"
            assert hit.attribution.state is (State.EXPIRED if case == "expired" else State.ACTIVE)
            assert hit.observation_time.startswith("2026-01-01T00:00:03")
        if case == "expired":
            assert (
                match(store, event(5, 22, {"QueryName": "alert.example"}), pinned).outcome
                is Outcome.NO_MATCH
            )
        if case in ("revoked", "conflicting"):
            assert current_snapshot.generation > pinned.generation
            assert match(store, first, pinned).outcome is Outcome.MATCH
        if case == "conflicting":
            assert {item.attribution.source.id for item in result.enrichments} == {A.id, C.id}
        if case == "unverified":
            (hit,) = result.enrichments
            assert hit.attribution.state is State.UNVERIFIED and hit.independent_groups == 0


def test_pinned_intelligence_receipt_cannot_promote_freshness_to_a_verdict(tmp_path):
    with ExitStack() as stack:
        anchor, _, live = _setup("intel", Profile.INTELLIGENCE, "dns_activity", stack, tmp_path)
        _, receipt, report = _compare_context(live, Category.INTELLIGENCE, "intelligence_freshness")
        assert {item.evidence_id for item in report.evidence} == {anchor.event_id}
        intel_origins = [
            origin
            for item in receipt.evidence
            for origin in item.origins
            if origin.role == "intelligence_context"
        ]
        assert intel_origins and live.intelligence
        assert all(
            any(
                source == "intelligence"
                and generation.startswith(f"{live.intelligence.generation}:")
                for source, generation in origin.snapshots
            )
            for origin in intel_origins
        )
        assert "intelligence_context_only" in report.visibility
        assert "alert.example" not in report.export()
        store = live.query_engine._intelligence
        assert store
        store.import_bytes(
            "a",
            feed(
                row(
                    modified=(BASE + timedelta(seconds=5)).isoformat(),
                    revoked=True,
                )
            ),
            "json",
            NOW,
        )
        snapshot = store.snapshot(NOW)
        current = replace(
            live,
            intelligence=snapshot,
            views=(
                SourceView(
                    source="intelligence", revision=intelligence_revision(snapshot), evaluated=NOW
                ),
            ),
        )
        _, revoked_receipt, revoked_report = _compare_context(
            current, Category.INTELLIGENCE, "intelligence_freshness"
        )
        assert not any(
            origin.role == "intelligence_context"
            for item in revoked_receipt.evidence
            for origin in item.origins
        )
        assert "intelligence_context_only" in revoked_report.visibility
        _, historical_receipt, replay = _compare_context(
            live, Category.INTELLIGENCE, "intelligence_freshness"
        )
        assert replay == report and historical_receipt.evidence == receipt.evidence
