"""Exercise Phase 16 through local read-only adapters and upstream analytics."""

import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from threading import Event
from time import monotonic

import pytest

from humohunt.behavior.engine import Analyzer, Scope
from humohunt.behavior.features import FeatureKind
from humohunt.context.contract import Assessment, AssessmentKind, Lifecycle
from humohunt.correlation.engine import Correlator
from humohunt.correlation.rules import load_rules as sequence_rules
from humohunt.graph.store import Graph
from humohunt.hunt_planner.engine import Planner
from humohunt.hunt_planner.model import Retained, SourceView, canonical
from humohunt.hunt_planner.validation import plan_id
from humohunt.hunting.adapters import GraphReader, SpoolReader
from humohunt.hunting.engine import Engine as QueryEngine
from humohunt.hypothesis.engine import Engine as Hypotheses
from humohunt.hypothesis.grounding import BaselineContext, Inputs, IntelContext
from humohunt.hypothesis.model import Policy as HypothesisPolicy
from humohunt.hypothesis.model import Profile
from humohunt.intelligence.match import match
from humohunt.intelligence.model import Source
from humohunt.intelligence.store import Store
from humohunt.investigation.admission import Context, Disposition, intelligence_revision
from humohunt.investigation.engine import Engine
from humohunt.investigation.model import Policy, State
from humohunt.storage.sqlite_spool import SQLiteSpool
from test_correlation_engine import AUTH, BASE, RULES, event, launch, network
from test_hunt_planner import NOW, audit_fixture
from test_hypothesis_engine import audit, detections


def prepared(query, *, context_query=False):
    record = audit()
    login = event(7, 4624, {"TargetUserName": "local"}, channel="Security")
    records = (record,) if context_query else (record, login)
    (hypothesis,) = (
        Hypotheses(AUTH.tenant, capabilities=query.capabilities())
        .generate(AUTH, Inputs(records, detections(record)), NOW)
        .hypotheses
    )
    _, grant = audit_fixture()
    grant = grant.model_copy(
        update={
            "hypothesis_id": hypothesis.identifier,
            "requirements": ("audit_log_clearing", "authentication")
            if context_query
            else ("retained_evidence_freshness", "audit_log_clearing", "authentication"),
            "retained": grant.retained
            if context_query
            else (
                *grant.retained,
                Retained(id=login.event_id, kind="authentication", observed=login.event_time),
            ),
            "evidence_anchor": None if context_query else record.event_id,
        }
    )
    planner = Planner()
    proposal = planner.generate(hypothesis, grant, NOW, query.capabilities())
    assert proposal.plan
    return planner, proposal.plan, Context(hypothesis, grant, query)


@pytest.fixture
def offline(tmp_path):
    path = tmp_path / "phase16.sqlite"
    with SQLiteSpool(path) as writer:
        writer.append(audit())
        source = SpoolReader(path, AUTH.tenant)
        try:
            yield prepared(QueryEngine(AUTH, source))
        finally:
            source.close()


def test_indexed_investigation_and_deterministic_replay(offline):
    planner, plan, context = offline
    engine = Engine(lambda _: context, planner=planner, clock=lambda: NOW)
    payload = canonical(plan).encode()
    first = engine.submit(payload)
    assert first.disposition is Disposition.ACCEPTED and first.report
    report = first.report
    assert report.state is State.COMPLETED and report.assessment == "unresolved"
    assert report.unresolved == ()
    (item,) = report.evidence
    assert item.evidence_id == audit().event_id
    (origin,) = item.origins
    assert origin.step_id == plan.steps[0].id
    assert origin.snapshots[0][0] == "spool"
    assert engine.recover(payload).report == report
    validated = engine.validate(payload).report
    assert validated and validated.state is State.VALIDATED and validated.query_attempts == 0
    assert engine.diagnostics().active == 0


def test_tampering_and_cross_tenant_are_refused(offline):
    planner, plan, context = offline
    engine = Engine(lambda _: context, planner=planner, clock=lambda: NOW)
    forged = plan.model_copy(update={"tenant": "other"})
    forged = forged.model_copy(update={"id": plan_id(forged)})
    reply = engine.submit(canonical(forged).encode())
    assert reply.disposition is Disposition.REJECTED and reply.report is None
    assert engine.diagnostics().accepted == 0


def test_authorization_is_rechecked_before_dispatch(offline):
    planner, plan, context = offline
    revoked = replace(
        context, authorization=context.authorization.model_copy(update={"active": False})
    )
    contexts = iter((context, revoked))
    reply = Engine(lambda _: next(contexts), planner=planner, clock=lambda: NOW).submit(
        canonical(plan).encode()
    )
    assert reply.report and reply.report.state is State.INVALIDATED
    assert reply.report.steps[0].attempts == 0 and not reply.report.evidence


def test_pre_cancelled_investigation(offline):
    planner, plan, context = offline
    cancel = Event()
    cancel.set()
    reply = Engine(lambda _: context, planner=planner, clock=lambda: NOW).submit(
        canonical(plan).encode(), cancel=cancel
    )
    assert reply.report and reply.report.state is State.CANCELLED
    assert reply.report.steps[0].attempts == 0


def test_graph_lag_is_incomplete(tmp_path):
    spool_path, graph_path = tmp_path / "spool.sqlite", tmp_path / "graph.sqlite"
    with SQLiteSpool(spool_path) as writer, Graph(graph_path, AUTH.tenant):
        writer.append(audit())
        spool, graph = SpoolReader(spool_path, AUTH.tenant), GraphReader(graph_path, AUTH.tenant)
        try:
            planner, plan, context = prepared(
                QueryEngine(AUTH, spool, graph=graph), context_query=True
            )
            reply = Engine(lambda _: context, planner=planner, clock=lambda: NOW).submit(
                canonical(plan).encode()
            )
            assert reply.report and reply.report.state is State.PARTIAL
            assert reply.report.unresolved == ("authentication",)
            assert "graph_lag_unknown" in reply.report.limitations
            assert not reply.report.evidence
        finally:
            graph.close()
            spool.close()


def test_contended_source_waits_without_retry(offline):
    planner, plan, context = offline
    # Hold the existing source admission lock through its read transaction.
    source = context.query_engine._spool
    assert source

    with source.read(monotonic() + 2, Event()):
        outcome = Engine(lambda _: context, planner=planner, clock=lambda: NOW).submit(
            canonical(plan).encode()
        )
    assert outcome.report and outcome.report.state is State.WAITING_FOR_SOURCE
    assert outcome.report.steps[0].attempts == 1
    assert "source_busy" in outcome.report.steps[0].limitations


@pytest.mark.parametrize("retained", [True, False])
def test_pinned_intelligence_branch_and_deduplication(tmp_path, retained):
    record = event(3, 22, {"QueryName": "alert.example"})
    source = Source(id="a", version="1", upstream="shared", trust="reviewed", handling="shareable")
    spool_path = tmp_path / "intel-spool.sqlite"
    with (
        SQLiteSpool(spool_path) as writer,
        Store(tmp_path / "intel.sqlite", AUTH.tenant, (source,)) as intel,
    ):
        intel.import_bytes(
            "a",
            json.dumps(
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
            ).encode(),
            "json",
            BASE,
        )
        if retained:
            writer.append(record)
        spool = SpoolReader(spool_path, AUTH.tenant)
        try:
            query = QueryEngine(AUTH, spool, intelligence=intel)
            snapshot = intel.snapshot(NOW)
            hits = match(intel, record, snapshot).enrichments
            (hypothesis,) = (
                Hypotheses(AUTH.tenant, capabilities=query.capabilities())
                .generate(
                    AUTH,
                    Inputs((record,), intelligence=IntelContext(intel, snapshot, hits)),
                    NOW,
                )
                .hypotheses
            )
            _, grant = audit_fixture()
            grant = grant.model_copy(
                update={
                    "hypothesis_id": hypothesis.identifier,
                    "profile": hypothesis.profile,
                    "requirements": tuple(
                        sorted(
                            {
                                "intelligence_freshness",
                                *(item.kind for item in hypothesis.requirements),
                            }
                        )
                    ),
                    "intelligence_anchor": record.event_id,
                    "retained": (
                        Retained(
                            id=record.event_id, observed=record.event_time, kind="dns_activity"
                        ),
                    ),
                }
            )
            views = (
                SourceView(
                    source="intelligence", evaluated=NOW, revision=intelligence_revision(snapshot)
                ),
            )
            planner = Planner()
            plan = planner.generate(hypothesis, grant, NOW, query.capabilities(), views).plan
            assert plan
            context = Context(hypothesis, grant, query, views, snapshot)
            result = Engine(lambda _: context, planner=planner, clock=lambda: NOW).submit(
                canonical(plan).encode()
            )
            assert result.report and result.report.state is State.PARTIAL
            assert "intelligence_freshness" in result.report.unresolved
            steps = {item.expected: item for item in result.report.steps}
            assert steps["shareable_assertions"].attempts == int(retained)
            assert len(result.report.evidence) == int(retained)
            if retained:
                assert {item.role for item in result.report.evidence[0].origins} == {
                    "observation",
                    "intelligence_context",
                }
            assert "alert.example" not in result.report.export()
        finally:
            spool.close()


def test_duplicate_flood_does_not_queue(offline):
    planner, plan, context = offline
    entered, release = Event(), Event()

    def resolve(_):
        entered.set()
        assert release.wait(5)
        return context

    engine = Engine(resolve, planner=planner, clock=lambda: NOW)
    payload = canonical(plan).encode()
    with ThreadPoolExecutor(max_workers=1) as workers:
        active = workers.submit(engine.submit, payload)
        try:
            assert entered.wait(5)
            results = [engine.submit(payload) for _ in range(20)]
            assert all(reply.disposition is Disposition.DEFERRED for reply in results)
        finally:
            release.set()
        assert active.result(timeout=5).disposition is Disposition.ACCEPTED
    assert engine.diagnostics().deferred == 20 and engine.diagnostics().active == 0


def run_profile(tmp_path, inputs, profile, *, proactive=False):
    spool_path, graph_path = tmp_path / "profiles-spool.sqlite", tmp_path / "profiles-graph.sqlite"
    with SQLiteSpool(spool_path) as writer, Graph(graph_path, AUTH.tenant) as graph:
        writer.append_batch(inputs.evidence)
        graph.ingest_batch(tuple((record, AUTH) for record in inputs.evidence))
        spool, view = SpoolReader(spool_path, AUTH.tenant), GraphReader(graph_path, AUTH.tenant)
        try:
            query = QueryEngine(AUTH, spool, graph=view)
            hypotheses = Hypotheses(
                AUTH.tenant,
                HypothesisPolicy(allow_objectives=proactive),
                capabilities=query.capabilities(),
            )
            result = (
                hypotheses.objective(AUTH, profile, BASE, BASE + timedelta(minutes=1), NOW)
                if proactive
                else hypotheses.generate(AUTH, inputs, NOW)
            )
            (hypothesis,) = (item for item in result.hypotheses if item.profile is profile)
            _, grant = audit_fixture()
            grant = grant.model_copy(
                update={
                    "hypothesis_id": hypothesis.identifier,
                    "profile": hypothesis.profile,
                    "requirements": tuple(item.kind for item in hypothesis.requirements),
                    "retained": (),
                }
            )
            planner = Planner()
            plan = planner.generate(hypothesis, grant, NOW, query.capabilities()).plan
            assert plan
            outcome = Engine(
                lambda _: Context(hypothesis, grant, query),
                planner=planner,
                clock=lambda: NOW,
            ).submit(canonical(plan).encode())
            assert outcome.report
            return outcome.report
        finally:
            view.close()
            spool.close()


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
            event(2, 11, {"TargetFilename": "C:\\synthetic\fixture.ps1", "ProcessId": 42}),
            Profile.FILE,
        ),
    ],
)
def test_grounded_profile_reports_are_conservative(tmp_path, record, profile):
    report = run_profile(tmp_path, Inputs((record,), detections(record)), profile)
    assert report.state is State.PARTIAL and report.assessment == "unresolved"
    assert report.input_findings == tuple(sorted(item.finding_id for item in detections(record)))
    assert {item.evidence_id for item in report.evidence} <= {record.event_id}
    assert report.unresolved


def test_benign_proactive_objective_remains_unresolved(tmp_path):
    report = run_profile(tmp_path, Inputs((launch(),)), Profile.AUTH, proactive=True)
    assert report.state is State.PARTIAL
    assert report.unresolved == ("authentication",)
    assert not report.evidence and not report.input_findings
    assert report.query_attempts == 1


def test_sequence_uses_only_retained_observations(tmp_path):
    records = (launch(), network())
    correlator = Correlator(sequence_rules(RULES))
    for record in records:
        correlator.push(record, AUTH)
    findings = correlator.finish().findings
    assert findings
    report = run_profile(tmp_path, Inputs(records, correlation=findings), Profile.SEQUENCE)
    assert report.state is State.PARTIAL
    assert {item.evidence_id for item in report.evidence} <= {item.event_id for item in records}
    assert report.input_findings == tuple(item.finding_id for item in findings)


def test_behavior_profile_retains_detection_and_behavior_references(tmp_path):
    records = tuple(
        event(bucket * 10 + pos, 3, {"SourceIp": "192.0.2.8", "DestinationPort": 445})
        for bucket in range(4)
        for pos in range(8 if bucket == 3 else 2)
    )
    analyzer = Analyzer()
    findings = tuple(
        feature.finding
        for record in records
        for feature in analyzer.ingest(record, Scope("asset", "boot")).features
        if feature.finding is not None
    )
    report = run_profile(
        tmp_path, Inputs(records, detections(records[-1]), findings), Profile.BEHAVIOR
    )
    assert report.state is State.PARTIAL
    assert {item.evidence_id for item in report.evidence} <= {item.event_id for item in records}
    assert any(item.startswith("behavior_") for item in report.input_findings)


def test_historical_deviation_keeps_caller_bound_limitation(tmp_path):
    record = event(4, 4625, {"TargetUserName": "fixture"}, channel="Security")
    stop = int(BASE.timestamp())
    deviation = Assessment(
        1,
        AssessmentKind.DEVIATION,
        Lifecycle.ESTABLISHED,
        FeatureKind.AUTH_FAILURE,
        "fixture",
        1,
        1,
        3,
        6.0,
        0.0,
        -5.0,
        (stop - 180, stop),
        "scoped_observation",
    )
    baseline = BaselineContext(deviation, AUTH, (record.event_id,))
    report = run_profile(tmp_path, Inputs((record,), baseline=baseline), Profile.BASELINE)
    assert report.state is State.PARTIAL
    assert report.assessment == "unresolved"


def test_invalid_dependency_is_refused_before_source_access(offline):
    planner, plan, context = offline
    step = plan.steps[0].model_copy(update={"dependencies": ("step_" + "0" * 64,)})
    forged = plan.model_copy(update={"steps": (step,)})
    forged = forged.model_copy(update={"id": plan_id(forged)})
    engine = Engine(lambda _: context, planner=planner, clock=lambda: NOW)
    reply = engine.submit(canonical(forged).encode())
    assert reply.disposition is Disposition.REJECTED and reply.report is None


def test_expired_recovery_fails_closed(offline):
    planner, plan, context = offline
    engine = Engine(lambda _: context, planner=planner, clock=lambda: plan.expires)
    reply = engine.recover(canonical(plan).encode())
    assert reply.disposition is Disposition.REJECTED and reply.reason == "plan_expired"


def test_budget_elapsed_during_authorization_prevents_dispatch(offline):
    planner, plan, context = offline

    def resolve(_):
        start = monotonic()
        Event().wait(0.015)
        assert monotonic() >= start
        return context

    reply = Engine(
        resolve, planner=planner, clock=lambda: NOW, policy=Policy(duration_ms=1)
    ).submit(canonical(plan).encode())
    assert reply.report and reply.report.state is State.BUDGET_EXHAUSTED
    assert reply.report.query_attempts == 0


def test_retained_anchor_missing_from_spool_is_unresolved(tmp_path):
    path = tmp_path / "missing.sqlite"
    with SQLiteSpool(path):
        source = SpoolReader(path, AUTH.tenant)
        try:
            planner, plan, context = prepared(QueryEngine(AUTH, source))
            report = (
                Engine(lambda _: context, planner=planner, clock=lambda: NOW)
                .submit(canonical(plan).encode())
                .report
            )
            assert report and report.state is State.PARTIAL
            assert report.unresolved == ("retained_evidence_freshness",)
            assert "evidence_unavailable" in report.steps[0].limitations
            assert not report.evidence
        finally:
            source.close()
