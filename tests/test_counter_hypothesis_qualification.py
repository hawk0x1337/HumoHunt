"""Independent labeled profile qualification through real local receipts."""

import json
from contextlib import ExitStack
from dataclasses import replace
from datetime import timedelta

import pytest

from humohunt.counter_hypothesis.engine import Engine, Record, Reservations
from humohunt.counter_hypothesis.model import Category, Review, Status
from humohunt.counter_hypothesis.policy import Explanation, compare
from humohunt.investigation.admission import Context, intelligence_revision
from humohunt.investigation.engine import Engine as Investigation
from test_investigation import (
    AUTH,
    BASE,
    NOW,
    RULES,
    Analyzer,
    Assessment,
    AssessmentKind,
    BaselineContext,
    Correlator,
    FeatureKind,
    Graph,
    GraphReader,
    Hypotheses,
    HypothesisPolicy,
    Inputs,
    IntelContext,
    Lifecycle,
    Planner,
    Profile,
    QueryEngine,
    Retained,
    Scope,
    Source,
    SourceView,
    SpoolReader,
    SQLiteSpool,
    Store,
    audit,
    audit_fixture,
    canonical,
    detections,
    event,
    launch,
    match,
    network,
    sequence_rules,
)


def _input(label, stack, root):
    if label == "interpreter":
        anchor = event(
            1, 4688, {"NewProcessName": "wscript.exe", "NewProcessId": 10}, channel="Security"
        )
    elif label == "network":
        anchor = event(2, 3, {"SourceIp": "192.0.2.7", "DestinationPort": 445})
    elif label in ("auth", "baseline", "proactive"):
        anchor = event(4, 4625, {"TargetUserName": "fixture"}, channel="Security")
    elif label == "access":
        anchor = event(
            2, 10, {"GrantedAccess": "0x1fffff", "SourceProcessId": 42, "TargetProcessId": 43}
        )
    elif label == "file":
        anchor = event(2, 11, {"TargetFilename": "C:\\synthetic\fixture.ps1", "ProcessId": 42})
    elif label == "audit":
        anchor = audit()
    else:
        return _contextual(label, stack, root)
    if label == "baseline":
        stop = int(BASE.timestamp())
        context = BaselineContext(
            Assessment(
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
            ),
            AUTH,
            (anchor.event_id,),
        )
        return Inputs((anchor,), baseline=context), anchor, None
    return Inputs((anchor,), detections(anchor)), anchor, None


def _contextual(label, stack, root):
    if label == "sequence":
        records = (launch(), network())
        correlator = Correlator(sequence_rules(RULES))
        for row in records:
            correlator.push(row, AUTH)
        return Inputs(records, correlation=correlator.finish().findings), records[0], None
    if label == "behavior":
        records = tuple(
            event(bucket * 10 + i, 3, {"SourceIp": "192.0.2.8", "DestinationPort": 445})
            for bucket in range(4)
            for i in range(8 if bucket == 3 else 2)
        )
        analyzer = Analyzer()
        findings = tuple(
            item.finding
            for row in records
            for item in analyzer.ingest(row, Scope("asset", "boot")).features
            if item.finding is not None
        )
        return Inputs(records, detections(records[-1]), findings), records[-1], None
    anchor = event(3, 22, {"QueryName": "alert.example"})
    source = Source(id="a", version="1", upstream="shared", trust="reviewed", handling="shareable")
    intel = stack.enter_context(Store(root / "intel.sqlite", AUTH.tenant, (source,)))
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
    snapshot = intel.snapshot(NOW)
    hits = match(intel, anchor, snapshot).enrichments
    return (
        Inputs((anchor,), intelligence=IntelContext(intel, snapshot, hits)),
        anchor,
        (intel, snapshot),
    )


_CASES = [
    (
        "interpreter",
        Profile.INTERPRETER,
        "process_execution",
        Category.AUTOMATION,
        Category.ATTRIBUTION,
    ),
    ("network", Profile.NETWORK, "network_activity", Category.APPLICATION, Category.COINCIDENCE),
    ("auth", Profile.AUTH, "authentication", Category.APPLICATION, Category.ATTRIBUTION),
    ("access", Profile.ACCESS, "process_access", Category.ADMINISTRATION, Category.ATTRIBUTION),
    ("file", Profile.FILE, "file_creation", Category.AUTOMATION, Category.APPLICATION),
    ("audit", Profile.AUDIT, "audit_log_clearing", Category.ADMINISTRATION, Category.TELEMETRY),
    ("baseline", Profile.BASELINE, "authentication", Category.WORKLOAD, Category.TELEMETRY),
    ("behavior", Profile.BEHAVIOR, "network_activity", Category.WORKLOAD, Category.TELEMETRY),
    ("sequence", Profile.SEQUENCE, "process_execution", Category.COINCIDENCE, Category.AUTOMATION),
    ("intel", Profile.INTELLIGENCE, "dns_activity", Category.APPLICATION, Category.INTELLIGENCE),
    ("proactive", Profile.AUTH, "authentication", Category.APPLICATION, Category.ATTRIBUTION),
]


def _setup(label, profile, kind, stack, root):
    inputs, anchor, intel_context = _input(label, stack, root)
    path, graph_path = root / "evidence.sqlite", root / "graph.sqlite"
    writer = stack.enter_context(SQLiteSpool(path))
    graph = stack.enter_context(Graph(graph_path, AUTH.tenant))
    writer.append_batch(inputs.evidence)
    graph.ingest_batch(tuple((row, AUTH) for row in inputs.evidence))
    spool, graph_view = SpoolReader(path, AUTH.tenant), GraphReader(graph_path, AUTH.tenant)
    stack.callback(spool.close)
    stack.callback(graph_view.close)
    indexed = QueryEngine(AUTH, spool)
    proactive = label == "proactive"
    hypotheses = Hypotheses(
        AUTH.tenant,
        HypothesisPolicy(allow_objectives=proactive),
        capabilities=indexed.capabilities(),
    )
    result = (
        hypotheses.objective(AUTH, profile, BASE, BASE + timedelta(minutes=1), NOW)
        if proactive
        else hypotheses.generate(AUTH, inputs, NOW)
    )
    (hypothesis,) = (item for item in result.hypotheses if item.profile is profile)
    _, sample = audit_fixture()
    grant = sample.model_copy(
        update={
            "profile": profile,
            "hypothesis_id": hypothesis.identifier,
            "requirements": tuple(sorted({kind, *(item.kind for item in hypothesis.requirements)})),
            "retained": (),
        }
    )
    if intel_context is None:
        complete = Context(hypothesis, grant, QueryEngine(AUTH, spool, graph=graph_view))
    else:
        intel, snapshot = intel_context
        grant = grant.model_copy(
            update={
                "intelligence_anchor": anchor.event_id,
                "requirements": (*grant.requirements, "intelligence_freshness"),
                "retained": (Retained(id=anchor.event_id, kind=kind, observed=anchor.event_time),),
            }
        )
        view = SourceView(
            source="intelligence", revision=intelligence_revision(snapshot), evaluated=NOW
        )
        complete = Context(
            hypothesis, grant, QueryEngine(AUTH, spool, intelligence=intel), (view,), snapshot
        )
    return anchor, Context(hypothesis, grant, indexed), complete


def _execute(planner, context):
    plan = planner.generate(
        context.hypothesis,
        context.authorization,
        NOW,
        context.query_engine.capabilities(),
        context.views,
    ).plan
    assert plan
    payload = canonical(plan).encode()
    report = (
        Investigation(lambda _: context, planner=planner, clock=lambda: NOW).submit(payload).report
    )
    assert report
    return plan, payload, report


@pytest.mark.parametrize(
    ("label", "profile", "kind", "first", "second"), _CASES, ids=[row[0] for row in _CASES]
)
def test_labeled_profile_comparison_and_follow_up(  # noqa: PLR0915, PLR0917 - whole profile contract
    tmp_path, label, profile, kind, first, second
):
    with ExitStack() as stack:
        anchor, unavailable, available = _setup(label, profile, kind, stack, tmp_path)
        planner = Planner()
        updates = {
            "retained": (Retained(id=anchor.event_id, kind=kind, observed=anchor.event_time),)
        }
        if label not in ("intel", "proactive"):
            updates.update(
                {
                    "requirements": (
                        *available.authorization.requirements,
                        "retained_evidence_freshness",
                    ),
                    "evidence_anchor": anchor.event_id,
                }
            )
        comparative = replace(
            available, authorization=available.authorization.model_copy(update=updates)
        )
        plan, payload, original = _execute(planner, comparative)
        engine = Engine(
            lambda _: comparative, lambda _: Record(original), planner=planner, clock=lambda: NOW
        )
        empty_reviews = engine.assess(payload).report
        assert empty_reviews
        assert {item.category for item in empty_reviews.propositions} == {
            Category.ORIGINAL,
            Category.MALICIOUS,
            first,
            second,
        }
        assert all(
            not item.supporting and not item.contradicting for item in empty_reviews.propositions
        )
        collected = {item.evidence_id: item for item in original.evidence}
        if anchor.event_id in collected:
            origin = next(
                item for item in collected[anchor.event_id].origins if item.role == "observation"
            )
            labels = [
                (first, "supports"),
                (Category.ORIGINAL, "contradicts"),
                (Category.MALICIOUS, "supports"),
                (Category.MALICIOUS, "contradicts"),
            ]
            reviews = tuple(
                Review(
                    hypothesis_id=plan.hypothesis_id,
                    hypothesis_revision=plan.hypothesis_revision,
                    category=category,
                    evidence_id=anchor.event_id,
                    requirement=kind,
                    query_id=origin.query_id,
                    snapshots=origin.snapshots,
                    direction=direction,
                )
                for category, direction in labels
            )
            # Synthetic review labels target real fixture observations.
            adapter = {"value": Record(original, reviews)}
            comparison = Engine(
                lambda _: comparative,
                lambda _: adapter["value"],
                planner=planner,
                clock=lambda: NOW,
            )
            report = comparison.assess(payload).report
            assert report
            verdicts = {item.category: item for item in report.propositions}
            assert verdicts[first].assessment is Status.SUPPORTED
            assert verdicts[Category.ORIGINAL].assessment is Status.CONTRADICTED
            assert verdicts[Category.MALICIOUS].assessment is Status.MIXED_EVIDENCE
            assert anchor.event_id in verdicts[second].nondiscriminating
            assert len(set(report.shared_dependencies)) == len(report.shared_dependencies)
            adapter["value"] = Record(
                original.model_copy(update={"evidence": tuple(reversed(original.evidence))}),
                (*reversed(reviews), reviews[0]),
            )
            assert comparison.assess(payload).report == report
            competing = reviews[0].model_copy(update={"category": second})
            counter = competing.model_copy(update={"direction": "contradicts"})
            adapter["value"] = Record(original, (reviews[0], competing))
            multiple = comparison.assess(payload).report
            assert multiple
            alternatives = {item.category: item for item in multiple.propositions}
            assert alternatives[first].assessment is Status.SUPPORTED
            if label in ("baseline", "behavior", "intel"):
                assert alternatives[second].assessment is Status.DEGRADED_CONTEXT
                assert "unverified_discriminating_review" in multiple.visibility
            else:
                assert alternatives[second].assessment is Status.SUPPORTED
            adapter["value"] = Record(original, (competing, counter))
            opposing = comparison.assess(payload).report
            assert opposing
            second_verdict = next(item for item in opposing.propositions if item.category is second)
            if label in ("baseline", "behavior", "intel"):
                assert not second_verdict.supporting and not second_verdict.contradicting
            else:
                assert second_verdict.assessment is Status.MIXED_EVIDENCE
        else:
            assert label == "sequence"
            assert all(
                item.assessment is Status.DEGRADED_CONTEXT for item in empty_reviews.propositions
            )
            assert not plan.steps
            assert any(
                item.reason == "related_scope_requires_resolution" for item in plan.objectives
            )
        _, bare_payload, bare = _execute(planner, unavailable)
        absent = (
            Engine(
                lambda _: unavailable,
                lambda _: Record(bare),
                planner=planner,
                reserve=Reservations(),
                clock=lambda: NOW,
            )
            .assess(bare_payload, follow_up=True)
            .report
        )
        assert absent and absent.follow_up_attempts == 0
        assert all(not item.contradicting for item in absent.propositions)
        assert all(item.assessment is Status.DEGRADED_CONTEXT for item in absent.propositions)
        follow = Engine(
            lambda _: available,
            lambda _: Record(bare),
            planner=planner,
            reserve=Reservations(),
            clock=lambda: NOW + timedelta(seconds=1),
        )
        result = follow.assess(bare_payload, follow_up=True).report
        assert result
        if label == "sequence":
            assert result.follow_up_attempts == 0
            assert result.follow_up_reason == "no_discriminating_plan"
            assert not result.evidence
            return
        assert result.follow_up_attempts > 0, (label, result.follow_up_reason, result.objectives)
        assert (result.tenant, result.entity, result.since, result.until) == (
            plan.tenant,
            plan.entity,
            plan.since,
            plan.until,
        )
        assert all(not item.supporting and not item.contradicting for item in result.propositions)
        assert all(
            row.snapshots
            and (
                row.observation_time is None or result.since <= row.observation_time < result.until
            )
            for row in result.evidence
        )
        assert (
            follow.assess(bare_payload, follow_up=True).report.follow_up_reason
            == "follow_up_refused"
        )


def test_insufficient_is_distinct_from_degraded_and_ordinary_unresolved():
    proposition = Explanation(Category.ORIGINAL, "Reviewed proposition", ("authentication",))
    identity = ("hyp_fixture", 1)
    none = frozenset()
    assert (
        compare(identity, proposition, none, none, none, False).assessment
        is Status.INSUFFICIENT_EVIDENCE
    )
    assert (
        compare(identity, proposition, none, none, none, True).assessment is Status.DEGRADED_CONTEXT
    )
    assert (
        compare(identity, proposition, frozenset({audit().event_id}), none, none, False).assessment
        is Status.UNRESOLVED
    )
