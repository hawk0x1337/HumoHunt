"""Counter-hypothesis qualification against real investigation receipts."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from threading import Event

import pytest

from humohunt.counter_hypothesis.engine import Engine, Record, Reservations
from humohunt.counter_hypothesis.model import Category, Policy, Report, Review, Status
from humohunt.counter_hypothesis.policy import generate
from humohunt.evidence_qualification.bridge import Bridge
from humohunt.graph.store import Graph
from humohunt.hunt_planner.model import canonical
from humohunt.hunting.adapters import GraphReader, SpoolReader
from humohunt.hunting.engine import Engine as QueryEngine
from humohunt.hypothesis.model import Profile
from humohunt.investigation.admission import Disposition
from humohunt.investigation.engine import Engine as Investigation
from humohunt.investigation.journal import Journal
from humohunt.storage.sqlite_spool import SQLiteSpool
from test_investigation import AUTH, NOW, audit, event, prepared


@pytest.fixture
def indexed(tmp_path):
    path = tmp_path / "counter.sqlite"
    with SQLiteSpool(path) as writer:
        writer.append(audit())
        spool = SpoolReader(path, AUTH.tenant)
        try:
            planner, plan, context = prepared(QueryEngine(AUTH, spool))
            payload = canonical(plan).encode()
            report = (
                Investigation(lambda _: context, planner=planner, clock=lambda: NOW)
                .submit(payload)
                .report
            )
            assert report
            yield planner, plan, context, payload, report
        finally:
            spool.close()


def review(plan, report, category, direction):
    (evidence,) = report.evidence
    (origin,) = evidence.origins
    return Review(
        hypothesis_id=plan.hypothesis_id,
        hypothesis_revision=plan.hypothesis_revision,
        category=category,
        evidence_id=evidence.evidence_id,
        requirement="audit_log_clearing",
        query_id=origin.query_id,
        snapshots=origin.snapshots,
        direction=direction,
    )


@pytest.mark.parametrize("profile", list(Profile))
def test_every_profile_has_independent_bounded_alternatives(profile):
    explanations = generate(profile, "Original proposition", ("authentication",))
    assert {item.category for item in explanations} >= {Category.ORIGINAL, Category.MALICIOUS}
    assert len({item.category for item in explanations}) == len(explanations) == 4
    assert explanations == tuple(sorted(explanations, key=lambda item: item.category))


def test_disagreement_and_duplicate_reviews_are_symmetric(indexed):
    planner, plan, context, payload, original = indexed
    benign = review(plan, original, Category.ADMINISTRATION, "supports")
    contradicts = review(plan, original, Category.ORIGINAL, "contradicts")
    malicious = review(plan, original, Category.MALICIOUS, "supports")
    contrary = review(plan, original, Category.MALICIOUS, "contradicts")
    reviews = (benign, contradicts, malicious, contrary)
    adapter = {"value": Record(original, reviews)}
    engine = Engine(
        lambda _: context, lambda _: adapter["value"], planner=planner, clock=lambda: NOW
    )
    first = engine.assess(payload).report
    assert first
    results = {item.category: item for item in first.propositions}
    assert results[Category.ADMINISTRATION].assessment is Status.SUPPORTED
    assert results[Category.ORIGINAL].assessment is Status.CONTRADICTED
    assert results[Category.MALICIOUS].assessment is Status.MIXED_EVIDENCE
    assert first.shared_dependencies == (audit().event_id,)
    adapter["value"] = Record(original, (*reversed(reviews), benign, benign))
    assert engine.assess(payload).report == first


def test_missing_independent_review_or_snapshot_is_not_contradiction(indexed):
    planner, plan, context, payload, original = indexed
    fabricated = review(plan, original, Category.ORIGINAL, "contradicts").model_copy(
        update={"snapshots": (("spool", "99999"),)}
    )
    report = (
        Engine(
            lambda _: context,
            lambda _: Record(original, (fabricated,)),
            planner=planner,
            clock=lambda: NOW,
        )
        .assess(payload)
        .report
    )
    assert report
    assert "unverified_discriminating_review" in report.visibility
    assert all(not item.supporting and not item.contradicting for item in report.propositions)
    assert all(item.nondiscriminating == (audit().event_id,) for item in report.propositions)


def test_restricted_origin_cannot_support_a_claim(indexed):
    planner, plan, context, payload, original = indexed
    (evidence,) = original.evidence
    (origin,) = evidence.origins
    restricted = original.model_copy(
        update={
            "evidence": (
                evidence.model_copy(
                    update={
                        "origins": (
                            origin.model_copy(update={"availability": (("code", "removed"),)}),
                        ),
                    }
                ),
            )
        }
    )
    submitted = review(plan, restricted, Category.MALICIOUS, "supports")
    report = (
        Engine(
            lambda _: context,
            lambda _: Record(restricted, (submitted,)),
            planner=planner,
            clock=lambda: NOW,
        )
        .assess(payload)
        .report
    )
    assert report and "privacy_restricted" in report.visibility
    assert all(not item.supporting and not item.contradicting for item in report.propositions)


def test_cross_tenant_receipt_and_revoked_scope_are_rejected(indexed):
    planner, _, context, payload, original = indexed
    swapped = original.model_copy(update={"tenant": "another"})
    engine = Engine(
        lambda _: context, lambda _: Record(swapped), planner=planner, clock=lambda: NOW
    )
    assert engine.assess(payload).disposition is Disposition.REJECTED
    revoked = replace(
        context, authorization=context.authorization.model_copy(update={"active": False})
    )
    denied = Engine(
        lambda _: revoked, lambda _: Record(original), planner=planner, clock=lambda: NOW
    )
    assert denied.assess(payload, follow_up=True).report is None


def test_malicious_support_remains_specific_and_expired_plan_is_rejected(indexed):
    planner, plan, context, payload, original = indexed
    supporting = review(plan, original, Category.MALICIOUS, "supports")
    engine = Engine(
        lambda _: context,
        lambda _: Record(original, (supporting,)),
        planner=planner,
        clock=lambda: NOW,
    )
    report = engine.assess(payload).report
    assert report
    labeled = {item.category: item for item in report.propositions}
    assert labeled[Category.MALICIOUS].assessment is Status.SUPPORTED
    assert labeled[Category.ORIGINAL].assessment is not Status.CONTRADICTED
    assert report.qualified_reviews == (supporting,)
    stale = Engine(
        lambda _: context, lambda _: Record(original), planner=planner, clock=lambda: plan.expires
    )
    assert stale.assess(payload).disposition is Disposition.REJECTED


def test_intelligence_context_and_coverage_gaps_do_not_prove_intent(indexed):
    planner, plan, context, payload, original = indexed
    (item,) = original.evidence
    (origin,) = item.origins
    restricted = original.model_copy(
        update={
            "limitations": (
                "intelligence_snapshot_unavailable",
                "independent_source_snapshots",
                "graph_coverage_unverified",
                "ambiguous_identity",
            ),
            "evidence": (
                item.model_copy(
                    update={
                        "origins": (origin.model_copy(update={"role": "intelligence_context"}),),
                    }
                ),
            ),
        }
    )
    suspicious = review(plan, restricted, Category.MALICIOUS, "supports")
    report = (
        Engine(
            lambda _: context,
            lambda _: Record(restricted, (suspicious,)),
            planner=planner,
            clock=lambda: NOW,
        )
        .assess(payload)
        .report
    )
    assert report and "intelligence_snapshot_unavailable" in report.visibility
    assert "ambiguous_identity" in report.visibility and not report.qualified_reviews
    assert all(item.assessment is Status.DEGRADED_CONTEXT for item in report.propositions)


def test_input_flood_and_concurrency_are_bounded(indexed):
    planner, plan, context, payload, original = indexed
    supplied = review(plan, original, Category.ADMINISTRATION, "supports")
    flooded = Engine(
        lambda _: context,
        lambda _: Record(original, (supplied, supplied)),
        planner=planner,
        policy=Policy(max_evidence=1),
        clock=lambda: NOW,
    )
    assert flooded.assess(payload).disposition is Disposition.REJECTED
    entered, release = Event(), Event()

    def read(_):
        entered.set()
        assert release.wait(3)
        return Record(original)

    engine = Engine(
        lambda _: context, read, planner=planner, policy=Policy(concurrent=1), clock=lambda: NOW
    )
    with ThreadPoolExecutor(max_workers=1) as workers:
        pending = workers.submit(engine.assess, payload)
        try:
            assert entered.wait(3)
            assert engine.assess(payload).reason == "comparison_capacity"
        finally:
            release.set()
        assert pending.result(timeout=3).report


def test_durable_follow_up_token_survives_reopen(tmp_path, indexed):
    planner, _, context, payload, original = indexed
    path = tmp_path / "comparison-journal.sqlite"
    with Journal(path) as journal:
        assert (
            Investigation(
                lambda _: context,
                planner=planner,
                clock=lambda: NOW,
                journal=journal,
            )
            .submit(payload)
            .report
        )
        assert not journal.reserve_follow_up("another", original.investigation_id)
        assert journal.reserve_follow_up(original.tenant, original.investigation_id)
    with Journal(path) as journal:
        assert not journal.reserve_follow_up(original.tenant, original.investigation_id)


def test_discriminating_follow_up_uses_newly_available_graph_and_one_reservation(tmp_path):
    spool_path, graph_path = tmp_path / "spool.sqlite", tmp_path / "graph.sqlite"
    login = event(7, 4624, {"TargetUserName": "local"}, channel="Security")
    with SQLiteSpool(spool_path) as writer, Graph(graph_path, AUTH.tenant) as graph:
        writer.append_batch((audit(), login))
        graph.ingest(login, AUTH)
        spool, view = SpoolReader(spool_path, AUTH.tenant), GraphReader(graph_path, AUTH.tenant)
        try:
            planner, plan, initial = prepared(QueryEngine(AUTH, spool), context_query=True)
            payload = canonical(plan).encode()
            original = (
                Investigation(lambda _: initial, planner=planner, clock=lambda: NOW)
                .submit(payload)
                .report
            )
            assert original and original.query_attempts == 0
            improved = replace(initial, query_engine=QueryEngine(AUTH, spool, graph=view))
            reserve = Reservations()

            def clock():
                return NOW + timedelta(seconds=1)

            engine = Engine(
                lambda _: improved,
                lambda _: Record(original),
                planner=planner,
                reserve=reserve,
                clock=clock,
            )
            report = engine.assess(payload, follow_up=True).report
            assert report and report.follow_up_attempts == 1
            assert report.objectives == ("authentication",)
            assert "independent_investigation_snapshots" in report.visibility
            assert {item.evidence_id for item in report.evidence} == {login.event_id}
            assert all(
                not item.supporting and not item.contradicting for item in report.propositions
            )
            repeated = engine.assess(payload, follow_up=True).report
            assert repeated and repeated.follow_up_reason == "follow_up_refused"
            budget = Engine(
                lambda _: improved,
                lambda _: Record(original),
                planner=planner,
                reserve=Reservations(),
                policy=Policy(duration_ms=100),
                clock=clock,
            )
            limited = budget.assess(payload, follow_up=True).report
            assert limited and limited.follow_up_reason == "follow_up_budget"

            revoked = Event()

            def live(_):
                if not revoked.is_set():
                    return improved
                return replace(
                    improved,
                    authorization=improved.authorization.model_copy(
                        update={"active": False},
                    ),
                )

            def reserve_then_revoke(_tenant, _identifier):
                revoked.set()
                return True

            denied = Engine(
                live,
                lambda _: Record(original),
                planner=planner,
                reserve=reserve_then_revoke,
                clock=clock,
            )
            assert denied.assess(payload, follow_up=True).disposition is Disposition.REJECTED
        finally:
            view.close()
            spool.close()


@pytest.mark.parametrize("oversize", [False, True])
def test_comparison_only_serializes_once_and_never_resolves_an_idle_bridge(
    indexed, monkeypatch, oversize
):
    planner, _, context, payload, receipt = indexed
    exports = []
    original = Report.export

    def export_once(report):
        exports.append(report.id)
        return "x" * 100_000 if oversize else original(report)

    def unused(_plan):
        pytest.fail("idle qualification bridge must not resolve evidence")

    monkeypatch.setattr(Report, "export", export_once)
    engine = Engine(
        lambda _: context,
        lambda _: Record(receipt),
        planner=planner,
        clock=lambda: NOW,
        bridge=Bridge(unused),
    )
    result = engine.assess(payload)
    assert len(exports) == 1
    assert result.disposition is (Disposition.DEFERRED if oversize else Disposition.ACCEPTED)
