"""Phase 17.3 authorization, source replay and comparative evidence tests."""

from contextlib import ExitStack
from dataclasses import replace
from datetime import timedelta

import pytest

from humohunt.context.contract import Config
from humohunt.context.entities import resolve
from humohunt.context.store import BaselineStore, candidate_token
from humohunt.counter_hypothesis.engine import Engine, Record
from humohunt.evidence_qualification.bridge import Bridge, Sources
from humohunt.evidence_qualification.model import Claim, Coverage, Request, Status
from humohunt.hunt_planner.model import SourceView
from humohunt.intelligence.store import Store
from humohunt.investigation.admission import Context, Disposition, intelligence_revision
from test_correlation_engine import OTHER_GUID
from test_counter_discriminator_boundaries import _window
from test_counter_hypothesis_qualification import _execute, _setup
from test_intelligence import A, C, feed, row
from test_investigation import (
    AUTH,
    BASE,
    NOW,
    BaselineContext,
    FeatureKind,
    Hypotheses,
    Inputs,
    Planner,
    Profile,
    QueryEngine,
    Retained,
    SpoolReader,
    SQLiteSpool,
    audit_fixture,
    event,
    launch,
    network,
)


def assess(context, sources, request):
    planner = Planner()
    _, payload, receipt = _execute(planner, context)
    compare = Engine(
        lambda _: context,
        lambda _: Record(receipt),
        planner=planner,
        bridge=Bridge(lambda _: sources),
        clock=lambda: NOW,
    )
    report = compare.assess(payload, qualifications=(request,)).report
    assert report and len(report.qualifications) == 1
    return compare, payload, report, report.qualifications[0]


def grant_rows(context, rows, kind):
    bindings = tuple(
        Retained(id=item.event_id, kind=kind, observed=item.event_time) for item in rows
    )
    return replace(
        context, authorization=context.authorization.model_copy(update={"retained": bindings})
    )


def windows(context, name, since, evidence, **options):
    return Coverage(
        id=name,
        source="fixture-collector",
        snapshot=f"capture-{name}",
        tenant=AUTH.tenant,
        entity=context.hypothesis.entity_id,
        since=since,
        until=since + timedelta(seconds=10),
        family=evidence[0].source_type,
        policy=options.pop("policy", "fixture-policy"),
        privacy="standard",
        health=options.pop("health", "verified"),
        complete=options.pop("complete", True),
        retained_since=BASE,
        retained_until=NOW,
        evidence=tuple(item.event_id for item in evidence),
        **options,
    )


def test_sequence_proof_binds_actual_spool_rows_and_never_claims_cause(tmp_path):
    with ExitStack() as stack:
        _, _, context = _setup("sequence", Profile.SEQUENCE, "process_execution", stack, tmp_path)
        rows = (launch(), network())
        context = grant_rows(context, rows, "process_execution")
        spool = context.query_engine._spool
        assert spool
        request = Request(claim=Claim.SEQUENCE, evidence=tuple(item.event_id for item in rows))
        sources = Sources(AUTH, spool, "sequence")
        engine, payload, report, proof = assess(context, sources, request)
        assert proof.status is Status.SUPPORTS and proof.boundaries and len(proof.evidence) == 2
        assert "causal_explanation_unresolved" in proof.limitations
        assert all(not item.supporting and not item.contradicting for item in report.propositions)
        reordered = request.model_copy(update={"evidence": tuple(reversed(request.evidence))})
        assert engine.assess(payload, qualifications=(reordered, reordered)).report == report
        forged = request.model_copy(update={"expected_id": "qual_" + "f" * 64})
        result = engine.assess(payload, qualifications=(forged,)).report
        assert result and result.qualifications[0].limitations == (
            "qualification_reference_mismatch",
        )
        writer = stack.enter_context(SQLiteSpool(tmp_path / "evidence.sqlite"))
        writer.append(network(second=9))
        stale = request.model_copy(update={"expected_id": proof.id})
        updated = engine.assess(payload, qualifications=(stale,)).report
        assert updated and not updated.qualifications[0].evidence


def test_unauthorized_scope_and_fabricated_reference_are_refused_before_spool_access(
    tmp_path, monkeypatch
):
    with ExitStack() as stack:
        _, _, context = _setup("sequence", Profile.SEQUENCE, "process_execution", stack, tmp_path)
        rows = (launch(), network())
        context = grant_rows(context, rows, "process_execution")
        spool = context.query_engine._spool
        assert spool
        planner = Planner()
        _, payload, receipt = _execute(planner, context)
        requested = Request(claim=Claim.SEQUENCE, evidence=(rows[0].event_id, "ev_" + "e" * 40))
        queries = []

        def no_read(reference):
            queries.append(reference)
            raise AssertionError("untrusted evidence access")

        monkeypatch.setattr(spool, "by_id", no_read)
        wrong = Sources(replace(AUTH, tenant="other"), spool, "same")
        correct = Sources(AUTH, spool, "same")
        for sources in (wrong, correct):
            compare = Engine(
                lambda _: context,
                lambda _: Record(receipt),
                planner=planner,
                bridge=Bridge(lambda _, selected=sources: selected),
                clock=lambda: NOW,
            )
            report = compare.assess(payload, qualifications=(requested,)).report
            assert report and not report.qualifications[0].evidence
        limited = compare.assess(payload, qualifications=(requested,) * 5).report
        assert limited and "qualification_unavailable" in limited.visibility
        revoked = replace(
            context, authorization=context.authorization.model_copy(update={"active": False})
        )
        compare = Engine(
            lambda _: revoked,
            lambda _: Record(receipt),
            planner=planner,
            bridge=Bridge(lambda _: correct),
            clock=lambda: NOW,
        )
        assert (
            compare.assess(payload, qualifications=(requested,)).disposition is Disposition.REJECTED
        )
        assert not queries

        active = {"context": context}

        def revoke_after_lookup(_):
            active["context"] = revoked
            return correct

        compare = Engine(
            lambda _: active["context"],
            lambda _: Record(receipt),
            planner=planner,
            bridge=Bridge(revoke_after_lookup),
            clock=lambda: NOW,
        )
        valid = requested.model_copy(update={"evidence": tuple(item.event_id for item in rows)})
        assert compare.assess(payload, qualifications=(valid,)).disposition is Disposition.REJECTED
        assert not queries


@pytest.mark.parametrize(
    ("health", "wanted"),
    [
        ("verified", Status.CONTRADICTS),
        ("interrupted", Status.SUPPORTS),
        ("unknown", Status.DEGRADED),
    ],
)
def test_visibility_assesses_attested_limits_without_promoting_behavior(tmp_path, health, wanted):
    with ExitStack() as stack:
        _, _, context = _setup("behavior", Profile.BEHAVIOR, "network_activity", stack, tmp_path)
        fields = {"SourceIp": "192.0.2.8", "DestinationPort": 445}
        rows = (event(1, 3, fields), event(31, 3, fields))
        context = grant_rows(context, rows, "network_activity")
        spool = context.query_engine._spool
        assert spool
        late = BASE + timedelta(seconds=30)
        interruptions = (
            ((late + timedelta(seconds=8), late + timedelta(seconds=9)),)
            if health == "interrupted"
            else ()
        )
        periods = (
            windows(context, "early", BASE, rows[:1]),
            windows(
                context,
                "late",
                late,
                rows[1:],
                health=health,
                complete=health == "verified",
                interruptions=interruptions,
            ),
        )
        request = Request(
            claim=Claim.VISIBILITY,
            evidence=tuple(item.event_id for item in rows),
            windows=("early", "late"),
        )
        sources = Sources(AUTH, spool, "behavior", periods)
        _, _, report, proof = assess(context, sources, request)
        assert proof.status is wanted
        assert not any(item.supporting or item.contradicting for item in report.propositions)
        missing = replace(sources, coverage=periods[:1])
        _, _, _, rejected = assess(context, missing, request)
        assert rejected.status is Status.DEGRADED and not rejected.evidence
        wrong_privacy = periods[1].model_copy(update={"privacy": "strict"})
        _, _, _, restricted = assess(
            context, replace(sources, coverage=(periods[0], wrong_privacy)), request
        )
        assert restricted.limitations == ("coverage_evidence_binding_unverified",)


@pytest.mark.parametrize(
    ("cohort_sizes", "wanted"),
    [((2, 8), Status.SUPPORTS), ((2, 2), Status.CONTRADICTS), ((2, 8, 2), Status.MIXED)],
)
def test_sampling_recomputes_retained_counts_in_independent_reviewed_windows(
    tmp_path, cohort_sizes, wanted
):
    with ExitStack() as stack:
        scope = resolve(AUTH, "asset")
        assert scope
        origin = int(BASE.timestamp())
        stores = tuple(
            stack.enter_context(
                BaselineStore(tmp_path / f"baseline-{i}", Config(window_seconds=10))
            )
            for i in range(len(cohort_sizes))
        )
        offsets = tuple(range(0, len(cohort_sizes) * 30, 10))
        observed_offset = offsets[-1] + 20
        periods = tuple(
            _window(offset, cohort_sizes[index // 3]) for index, offset in enumerate(offsets)
        )
        observed = _window(observed_offset, 8)
        for cohort, store in enumerate(stores):
            for slot in range(cohort * 3, cohort * 3 + 3):
                store.observe(scope, FeatureKind.AUTH_FAILURE, origin + slot * 10, periods[slot])
            store.promote(
                scope,
                FeatureKind.AUTH_FAILURE,
                candidate_token(store.snapshot(scope, FeatureKind.AUTH_FAILURE)),
            )
        stats = stores[0].assess_retained_window(
            scope,
            FeatureKind.AUTH_FAILURE,
            origin + observed_offset,
            observed,
            stores[0].snapshot(scope, FeatureKind.AUTH_FAILURE),
        )
        path = tmp_path / "spool.sqlite"
        rows = tuple(item for period in (*periods, observed) for item in period)
        stack.enter_context(SQLiteSpool(path)).append_batch(rows)
        spool = SpoolReader(path, AUTH.tenant)
        stack.callback(spool.close)
        query = QueryEngine(AUTH, spool)
        (hypothesis,) = (
            Hypotheses(AUTH.tenant, capabilities=query.capabilities())
            .generate(
                AUTH,
                Inputs(
                    observed,
                    baseline=BaselineContext(
                        stats, AUTH, tuple(item.event_id for item in observed)
                    ),
                ),
                NOW,
            )
            .hypotheses
        )
        _, seed = audit_fixture()
        grant = seed.model_copy(
            update={
                "profile": Profile.BASELINE,
                "hypothesis_id": hypothesis.identifier,
                "requirements": ("authentication",),
                "retained": (),
            }
        )
        context = grant_rows(Context(hypothesis, grant, query), rows, "authentication")
        coverage = tuple(
            windows(context, f"w{i}", BASE + timedelta(seconds=offset), period)
            for i, (offset, period) in enumerate(
                zip((*offsets, observed_offset), (*periods, observed), strict=True)
            )
        )
        request = Request(
            claim=Claim.SAMPLING,
            evidence=tuple(item.event_id for item in rows),
            windows=tuple(item.id for item in coverage),
        )
        sources = Sources(AUTH, spool, "history", coverage, stores, FeatureKind.AUTH_FAILURE)
        _, _, _, proof = assess(context, sources, request)
        assert proof.status is wanted and proof.baseline_revisions == (1,) * len(cohort_sizes)
        assert proof.sample_counts == (*((3,) * len(cohort_sizes)), 8)
        assert tuple(item.outcome for item in proof.cohorts) == tuple(
            "expected" if amount == 8 else "deviation" for amount in cohort_sizes
        )
        assert tuple(window for item in proof.cohorts for window in item.windows) == tuple(
            item.id for item in coverage[:-1]
        )
        assert proof.boundaries and set(proof.evidence) == {item.event_id for item in rows}
        changed = coverage[0].model_copy(update={"policy": "incompatible"})
        _, _, _, rejected = assess(
            context, replace(sources, coverage=(changed, *coverage[1:])), request
        )
        assert rejected.status is Status.DEGRADED


def test_intelligence_lifecycle_is_bound_to_pinned_and_live_shareable_revisions(tmp_path):
    with ExitStack() as stack:
        anchor, _, context = _setup("intel", Profile.INTELLIGENCE, "dns_activity", stack, tmp_path)
        spool, store = context.query_engine._spool, context.query_engine._intelligence
        assert spool and store
        sources = Sources(AUTH, spool, "intel", intelligence=store)
        request = Request(claim=Claim.INTELLIGENCE, evidence=(anchor.event_id,))
        _, _, _, before = assess(context, sources, request)
        assert before.status is Status.CONTRADICTS and len(before.lifecycle) == 1
        store.import_bytes(
            "a",
            feed(
                row(
                    modified=(BASE + timedelta(seconds=5)).isoformat(),
                    revoked=True,
                    handling="shareable",
                )
            ),
            "json",
            NOW,
        )
        _, _, report, after = assess(context, sources, request)
        assert after.status is Status.SUPPORTS
        assert {item.at_evaluation for item in after.lifecycle} == {"active", "revoked"}
        assert len({item.snapshot for item in after.lifecycle}) == 2
        assert "alert.example" not in report.export()
        assert {item.evidence_id for item in after.lifecycle} == {anchor.event_id}


def test_independently_observed_wrong_process_does_not_contradict_a_causal_explanation(tmp_path):
    with ExitStack() as stack:
        _, _, context = _setup("sequence", Profile.SEQUENCE, "process_execution", stack, tmp_path)
        first, joined = launch(), network()
        unrelated = network(second=4, guid=OTHER_GUID)
        writer = stack.enter_context(SQLiteSpool(tmp_path / "evidence.sqlite"))
        writer.append(unrelated)
        context = grant_rows(context, (first, joined, unrelated), "process_execution")
        spool = context.query_engine._spool
        assert spool
        sources = Sources(AUTH, spool, "correlation")
        offered = Request(claim=Claim.SEQUENCE, evidence=(first.event_id, unrelated.event_id))
        _, _, report, proof = assess(context, sources, offered)
        assert proof.status is Status.INSUFFICIENT and not proof.evidence
        assert proof.limitations == ("sequence_stage_binding_unavailable",)
        assert all(not item.contradicting for item in report.propositions)
        original = Request(claim=Claim.SEQUENCE, evidence=(first.event_id, joined.event_id))
        _, _, _, verified = assess(context, sources, original)
        assert verified.status is Status.SUPPORTS
        assert set(verified.evidence) == {first.event_id, joined.event_id}


def test_mixed_lifecycle_keeps_distinct_shareable_sources_and_pins(tmp_path):
    with ExitStack() as stack:
        anchor, _, initial = _setup("intel", Profile.INTELLIGENCE, "dns_activity", stack, tmp_path)
        spool = initial.query_engine._spool
        assert spool
        secondary = C.model_copy(update={"handling": "shareable"})
        store = stack.enter_context(Store(tmp_path / "mixed.sqlite", AUTH.tenant, (A, secondary)))
        expiration = BASE + timedelta(seconds=5)
        store.import_bytes(
            A.id,
            feed(
                row(
                    valid_until=expiration.isoformat(),
                    handling="shareable",
                )
            ),
            "json",
            BASE,
        )
        pinned = store.snapshot(NOW)
        store.import_bytes(secondary.id, feed(row(id="another", handling="shareable")), "json", NOW)
        context = replace(
            initial,
            query_engine=QueryEngine(AUTH, spool, intelligence=store),
            intelligence=pinned,
            views=(
                SourceView(
                    source="intelligence", evaluated=NOW, revision=intelligence_revision(pinned)
                ),
            ),
        )
        _, _, report, qualified = assess(
            context,
            Sources(AUTH, spool, "intel", intelligence=store),
            Request(claim=Claim.INTELLIGENCE, evidence=(anchor.event_id,)),
        )
        assert qualified.status is Status.MIXED
        assert {item.at_evaluation for item in qualified.lifecycle} == {"active", "expired"}
        assert all(item.at_observation == "active" for item in qualified.lifecycle)
        assert len({item.snapshot for item in qualified.lifecycle}) == 2
        assert len({item.source for item in qualified.lifecycle}) == 2
        assert {item.evidence_id for item in qualified.lifecycle} == {anchor.event_id}
        assert not any(item.supporting or item.contradicting for item in report.propositions)
