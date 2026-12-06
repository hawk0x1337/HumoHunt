"""Generated retained-context plans against independently committing spool writers."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import replace
from threading import Event

import pytest

from humohunt.graph.store import Graph
from humohunt.hunt_planner.model import Retained, canonical
from humohunt.hunt_planner.validation import plan_id
from humohunt.hunting.adapters import GraphReader, SpoolReader
from humohunt.hunting.engine import Engine as QueryEngine
from humohunt.investigation.engine import Engine
from humohunt.investigation.journal import Journal
from humohunt.investigation.model import Policy, State
from humohunt.storage.sqlite_spool import SQLiteSpool
from test_investigation import AUTH, NOW, audit, event, prepared

_POLICY = Policy(duration_ms=30_000, pages_per_step=6)


class InstrumentedQuery(QueryEngine):
    """Observe the real query adapter's result after its SQLite transaction closes."""

    def __init__(self, spool, graph=None):
        super().__init__(AUTH, spool, graph=graph)
        # QueryEngine.restricted makes a shallow view. Share hooks across budget views.
        self.instrument = {"queries": 0, "before": None, "after": None}

    def execute(self, query, evaluation_time, **options):
        self.instrument["queries"] += 1
        count = self.instrument["queries"]
        if hook := self.instrument["before"]:
            hook(count)
        result = super().execute(query, evaluation_time, **options)
        if hook := self.instrument["after"]:
            hook(count)
        return result


@pytest.fixture
def retained(tmp_path):
    path = tmp_path / "retained.sqlite"
    records = tuple(
        event(i, 4624, {"TargetUserName": "local"}, channel="Security") for i in (3, 4, 5)
    )
    with SQLiteSpool(path) as writer:
        writer.append_batch((audit(), *records))
        spool = SpoolReader(path, AUTH.tenant)
        try:
            yield tmp_path, writer, spool, records
        finally:
            spool.close()


def planned(query, records):
    planner, _, context = prepared(query, context_query=True)
    grant = context.authorization.model_copy(
        update={
            "retained": (
                *context.authorization.retained,
                *(
                    Retained(id=row.event_id, kind="authentication", observed=row.event_time)
                    for row in records
                ),
            ),
        }
    )
    plan = planner.generate(context.hypothesis, grant, NOW, query.capabilities()).plan
    assert plan
    assert any(step.query.retained_ids for step in plan.steps)
    return planner, plan, replace(context, authorization=grant)


@pytest.mark.parametrize(("repeat", "durable"), [(False, False), (True, False), (False, True)])
def test_spool_commit_invalidates_generated_plan_cursor(retained, repeat, durable):
    path, writer, spool, records = retained
    query = InstrumentedQuery(spool)
    planner, plan, context = planned(query, records)
    foreign = event(8, 4624, {"TargetUserName": "outside-grant"}, channel="Security")
    journal = Journal(path / "cursor.sqlite") if durable else None
    with (
        journal if journal is not None else nullcontext(),
        ThreadPoolExecutor(max_workers=1) as workers,
    ):

        def mutate(count):
            if count == 1:
                workers.submit(writer.append, foreign).result(timeout=5)
            if repeat and count == 3:
                workers.submit(writer.append, audit(9)).result(timeout=5)

        query.instrument["after"] = mutate
        reply = Engine(
            lambda _: context, planner=planner, policy=_POLICY, clock=lambda: NOW, journal=journal
        ).submit(canonical(plan).encode())
    report = reply.report
    assert report and report.state is State.PARTIAL
    (step,) = report.steps
    assert report.cursor_restarts == 1 and report.query_attempts == 4
    assert report.records_scanned == (4 if repeat else 5)
    assert "multiple_spool_boundaries" in step.limitations
    assert "cursor_restarted" in step.limitations
    assert len(report.evidence) == (2 if repeat else 3)
    assert {item.evidence_id for item in report.evidence} <= {item.event_id for item in records}
    assert any(len(item.origins) == 2 for item in report.evidence)
    assert report.unresolved == ("authentication",)


def test_rehashed_retained_selector_cannot_expand_the_grant(retained):
    _, _, spool, records = retained
    query = InstrumentedQuery(spool)
    planner, plan, context = planned(query, records)
    (step,) = plan.steps
    altered = step.model_copy(
        update={
            "query": step.query.model_copy(update={"retained_ids": ("ev_" + "f" * 40,)}),
        }
    )
    altered_plan = plan.model_copy(update={"steps": (altered,)})
    altered_plan = altered_plan.model_copy(update={"id": plan_id(altered_plan)})
    reply = Engine(lambda _: context, planner=planner, clock=lambda: NOW).submit(
        canonical(altered_plan).encode()
    )
    assert reply.report is None and query.instrument["queries"] == 0


@pytest.mark.parametrize("revoke", [False, True])
def test_generated_pages_stop_on_cancel_or_revocation(retained, revoke):
    _, _, spool, records = retained
    query = InstrumentedQuery(spool)
    planner, plan, context = planned(query, records)
    cancel, revoked = Event(), Event()
    denied = replace(
        context, authorization=context.authorization.model_copy(update={"active": False})
    )
    query.instrument["after"] = lambda _: (revoked if revoke else cancel).set()
    report = (
        Engine(
            lambda _: denied if revoked.is_set() else context,
            planner=planner,
            policy=_POLICY,
            clock=lambda: NOW,
        )
        .submit(
            canonical(plan).encode(),
            cancel=cancel,
        )
        .report
    )
    assert report and report.state is (State.INVALIDATED if revoke else State.CANCELLED)
    assert report.query_attempts == 1 and query.instrument["queries"] == 1
    assert len(report.evidence) == 2


def test_recover_during_generated_pagination_keeps_only_committed_page(retained):
    path, _, spool, records = retained
    query = InstrumentedQuery(spool)
    planner, plan, context = planned(query, records)

    def interrupt(count):
        if count == 2:
            raise SystemExit(43)

    query.instrument["before"] = interrupt
    payload = canonical(plan).encode()
    with Journal(path / "pagination.sqlite") as journal:
        engine = Engine(
            lambda _: context, planner=planner, policy=_POLICY, clock=lambda: NOW, journal=journal
        )
        with pytest.raises(SystemExit):
            engine.submit(payload)
        recovered = engine.recover(payload).report
    assert recovered and recovered.state is State.BUDGET_EXHAUSTED
    assert recovered.query_attempts == 2 and query.instrument["queries"] == 2
    assert recovered.records_scanned == 2 and len(recovered.evidence) == 2
    assert recovered.steps[0].outcome == "interrupted"
    assert recovered.steps[0].snapshots


@pytest.mark.parametrize("loss", [False, True])
def test_graph_gap_or_loss_keeps_qualified_subset_and_unresolved_scope(retained, loss):
    path, _, spool, records = retained
    graph_path = path / "empty-graph.sqlite"
    with Graph(graph_path, AUTH.tenant):
        view = GraphReader(graph_path, AUTH.tenant)
        try:
            query = InstrumentedQuery(spool, view)
            planner, plan, context = planned(query, records)
            assert len(plan.steps) == 2
            fallback = replace(context, query_engine=InstrumentedQuery(spool))
            resolved = iter((context, fallback)) if loss else iter(())
            report = (
                Engine(
                    lambda _: next(resolved, fallback if loss else context),
                    planner=planner,
                    policy=_POLICY,
                    clock=lambda: NOW,
                )
                .submit(canonical(plan).encode())
                .report
            )
            assert report and report.state in (State.PARTIAL, State.WAITING_FOR_SOURCE)
            assert report.adaptation_rounds == int(loss)
            assert report.unresolved == ("authentication",)
            assert {item.evidence_id for item in report.evidence} == {
                item.event_id for item in records
            }
            assert any("retained_subset_only" in step.limitations for step in report.steps)
        finally:
            view.close()
