"""Qualification of durable read-only investigation boundaries."""

import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from threading import Event

import pytest

from humohunt.context.entities import Authority
from humohunt.graph.store import Graph
from humohunt.hunt_planner.model import Retained, SourceView, canonical
from humohunt.hunting.adapters import GraphReader, SpoolReader
from humohunt.hunting.engine import Engine as QueryEngine
from humohunt.hypothesis.engine import Engine as Hypotheses
from humohunt.hypothesis.grounding import Inputs
from humohunt.hypothesis.model import Contradiction, Profile
from humohunt.hypothesis.model import Policy as HypothesisPolicy
from humohunt.investigation.admission import Disposition
from humohunt.investigation.engine import Engine
from humohunt.investigation.journal import Journal, JournalError
from humohunt.investigation.model import Policy, State
from humohunt.privacy import PrivacyMode
from humohunt.storage.sqlite_spool import SQLiteSpool
from test_investigation import AUTH, BASE, NOW, audit, detections, event, prepared

_POLICY = Policy(duration_ms=30_000)
_CHILD = """
import os
import sys
from pathlib import Path
from test_investigation import AUTH, NOW, prepared
from humohunt.hunting.adapters import SpoolReader
from humohunt.hunting.engine import Engine as QueryEngine
from humohunt.hunt_planner.model import canonical
from humohunt.investigation.engine import Engine
from humohunt.investigation.journal import Journal
from humohunt.investigation.model import Policy

class CrashingJournal(Journal):
    def save(self, tenant, identifier, checkpoint):
        if checkpoint.records and checkpoint.terminal is None:
            if sys.argv[3] == "before":
                # Exit after SQLite writes the update and before the transaction commits.
                with self._transaction() as db:
                    db.execute("UPDATE checkpoints SET checksum=? WHERE tenant=? AND id=?",
                               (b"uncommitted", tenant, identifier))
                    os._exit(43)
            super().save(tenant, identifier, checkpoint)
            os._exit(43)
        super().save(tenant, identifier, checkpoint)

class CrashingQuery(QueryEngine):
    def execute(self, *args, **kwargs):
        if sys.argv[3] == "query":
            os._exit(43)
        return super().execute(*args, **kwargs)

spool = SpoolReader(Path(sys.argv[1]), AUTH.tenant)
planner, plan, context = prepared(CrashingQuery(AUTH, spool))
with CrashingJournal(Path(sys.argv[2])) as journal:
    Engine(lambda _: context, planner=planner, clock=lambda: NOW,
           policy=Policy(duration_ms=30_000), journal=journal).submit(canonical(plan).encode())
"""


@pytest.mark.parametrize("edge", ["before", "after", "query"])
def test_process_exit_at_durable_step_boundaries(tmp_path, edge):
    spool_path, journal_path = tmp_path / "events.sqlite", tmp_path / "investigation.sqlite"
    with SQLiteSpool(spool_path) as writer:
        writer.append(audit())

    paths = (str(Path(__file__).parent), str(Path(__file__).parents[1] / "src"))
    child = subprocess.run(  # noqa: S603 - fixed Python fixture with local paths
        [sys.executable, "-c", _CHILD, str(spool_path), str(journal_path), edge],
        env={**os.environ, "PYTHONPATH": os.pathsep.join(paths)},
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert child.returncode == 43, child.stderr.decode(errors="replace")

    spool = SpoolReader(spool_path, AUTH.tenant)
    try:
        planner, plan, context = prepared(QueryEngine(AUTH, spool))
        payload = canonical(plan).encode()
        revoked = replace(
            context,
            authorization=context.authorization.model_copy(
                update={"active": False},
            ),
        )
        with Journal(journal_path) as journal:
            denied = Engine(
                lambda _: revoked,
                planner=planner,
                journal=journal,
                clock=lambda: NOW,
                policy=_POLICY,
            ).recover(payload)
            assert denied.disposition is Disposition.REJECTED and denied.report is None
            engine = Engine(
                lambda _: context,
                planner=planner,
                journal=journal,
                clock=lambda: NOW,
                policy=_POLICY,
            )
            assert engine.submit(payload).reason == "recovery_required"
            recovered = engine.recover(payload)
            assert recovered.report
            assert recovered.report.query_attempts == 1
            if edge == "after":
                assert recovered.report.state is State.COMPLETED
                (item,) = recovered.report.evidence
                assert item.origins[0].snapshots
            else:
                assert recovered.report.state is State.BUDGET_EXHAUSTED
                assert recovered.report.steps[0].outcome == "interrupted"
                assert not recovered.report.evidence
            assert engine.recover(payload).report == recovered.report
            assert journal.forget_terminal(AUTH.tenant, recovered.report.investigation_id)
    finally:
        spool.close()


def test_quota_owner_isolation_and_corruption(tmp_path):
    path, spool_path = tmp_path / "journal.sqlite", tmp_path / "evidence.sqlite"
    with SQLiteSpool(spool_path) as writer:
        writer.append(audit())
    spool = SpoolReader(spool_path, AUTH.tenant)
    try:
        planner, plan, context = prepared(QueryEngine(AUTH, spool))
        payload = canonical(plan).encode()
        with Journal(path, rows=1) as journal:
            with pytest.raises(JournalError, match="journal_owner_busy"):
                Journal(path, rows=1)
            engine = Engine(
                lambda _: context,
                planner=planner,
                journal=journal,
                clock=lambda: NOW,
                policy=_POLICY,
            )
            completed = engine.submit(payload).report
            assert completed and completed.state is State.COMPLETED
            assert journal.load("other", completed.investigation_id) is None

            checkpoint = journal.load(plan.tenant, completed.investigation_id)
            assert checkpoint
            with pytest.raises(JournalError, match="journal_capacity"):
                journal.save(plan.tenant, "another", checkpoint)
        with sqlite3.connect(path) as db:
            db.execute("UPDATE checkpoints SET checksum=?", (b"corrupt",))
        with Journal(path, rows=1) as journal:
            reply = Engine(
                lambda _: context,
                planner=planner,
                journal=journal,
                clock=lambda: NOW,
                policy=_POLICY,
            ).recover(payload)
            assert reply.reason == "journal_corrupt" and reply.report is None
    finally:
        spool.close()


def test_stale_binding_executes_only_a_revalidated_fallback(tmp_path):

    spool_path, graph_path = tmp_path / "events.sqlite", tmp_path / "graph.sqlite"
    with SQLiteSpool(spool_path) as writer, Graph(graph_path, AUTH.tenant):
        writer.append(audit())
        spool, graph = SpoolReader(spool_path, AUTH.tenant), GraphReader(graph_path, AUTH.tenant)
        try:
            query = QueryEngine(AUTH, spool, graph=graph)
            planner, _, context = prepared(query, context_query=True)
            grant = context.authorization.model_copy(
                update={
                    "requirements": (
                        *context.authorization.requirements,
                        "retained_evidence_freshness",
                    ),
                    "evidence_anchor": audit().event_id,
                }
            )
            context = replace(context, authorization=grant)
            original = replace(context, views=(SourceView(source="spool", revision="one"),))
            changed = replace(
                context,
                views=(SourceView(source="spool", revision="two"),),
                query_engine=QueryEngine(AUTH, spool),
            )
            plan = planner.generate(
                original.hypothesis,
                original.authorization,
                NOW,
                query.capabilities(),
                original.views,
            ).plan
            assert plan and len(plan.steps) == 2
            contexts = iter((original, changed))
            engine = Engine(lambda _: next(contexts, changed), planner=planner, clock=lambda: NOW)
            report = engine.submit(canonical(plan).encode()).report
            assert report and report.state is State.WAITING_FOR_SOURCE
            assert report.adaptation_rounds == 1 and report.query_attempts == 1
            assert report.evidence[0].origins[0].snapshots[0][0] == "spool"
            assert report.unresolved == ("authentication",)
        finally:
            graph.close()
            spool.close()


def test_slow_tenant_isolated_from_other_tenant_and_cancelled(tmp_path):
    path = tmp_path / "slow.sqlite"
    with SQLiteSpool(path) as writer:
        writer.append(audit())
    spool = SpoolReader(path, AUTH.tenant)
    entered, release, cancel = Event(), Event(), Event()

    class SlowQuery(QueryEngine):
        def execute(self, *args, **kwargs):
            entered.set()
            assert release.wait(5)
            return super().execute(*args, **kwargs)

    try:
        planner, plan, slow = prepared(SlowQuery(AUTH, spool))
        authority = Authority("other", "asset", "boot")
        query = QueryEngine(authority)
        (hypothesis,) = (
            Hypotheses(
                authority.tenant,
                HypothesisPolicy(allow_objectives=True),
            )
            .objective(authority, Profile.AUTH, BASE, BASE + timedelta(minutes=1), NOW)
            .hypotheses
        )
        grant = slow.authorization.model_copy(
            update={
                "authority": authority,
                "hypothesis_id": hypothesis.identifier,
                "profile": hypothesis.profile,
                "requirements": ("authentication",),
                "retained": (),
                "evidence_anchor": None,
            }
        )
        other = replace(slow, authorization=grant, hypothesis=hypothesis, query_engine=query)
        other_plan = planner.generate(hypothesis, grant, NOW, query.capabilities()).plan
        assert other_plan
        engine = Engine(
            lambda request: slow if request.tenant == AUTH.tenant else other,
            planner=planner,
            policy=Policy(concurrent=2),
            clock=lambda: NOW,
        )
        payload = canonical(plan).encode()
        with ThreadPoolExecutor(max_workers=1) as workers:
            busy = workers.submit(engine.submit, payload, cancel=cancel)
            try:
                assert entered.wait(5)
                assert engine.submit(payload).disposition is Disposition.DEFERRED
                report = engine.submit(canonical(other_plan).encode()).report
                assert report and report.state is State.WAITING_FOR_SOURCE
                cancel.set()
            finally:
                release.set()
            cancelled = busy.result(timeout=5).report
        assert cancelled and cancelled.state is State.CANCELLED
        assert engine.diagnostics().active == 0 and engine.diagnostics().deferred == 1
    finally:
        spool.close()


def test_strict_opposing_context_is_preserved_without_raw_telemetry(tmp_path):
    path = tmp_path / "strict.sqlite"
    marker = "private-fixture-value"
    anchor = event(
        1, 1102, {"SubjectUserName": marker}, channel="Security", mode=PrivacyMode.STRICT
    )
    login = event(7, 4624, {"TargetUserName": marker}, channel="Security", mode=PrivacyMode.STRICT)
    with SQLiteSpool(path) as writer:
        writer.append_batch((anchor, login))
    spool = SpoolReader(path, AUTH.tenant)
    try:
        query = QueryEngine(AUTH, spool)
        planner, _, context = prepared(query)
        (hypothesis,) = (
            Hypotheses(
                AUTH.tenant,
                capabilities=query.capabilities(),
            )
            .generate(AUTH, Inputs((anchor, login), detections(anchor)), NOW)
            .hypotheses
        )
        hypothesis = replace(
            hypothesis, contradictions=(Contradiction("reviewed_context", (anchor.event_id,)),)
        )
        grant = context.authorization.model_copy(
            update={
                "hypothesis_id": hypothesis.identifier,
                "evidence_anchor": anchor.event_id,
                "requirements": (
                    *context.authorization.requirements,
                    "qualified_field_context",
                ),
                "retained": (
                    Retained(
                        id=anchor.event_id, kind="audit_log_clearing", observed=anchor.event_time
                    ),
                    Retained(id=login.event_id, kind="authentication", observed=login.event_time),
                ),
            }
        )
        candidate = planner.generate(hypothesis, grant, NOW, query.capabilities())
        plan = candidate.plan
        assert plan, (candidate.reasons, hypothesis.profile, hypothesis.requirements)
        with Journal(tmp_path / "strict-journal.sqlite") as journal:
            engine = Engine(
                lambda _: replace(context, hypothesis=hypothesis, authorization=grant),
                planner=planner,
                clock=lambda: NOW,
                journal=journal,
                policy=_POLICY,
            )
            report = engine.submit(canonical(plan).encode()).report
            assert report and report.assessment == "unresolved"
            assert "qualified_field_context" in report.unresolved
            (row,) = report.evidence
            assert row.evidence_id == anchor.event_id
            assert row.origins[0].role == "opposing_context" and row.origins[0].snapshots
            checkpoint = journal.load(report.tenant, report.investigation_id)
            assert checkpoint and marker not in canonical(checkpoint)
    finally:
        spool.close()


def test_recovery_continues_next_independent_step(tmp_path):
    class StopAfterFirstStep(Journal):
        def save(self, tenant, investigation_id, checkpoint):
            super().save(tenant, investigation_id, checkpoint)
            if checkpoint.records and checkpoint.terminal is None:
                raise SystemExit(43)

    spool_path, graph_path = tmp_path / "events.sqlite", tmp_path / "graph.sqlite"
    journal_path = tmp_path / "resume.sqlite"
    with SQLiteSpool(spool_path) as writer, Graph(graph_path, AUTH.tenant) as store:
        auth_event = event(7, 4624, {"TargetUserName": "local"}, channel="Security")
        writer.append_batch((audit(), auth_event))
        store.ingest(auth_event, AUTH)
        spool, graph = SpoolReader(spool_path, AUTH.tenant), GraphReader(graph_path, AUTH.tenant)
        try:
            query = QueryEngine(AUTH, spool, graph=graph)
            planner, _, context = prepared(query, context_query=True)
            context = replace(
                context,
                authorization=context.authorization.model_copy(
                    update={
                        "requirements": (
                            *context.authorization.requirements,
                            "retained_evidence_freshness",
                        ),
                        "evidence_anchor": audit().event_id,
                    }
                ),
            )
            plan = planner.generate(
                context.hypothesis, context.authorization, NOW, query.capabilities()
            ).plan
            assert plan and len(plan.steps) == 2
            payload = canonical(plan).encode()
            with StopAfterFirstStep(journal_path) as journal, pytest.raises(SystemExit):
                Engine(
                    lambda _: context,
                    planner=planner,
                    journal=journal,
                    policy=_POLICY,
                    clock=lambda: NOW,
                ).submit(payload)
            with Journal(journal_path) as journal:
                reply = Engine(
                    lambda _: context,
                    planner=planner,
                    journal=journal,
                    policy=_POLICY,
                    clock=lambda: NOW,
                ).recover(payload)
            assert reply.report and reply.report.state is State.PARTIAL
            assert reply.report.query_attempts == 2
            assert all(record.attempts == 1 for record in reply.report.steps)
            assert {item.evidence_id for item in reply.report.evidence} == {
                audit().event_id,
                auth_event.event_id,
            }
        finally:
            graph.close()
            spool.close()
