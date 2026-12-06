"""Real process exits at Phase 17 continuation boundaries."""

import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest

from humohunt.counter_hypothesis.engine import Engine, Record, Reservations
from humohunt.counter_hypothesis.model import Policy
from humohunt.investigation.engine import Engine as Investigation
from humohunt.investigation.journal import Journal, JournalError
from humohunt.investigation.model import Policy as InvestigationPolicy
from humohunt.investigation.model import State
from test_counter_hypothesis_qualification import NOW, Planner, Profile, _execute, _setup, canonical
from test_investigation import AUTH

_CHILD = """
import hashlib, os, sys
from contextlib import ExitStack
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from humohunt.counter_hypothesis.engine import Engine, Record
from humohunt.investigation.engine import Engine as Investigation
from humohunt.investigation.journal import Journal
from test_counter_hypothesis_qualification import _setup, Planner, Profile, NOW, canonical
from test_investigation import AUTH, QueryEngine

edge, root = sys.argv[1], Path(sys.argv[2])

class CrashJournal(Journal):
    def save(self, tenant, identity, checkpoint):
        if checkpoint.follow_up_reserved and edge == "before":
            payload = canonical(checkpoint).encode("ascii")
            with self._transaction() as db:
                db.execute("UPDATE checkpoints SET payload=?, checksum=? WHERE tenant=? AND id=?",
                           (payload, hashlib.sha256(payload).digest(), tenant, identity))
                os._exit(43)
        super().save(tenant, identity, checkpoint)
        if checkpoint.follow_up_reserved and edge == "after":
            os._exit(43)

class CrashQuery(QueryEngine):
    def execute(self, *args, **kwargs):
        os._exit(43)

with ExitStack() as stack:
    _, early, late = _setup("auth", Profile.AUTH, "authentication", stack, root)
    planner = Planner()
    plan = planner.generate(early.hypothesis, early.authorization, NOW,
                            early.query_engine.capabilities(), early.views).plan
    payload = canonical(plan).encode()
    journal = stack.enter_context(CrashJournal(root / "checkpoints.sqlite"))
    original = Investigation(lambda _: early, planner=planner, clock=lambda: NOW,
                             journal=journal).submit(payload).report
    if edge == "inflight":
        late = replace(late, query_engine=CrashQuery(AUTH, late.query_engine._spool,
                                                   graph=late.query_engine._graph))
    now = NOW + timedelta(seconds=1)
    Engine(lambda _: late, lambda _: Record(original), planner=planner, journal=journal,
           clock=lambda: now).assess(payload, follow_up=True)
"""


@pytest.mark.parametrize("edge", ["before", "after", "inflight"])
def test_reservation_survives_only_committed_boundary(tmp_path, edge):
    pythonpath = (str(Path(__file__).parent), str(Path(__file__).parents[1] / "src"))
    child = subprocess.run(  # noqa: S603 - fixed local qualification fixture
        [sys.executable, "-c", _CHILD, edge, str(tmp_path)],
        env={**os.environ, "PYTHONPATH": os.pathsep.join(pythonpath)},
        timeout=20,
        check=False,
        capture_output=True,
    )
    assert child.returncode == 43, child.stderr.decode(errors="replace")
    with ExitStack() as stack:
        _, early, late = _setup("auth", Profile.AUTH, "authentication", stack, tmp_path)
        planner = Planner()
        plan = planner.generate(
            early.hypothesis, early.authorization, NOW, early.query_engine.capabilities()
        ).plan
        assert plan
        payload = canonical(plan).encode()
        now = NOW + timedelta(seconds=1)
        journal = stack.enter_context(Journal(tmp_path / "checkpoints.sqlite"))
        # The original durable receipt is retrieved with live original authorization.
        original = (
            Investigation(lambda _: early, planner=planner, clock=lambda: NOW, journal=journal)
            .recover(payload)
            .report
        )
        assert original and original.query_attempts == 0
        saved = journal.load(plan.tenant, original.investigation_id)
        assert saved and saved.follow_up_reserved == (edge != "before")
        engine = Engine(
            lambda _: late,
            lambda _: Record(original),
            planner=planner,
            journal=journal,
            clock=lambda: now,
        )
        follow = engine.assess(payload, follow_up=True).report
        assert follow
        assert follow.follow_up_attempts == int(edge == "before")
        if edge == "inflight":
            candidate = planner.generate(
                late.hypothesis, late.authorization, now, late.query_engine.capabilities()
            ).plan
            assert candidate
            # Recovery targets the known candidate checkpoint under the spent reservation.
            runner = Investigation(
                lambda _: late,
                planner=planner,
                journal=journal,
                clock=lambda: now,
                policy=InvestigationPolicy(
                    query_attempts=12, duration_ms=candidate.resources.execution_ms, evidence_ids=64
                ),
            )
            for _ in range(2):
                reply = runner.recover(canonical(candidate).encode()).report
                assert reply and reply.state is State.BUDGET_EXHAUSTED
                assert reply.query_attempts == 1 and not reply.evidence
            revoked = replace(
                late, authorization=late.authorization.model_copy(update={"active": False})
            )
            refused = Engine(
                lambda _: revoked,
                lambda _: Record(original),
                planner=planner,
                journal=journal,
                clock=lambda: now,
            ).assess(payload, follow_up=True)
            assert refused.report is None
        assert engine.assess(payload, follow_up=True).report.follow_up_reason == "follow_up_refused"


def test_concurrent_durable_claim_and_original_attempt_exhaustion(tmp_path):
    with ExitStack() as stack:
        _, _, current = _setup("auth", Profile.AUTH, "authentication", stack, tmp_path)
        planner = Planner()
        plan, payload, original = _execute(planner, current)
        assert original.query_attempts == 1
        reserved = Reservations()
        result = (
            Engine(
                lambda _: current,
                lambda _: Record(original),
                planner=planner,
                reserve=reserved,
                clock=lambda: NOW + timedelta(seconds=1),
                policy=Policy(max_total_attempts=1),
            )
            .assess(payload, follow_up=True)
            .report
        )
        assert result and result.follow_up_reason == "follow_up_budget"
        assert result.follow_up_attempts == 0 and reserved(AUTH.tenant, original.investigation_id)
        journal = stack.enter_context(Journal(tmp_path / "checkpoint.sqlite"))
        assert (
            Investigation(lambda _: current, planner=planner, clock=lambda: NOW, journal=journal)
            .submit(payload)
            .report
        )

        def attempt(_):
            try:
                return journal.reserve_follow_up(plan.tenant, original.investigation_id)
            except JournalError as exc:
                assert str(exc) == "journal_duplicate_active"
                return False

        with ThreadPoolExecutor(max_workers=8) as workers:
            assert sum(workers.map(attempt, range(16))) == 1
