"""Bounded, caller-driven investigation execution."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass, field
from datetime import UTC, datetime
from threading import Event, Lock
from time import monotonic, perf_counter_ns, time_ns

from humohunt.hunt_planner.engine import Planner
from humohunt.hunt_planner.model import (
    MAX_PLAN_BYTES,
    Coverage,
    HuntPlan,
    Kind,
    PlannerError,
    Resources,
    Step,
    canonical,
    digest,
    load_plan,
)
from humohunt.hunt_planner.validation import add
from humohunt.hunting.model import Completion, QueryError

from .admission import AdmissionError, Disposition, Resolve, authorize, rebind
from .journal import Checkpoint, Journal, JournalError
from .model import TRANSITIONS, Policy, Report, State, StepRecord
from .provenance import Ledger, validate_result

_DEFAULT = Policy()
_COMPLETE = Completion.COMPLETE_FOR_DECLARED_SCOPE
_FINDING = re.compile(r"(?:behavior|correlation|finding|intel)_[a-f0-9]{64}")
_DEFERRED = frozenset(
    {
        "concurrent_planning_capacity",
        "planning_deadline",
        "stale_source_capability",
        "intelligence_binding_unavailable",
    }
)
_SOURCE_CHANGE = frozenset(
    {"stale_source_capability", "intelligence_binding_unavailable", "plan_regeneration_mismatch"}
)
_JOURNAL_DEFERRED = frozenset(
    {"journal_capacity", "journal_busy", "journal_duplicate_active", "recovery_required"}
)


def _within(spent: Resources, ceiling: Resources) -> bool:
    limits = ceiling.model_dump()
    return all(value <= limits[name] for name, value in spent.model_dump().items())


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class Submission:
    disposition: Disposition
    reason: str
    report: Report | None = None
    runtime: Runtime | None = None


@dataclass(frozen=True)
class Runtime:
    duration_us: int
    first_evidence_us: int | None


@dataclass(frozen=True)
class Diagnostics:
    active: int
    accepted: int
    deferred: int
    rejected: int


@dataclass
class _Run:
    ledger: Ledger
    deadline: float
    cancel: Event
    state: State = State.CREATED
    reason: str = "created"
    attempts: int = 0
    scanned: int = 0
    returned: int = 0
    started: int = field(default_factory=perf_counter_ns)
    first_evidence_us: int | None = None
    input_findings: tuple[str, ...] = ()
    records: list[StepRecord] = field(default_factory=list)
    verified: dict[str, frozenset[str]] = field(default_factory=dict)
    fresh: set[str] = field(default_factory=set)
    spent: Resources = field(default_factory=Resources)
    pending: str | None = None
    rounds: int = 0
    cursor_restarts: int = 0
    checkpoint: Callable[[Report | None], None] | None = None
    interrupted: bool = False

    def move(self, state: State, reason: str) -> None:
        if state not in TRANSITIONS.get(self.state, ()):
            raise RuntimeError("illegal_investigation_transition")
        self.state, self.reason = state, reason


class Engine:
    """No internal queue or workers. Share one engine at the local admission boundary."""

    def __init__(
        self,
        resolve: Resolve,
        *,
        planner: Planner | None = None,
        policy: Policy = _DEFAULT,
        clock: Callable[[], datetime] = _now,
        journal: Journal | None = None,
    ) -> None:
        self._resolve = resolve
        self._planner = planner or Planner()
        self._policy = policy
        self._clock = clock
        self._journal = journal
        self._policy_binding = digest(policy.model_dump(mode="json"))
        self._lock = Lock()
        self._tenants: Counter[str] = Counter()
        self._active: set[str] = set()
        self._accepted = self._deferred = self._rejected = 0

    def diagnostics(self) -> Diagnostics:
        with self._lock:
            return Diagnostics(len(self._active), self._accepted, self._deferred, self._rejected)

    def submit(self, payload: bytes, *, cancel: Event | None = None) -> Submission:
        return self._submit(payload, cancel, validate_only=False)

    def validate(self, payload: bytes) -> Submission:
        """Check admission without dispatching a query."""
        return self._submit(payload, None, validate_only=True)

    def _submit(
        self, payload: bytes, cancel: Event | None, *, validate_only: bool, recovering: bool = False
    ) -> Submission:
        if not 0 < len(payload) <= MAX_PLAN_BYTES:
            return self._refuse(Disposition.REJECTED, "plan_byte_capacity")
        # Parsing and resolution also consume global slots. One tenant cannot occupy
        # all admitted execution slots even if configured with a larger tenant cap.
        with self._lock:
            if sum(self._tenants.values()) >= self._policy.concurrent:
                self._deferred += 1
                return Submission(Disposition.DEFERRED, "investigation_capacity")
            self._tenants[""] += 1
        tenant = ""
        run_id = ""
        try:
            try:
                plan = load_plan(payload)
            except PlannerError:
                return self._refuse(Disposition.REJECTED, "invalid_plan")
            candidate_id = "inv_" + digest([1, plan.id])
            with self._lock:
                if candidate_id in self._active or self._tenants[plan.tenant] >= min(
                    self._policy.per_tenant, self._policy.concurrent - 1
                ):
                    self._deferred += 1
                    return Submission(Disposition.DEFERRED, "tenant_or_duplicate_capacity")
                tenant = plan.tenant
                self._release_tenant("")
                self._tenants[tenant] += 1
                self._active.add(candidate_id)
                run_id = candidate_id
            journal = self._journal if not validate_only else None
            try:
                with journal.claim(run_id) if journal is not None else nullcontext():
                    return self._execute(
                        plan,
                        run_id,
                        cancel if cancel is not None else Event(),
                        validate_only=validate_only,
                        journal=journal,
                        recovering=recovering,
                    )
            except JournalError as exc:
                reason = str(exc)
                return self._refuse(
                    Disposition.DEFERRED if reason in _JOURNAL_DEFERRED else Disposition.REJECTED,
                    reason,
                )
        finally:
            with self._lock:
                self._release_tenant(tenant)
                self._active.discard(run_id)

    def recover(self, payload: bytes, *, cancel: Event | None = None) -> Submission:
        """Revalidate and resume the last durable boundary when a journal is configured."""
        return self._submit(payload, cancel, validate_only=False, recovering=True)

    def _release_tenant(self, tenant: str) -> None:
        self._tenants[tenant] -= 1
        if not self._tenants[tenant]:
            del self._tenants[tenant]

    def _refuse(self, disposition: Disposition, reason: str) -> Submission:
        with self._lock:
            if disposition is Disposition.REJECTED:
                self._rejected += 1
            else:
                self._deferred += 1
        return Submission(disposition, reason)

    def _execute(  # noqa: PLR0912 - admission and checkpoint outcomes
        self,
        plan: HuntPlan,
        run_id: str,
        cancel: Event,
        *,
        validate_only: bool,
        journal: Journal | None,
        recovering: bool,
    ) -> Submission:
        run = _Run(
            Ledger(self._policy.evidence_ids), monotonic() + self._policy.duration_ms / 1000, cancel
        )
        source_changed = False
        try:
            context = authorize(self._planner, plan, self._resolve, self._clock())
        except AdmissionError as exc:
            reason = str(exc)
            if journal is None or not recovering or reason not in _SOURCE_CHANGE:
                disposition = Disposition.DEFERRED if reason in _DEFERRED else Disposition.REJECTED
                return self._refuse(disposition, reason)
            try:
                context = rebind(self._planner, plan, self._resolve, self._clock())
            except Exception:  # noqa: BLE001 - trusted resolver fails closed
                return self._refuse(Disposition.REJECTED, "recovery_authorization_unavailable")
            source_changed = True
        except Exception:  # noqa: BLE001 - fail closed at the execution boundary
            return self._refuse(Disposition.REJECTED, "trusted_context_failure")
        if journal is not None:
            terminal = self._restore(journal, plan, run_id, run, recovering=recovering)
            if terminal is not None:
                if source_changed:
                    return self._refuse(Disposition.DEFERRED, "terminal_source_binding_changed")
                with self._lock:
                    self._accepted += 1
                return Submission(Disposition.ACCEPTED, terminal.reason, terminal)
        with self._lock:
            self._accepted += 1
        run.input_findings = tuple(
            sorted({item for item in context.hypothesis.findings if _FINDING.fullmatch(item)})
        )
        run.move(State.VALIDATED, "authorized_plan")
        if not validate_only:
            run.move(State.RUNNING, "executing_plan")
            try:
                self._schedule(plan, run, source_changed=source_changed)
            except JournalError as exc:
                run.move(State.FAILED, str(exc))
            except AdmissionError as exc:
                run.move(State.INVALIDATED, str(exc))
            except Exception:  # noqa: BLE001 - fail closed at the orchestration boundary
                run.move(State.FAILED, "investigation_execution_failure")
        report = self._report(plan, run_id, run)
        if run.checkpoint is not None and not run.reason.startswith("journal_"):
            try:
                run.checkpoint(report)
            except JournalError as exc:
                run.state, run.reason = State.FAILED, str(exc)
                report = self._report(plan, run_id, run)
        return Submission(
            Disposition.ACCEPTED,
            report.reason,
            report,
            Runtime((perf_counter_ns() - run.started) // 1000, run.first_evidence_us),
        )

    def _restore(
        self, journal: Journal, plan: HuntPlan, run_id: str, run: _Run, *, recovering: bool
    ) -> Report | None:
        saved = journal.load(plan.tenant, run_id)
        expires = time_ns() + max(0, int((run.deadline - monotonic()) * 1e9))
        if saved is None and recovering:
            raise JournalError("checkpoint_missing")
        if saved is not None:
            if (
                saved.plan_id != plan.id
                or saved.hypothesis_id != plan.hypothesis_id
                or saved.hypothesis_revision != plan.hypothesis_revision
                or saved.authorization_binding != plan.authorization
                or saved.execution_policy != self._policy_binding
            ):
                raise JournalError("checkpoint_binding_mismatch")
            if saved.terminal is not None:
                if (
                    saved.terminal.investigation_id,
                    saved.terminal.plan_id,
                    saved.terminal.tenant,
                    saved.terminal.authorization_binding,
                ) != (run_id, plan.id, plan.tenant, plan.authorization):
                    raise JournalError("journal_corrupt")
                return saved.terminal
            if not recovering:
                raise JournalError("recovery_required")
            self._resume(plan, run, saved)
            expires = saved.expires_ns

        def checkpoint(terminal: Report | None) -> None:
            journal.save(
                plan.tenant,
                run_id,
                Checkpoint(
                    plan_id=plan.id,
                    hypothesis_id=plan.hypothesis_id,
                    hypothesis_revision=plan.hypothesis_revision,
                    authorization_binding=plan.authorization,
                    execution_policy=self._policy_binding,
                    expires_ns=expires,
                    attempts=run.attempts,
                    scanned=run.scanned,
                    returned=run.returned,
                    adaptation_rounds=run.rounds,
                    cursor_restarts=run.cursor_restarts,
                    spent=run.spent,
                    pending=run.pending,
                    records=tuple(run.records),
                    evidence=run.ledger.checkpoint(),
                    terminal=terminal,
                ),
            )

        run.checkpoint = checkpoint
        if saved is None:
            checkpoint(None)
        return None

    @staticmethod
    def _resume(plan: HuntPlan, run: _Run, saved: Checkpoint) -> None:
        known = {item.id: item for item in plan.steps}
        records = {item.step_id for item in saved.records}
        if (
            len(records) != len(saved.records)
            or not records <= known.keys()
            or (
                saved.pending is not None
                and (saved.pending not in known or saved.pending in records)
            )
            or not _within(saved.spent, plan.resources)
            or any(
                origin.step_id not in records and origin.step_id != saved.pending
                for row in saved.evidence
                for origin in row.origins
            )
            or len(saved.evidence) > run.ledger.limit
        ):
            raise JournalError("journal_corrupt")
        run.deadline = min(run.deadline, monotonic() + (saved.expires_ns - time_ns()) / 1e9)
        run.attempts, run.scanned, run.returned = saved.attempts, saved.scanned, saved.returned
        run.rounds, run.spent = saved.adaptation_rounds, saved.spent
        run.cursor_restarts = saved.cursor_restarts
        run.records.extend(saved.records)
        run.interrupted = any(item.outcome == "interrupted" for item in saved.records)
        run.ledger.entries.update(
            {(row.evidence_id, row.observation_time): set(row.origins) for row in saved.evidence}
        )
        for record in saved.records:
            if record.outcome == "qualified_result":
                run.verified[record.step_id] = frozenset(
                    row.evidence_id
                    for row in saved.evidence
                    if any(origin.step_id == record.step_id for origin in row.origins)
                )
        if saved.pending is not None:
            interrupted = known[saved.pending]
            run.records.append(
                StepRecord(
                    step_id=interrupted.id,
                    expected=interrupted.expected,
                    outcome="interrupted",
                    reason="uncommitted_query_reservation_consumed",
                    snapshots=tuple(
                        sorted(
                            {
                                boundary
                                for item in saved.evidence
                                for origin in item.origins
                                if origin.step_id == interrupted.id
                                for boundary in origin.snapshots
                            }
                        )
                    ),
                )
            )
            run.interrupted = True

    def _replan(self, original: HuntPlan, run: _Run) -> HuntPlan | None:
        if run.rounds or run.cancel.is_set() or monotonic() >= run.deadline:
            return None
        run.rounds += 1
        if run.checkpoint is not None:
            run.checkpoint(None)
        now = self._clock()
        context = rebind(self._planner, original, self._resolve, now)
        try:
            result = self._planner.generate(
                context.hypothesis,
                context.authorization,
                now,
                context.query_engine.capabilities(),
                context.views,
            )
            candidate = result.plan
            if candidate is None or not candidate.steps:
                return None
            original_steps = {step.id: step for step in original.steps}
            if not any(original_steps.get(step.id) == step for step in candidate.steps):
                return None
            authorize(self._planner, candidate, self._resolve, self._clock())
        except AdmissionError:
            return None
        # A prior prerequisite used a different source binding or evaluation boundary.
        run.fresh.clear()
        return candidate

    def _schedule(self, plan: HuntPlan, run: _Run, *, source_changed: bool) -> None:
        active = plan
        if source_changed or self._schedule_steps(active, run, plan):
            replacement = self._replan(plan, run)
            if replacement is None:
                state = State.CANCELLED if run.cancel.is_set() else State.WAITING_FOR_SOURCE
                run.move(
                    state, "cancelled" if state is State.CANCELLED else "no_qualified_fallback"
                )
                return
            active = replacement
            if self._schedule_steps(active, run, plan):
                run.move(State.WAITING_FOR_SOURCE, "adaptation_limit")
                return
        if run.state is not State.RUNNING:
            return
        if run.cancel.is_set():
            run.move(State.CANCELLED, "cancelled")
        elif run.interrupted or any(item.outcome == "budget_exhausted" for item in run.records):
            run.move(State.BUDGET_EXHAUSTED, "interrupted_or_step_budget")
        elif self._unresolved(plan, run):
            if any(item.completion is Completion.SOURCE_UNAVAILABLE for item in run.records) or (
                any(row.coverage is Coverage.SOURCE for row in active.objectives)
            ):
                run.move(State.WAITING_FOR_SOURCE, "source_unavailable")
            else:
                run.move(State.PARTIAL, "objective_unresolved")
        else:
            run.move(State.COMPLETED, "declared_steps_complete")

    def _schedule_steps(  # noqa: PLR0911, PLR0912
        self, plan: HuntPlan, run: _Run, original: HuntPlan
    ) -> bool:
        completed = {item.step_id for item in run.records}
        authorized = {item.id: item for item in original.steps}
        covered = {
            item.objective
            for item in original.steps
            if item.purpose == "collect_context" and run.verified.get(item.id)
        }
        for step in plan.steps:
            if step.id in completed or authorized.get(step.id) != step:
                continue
            if run.cancel.is_set():
                run.move(State.CANCELLED, "cancelled")
                return False
            if monotonic() >= run.deadline or run.attempts >= self._policy.query_attempts:
                run.move(State.BUDGET_EXHAUSTED, "investigation_budget")
                return False
            if any(
                condition.type == "previous_complete_evidence"
                and (
                    condition.step not in run.fresh
                    or condition.evidence not in run.verified.get(condition.step or "", ())
                )
                for condition in step.preconditions
            ):
                run.records.append(
                    StepRecord(
                        step_id=step.id,
                        expected=step.expected,
                        outcome="skipped",
                        reason="precondition_unmet",
                    )
                )
                continue
            if step.purpose == "collect_retained_context" and step.objective in covered:
                run.records.append(
                    StepRecord(
                        step_id=step.id,
                        expected=step.expected,
                        outcome="skipped",
                        reason="primary_context_verified",
                    )
                )
                continue
            reserved = add(run.spent, step.resources)
            if not _within(reserved, original.resources):
                run.move(State.BUDGET_EXHAUSTED, "remaining_reservation")
                return False
            try:
                if original.id != plan.id:
                    rebind(self._planner, original, self._resolve, self._clock())
                record, verified = self._step(plan, step, run, reserved)
            except AdmissionError as exc:
                reason = str(exc)
                if reason in _SOURCE_CHANGE and run.pending is None:
                    return True
                state = State.WAITING_FOR_SOURCE if reason in _DEFERRED else State.INVALIDATED
                run.move(State.EXPIRED if reason == "plan_expired" else state, reason)
                return False
            except JournalError:
                raise
            except Exception:  # noqa: BLE001 - fail closed at the execution boundary
                run.move(State.FAILED, "step_execution_failure")
                return False
            run.records.append(record)
            run.verified[step.id] = verified
            if verified and step.purpose == "collect_context":
                covered.add(step.objective)
            run.fresh.add(step.id)
            run.pending = None
            if run.checkpoint is not None:
                run.checkpoint(None)
            if record.outcome == "invalidated":
                reason = record.reason or "step_authorization_unavailable"
                run.move(State.EXPIRED if reason == "plan_expired" else State.INVALIDATED, reason)
                return False
        return False

    def _step(  # noqa: PLR0912, PLR0915
        self, plan: HuntPlan, step: Step, run: _Run, reserved: Resources
    ) -> tuple[StepRecord, frozenset[str]]:
        deadline = min(run.deadline, monotonic() + step.budget.milliseconds / 1000)
        cursor = None
        scanned = returned = attempts = 0
        observed: set[str] = set()
        limitations: set[str] = set()
        snapshots: set[tuple[str, str]] = set()
        completion: Completion | None = None
        outcome = "budget_exhausted"
        reason = None
        retained = step.purpose == "collect_retained_context"
        page_limit = self._policy.pages_per_step if retained or run.checkpoint is None else 1
        while (
            attempts < page_limit
            and run.attempts < self._policy.query_attempts
            and scanned < step.budget.max_scanned
            and returned < step.budget.max_returned
        ):
            try:
                context = authorize(self._planner, plan, self._resolve, self._clock())
            except AdmissionError as exc:
                if not attempts:
                    raise
                outcome, reason = "invalidated", str(exc)
                break
            if run.cancel.is_set():
                outcome = "cancelled"
                break
            remaining_ms = int((deadline - monotonic()) * 1000)
            if remaining_ms < 1:
                break
            query = step.query.model_copy(
                update={
                    "page_size": min(step.query.page_size, step.budget.max_returned - returned),
                }
            )
            budget = step.budget.model_copy(
                update={
                    "milliseconds": remaining_ms,
                    "max_scanned": step.budget.max_scanned - scanned,
                    "max_returned": step.budget.max_returned - returned,
                }
            )
            # Query IDs include page size. Keep it stable for cursor continuations.
            if query != step.query and cursor is not None:
                break
            executor = context.query_engine.restricted(budget)
            attempts += 1
            run.attempts += 1
            run.pending = step.id
            run.spent = reserved
            if run.checkpoint is not None:
                run.checkpoint(None)
                if run.cancel.is_set():
                    outcome = "cancelled"
                    break
                remaining_ms = int((deadline - monotonic()) * 1000)
                if remaining_ms < 1:
                    break
                executor = executor.restricted(
                    budget.model_copy(update={"milliseconds": remaining_ms})
                )
            try:
                result = executor.execute(
                    query,
                    plan.evaluated,
                    cursor=cursor,
                    cancel=run.cancel,
                    intelligence_snapshot=context.intelligence,
                )
            except QueryError as exc:
                if str(exc) not in ("stale_cursor", "invalid_cursor"):
                    raise
                limitations.add("cursor_invalidated")
                outcome = "incomplete"
                if (
                    retained
                    and str(exc) == "stale_cursor"
                    and cursor is not None
                    and not run.cursor_restarts
                    and attempts < page_limit
                    and run.attempts < self._policy.query_attempts
                ):
                    cursor = None
                    run.cursor_restarts += 1
                    limitations.add("cursor_restarted")
                    continue
                break
            count = len(result.observations) + len(result.intelligence)
            validate_result(result, plan, step, executor.explain(query).query_id, budget, count)
            scanned += result.scanned
            returned += count
            run.scanned += result.scanned
            run.returned += count
            snapshots.update(result.snapshots)
            limitations.update(set(result.limitations) - {"page_limit"})
            completion = result.completion
            if not run.ledger.add(step, result, plan.contrary_evidence):
                limitations.add("evidence_ledger_capacity")
                break
            if count and run.first_evidence_us is None:
                run.first_evidence_us = (perf_counter_ns() - run.started) // 1000
            observed.update(item.evidence_id for item in result.observations)
            cursor = result.cursor
            if cursor is None:
                if completion is _COMPLETE and not limitations.intersection(
                    {
                        "possible_retention_gap",
                        "uncertain_event_time",
                        "predicate_unknown",
                        "unsupported_event_family",
                        "scan_budget",
                    }
                ):
                    outcome = "qualified_result" if observed else "no_qualified_observation"
                else:
                    outcome = "incomplete"
                break
        if retained:
            limitations.add("retained_subset_only")
            if len(snapshots) > 1:
                limitations.add("multiple_spool_boundaries")
            if completion is _COMPLETE:
                completion = Completion.PARTIAL
            if outcome == "qualified_result":
                outcome = "supplemental_observations"
        if completion is not _COMPLETE or outcome != "qualified_result":
            observed.clear()
        return StepRecord(
            step_id=step.id,
            expected=step.expected,
            execution_plan_id=plan.id if attempts else None,
            evaluation_time=plan.evaluated if attempts else None,
            outcome=outcome,
            completion=completion,
            attempts=attempts,
            scanned=scanned,
            returned=returned,
            snapshots=tuple(sorted(snapshots)),
            limitations=tuple(sorted(limitations)),
            reason=reason,
        ), frozenset(observed)

    @staticmethod
    def _unresolved(plan: HuntPlan, run: _Run) -> tuple[Kind, ...]:
        primary = tuple(step for step in plan.steps if step.purpose != "collect_retained_context")
        scheduled = {step.objective for step in primary}
        resolved = scheduled - {step.objective for step in primary if not run.verified.get(step.id)}
        return tuple(
            item.kind
            for item in plan.objectives
            if item.coverage is not Coverage.AVAILABLE and item.kind not in resolved
        )

    def _report(self, plan: HuntPlan, run_id: str, run: _Run) -> Report:
        indexed = {record.step_id: record for record in run.records}
        steps = tuple(
            indexed.get(step.id)
            or StepRecord(
                step_id=step.id,
                expected=step.expected,
                outcome="not_executed",
                reason=run.reason,
            )
            for step in plan.steps
        )
        report = Report(
            investigation_id=run_id,
            plan_id=plan.id,
            hypothesis_id=plan.hypothesis_id,
            hypothesis_revision=plan.hypothesis_revision,
            planning_policy_version=plan.policy_version,
            tenant=plan.tenant,
            profile=plan.profile,
            entity=plan.entity,
            since=plan.since,
            until=plan.until,
            authorization_binding=plan.authorization,
            objective=plan.objective,
            expected=plan.objectives,
            input_findings=run.input_findings,
            steps=steps,
            evidence=run.ledger.export(),
            unresolved=self._unresolved(plan, run),
            limitations=plan.limitations,
            reserved=plan.resources,
            query_attempts=run.attempts,
            records_scanned=run.scanned,
            records_returned=run.returned,
            adaptation_rounds=run.rounds,
            cursor_restarts=run.cursor_restarts,
            charged=run.spent,
            state=run.state,
            reason=run.reason,
            regeneration_requested=run.state is State.WAITING_FOR_SOURCE,
        )
        if len(canonical(report)) > self._policy.report_bytes:
            # Fixed-size overflow receipt preserves state and explicitly omits provenance as a unit.
            report = report.model_copy(
                update={
                    "steps": (),
                    "evidence": (),
                    "expected": (),
                    "input_findings": (),
                    "limitations": ("report_capacity",),
                }
            )
        return report
