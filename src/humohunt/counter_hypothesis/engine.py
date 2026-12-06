"""Authorization-bound comparison and optional one-round investigation."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from threading import BoundedSemaphore, Event, Lock
from time import monotonic
from typing import Protocol

from humohunt.evidence_qualification.bridge import Bridge
from humohunt.evidence_qualification.model import Request
from humohunt.hunt_planner.analysis import timestamp
from humohunt.hunt_planner.engine import Planner
from humohunt.hunt_planner.model import (
    HuntPlan,
    PlannerError,
    Resources,
    Retained,
    digest,
    load_plan,
)
from humohunt.hunt_planner.validation import add, fits
from humohunt.investigation.admission import (
    AdmissionError,
    Context,
    Disposition,
    Resolve,
    authorize,
    rebind,
)
from humohunt.investigation.engine import Engine as Investigation
from humohunt.investigation.journal import Journal, JournalError
from humohunt.investigation.model import TERMINAL
from humohunt.investigation.model import Policy as InvestigationPolicy
from humohunt.investigation.model import Report as InvestigationReport

from .model import Category, Policy, Reference, Report, Review
from .policy import compare, generate

_DEFAULT = Policy()
_REFERENCE = re.compile(r"ev_[a-f0-9]{40}")
_QUERY = re.compile(r"hunt_[a-f0-9]{64}")
_BOUNDARY = re.compile(r"[0-9T:.Z+-]{1,96}")
_SOURCE = frozenset(("spool", "graph", "intelligence"))
_TIME = frozenset(("host_utc", "record_utc"))
_QUALIFIED_MAPPING = 3
_MAX_STEPS = 12
_MAX_STEP_BOUNDARIES = 24
_MAX_STEP_LIMITS = 512
_MAX_QUALIFICATIONS = 4
_GAPS = frozenset(
    {
        "ambiguous_identity",
        "caller_bound_baseline_context",
        "graph_lag_unknown",
        "graph_coverage_unverified",
        "graph_reference_unavailable_in_spool",
        "independent_source_snapshots",
        "investigation_window_in_progress",
        "intelligence_snapshot_unavailable",
        "intelligence_export_policy",
        "privacy_restricted",
        "possible_retention_gap",
        "uncertain_event_time",
        "required_source_unavailable",
        "retained_subset_only",
        "multiple_spool_boundaries",
        "unsupported_telemetry",
        "related_scope_requires_resolution",
        "evidence_unavailable",
        "report_capacity",
        "expired_evidence",
        "identity_unresolved",
        "retention_gap",
        "source_unavailable",
        "source_busy",
        "incomplete_coverage",
        "budget_exhausted",
    }
)


@dataclass(frozen=True)
class Record:
    """Retrieved by a trusted local adapter from a completed invocation and review store."""

    investigation: InvestigationReport
    reviews: tuple[Review, ...] = ()


class Read(Protocol):
    def __call__(self, plan: HuntPlan, /) -> Record | None: ...


class Reserve(Protocol):
    def __call__(self, tenant: str, investigation_id: str, /) -> bool:
        """Atomically consume the single follow-up token for this original run."""
        ...


class Reservations:
    """Bounded process-local reservation adapter for a single trusted owner."""

    def __init__(self, capacity: int = 1024) -> None:
        if not 1 <= capacity <= 16384:  # noqa: PLR2004 - hard bounded owner state
            raise ValueError("reservation_capacity")
        self._capacity = capacity
        self._used: set[tuple[str, str]] = set()
        self._lock = Lock()

    def __call__(self, tenant: str, investigation_id: str, /) -> bool:
        with self._lock:
            key = (tenant, investigation_id)
            if key in self._used or len(self._used) >= self._capacity:
                return False
            self._used.add(key)
            return True


@dataclass(frozen=True)
class Outcome:
    disposition: Disposition
    reason: str
    report: Report | None = None


@dataclass(frozen=True)
class _FollowUp:
    reason: str = "not_requested"
    resources: Resources = field(default_factory=Resources)
    investigation: InvestigationReport | None = None


def _now() -> datetime:
    return datetime.now(UTC)


def _checked_report(plan: HuntPlan, original: InvestigationReport) -> bool:
    return (
        original.schema_version == 1
        and original.investigation_id == "inv_" + digest([1, plan.id])
        and original.plan_id == plan.id
        and original.hypothesis_id == plan.hypothesis_id
        and original.hypothesis_revision == plan.hypothesis_revision
        and original.profile is plan.profile
        and (original.tenant, original.entity, original.since, original.until)
        == (plan.tenant, plan.entity, plan.since, plan.until)
        and original.authorization_binding == plan.authorization
        and original.reserved == plan.resources
        and original.state in TERMINAL
        and len(original.steps) <= _MAX_STEPS
        and all(
            len(item.snapshots) <= _MAX_STEP_BOUNDARIES
            and len(item.limitations) <= _MAX_STEP_LIMITS
            for item in original.steps
        )
        and 0 <= original.query_attempts <= 24  # noqa: PLR2004 - Investigation Policy v1 ceiling
        and 0 <= original.records_scanned <= original.reserved.scanned
        and 0 <= original.records_returned <= original.reserved.returned
    )


def _references(
    plan: HuntPlan, report: InvestigationReport, limit: int
) -> tuple[tuple[Reference, ...], frozenset[Reference], frozenset[str]]:
    refs: set[Reference] = set()
    reviewable: set[Reference] = set()
    gaps: set[str] = set()
    planned = {item.id for item in plan.steps}
    executed = {
        item.step_id: item
        for item in report.steps
        if (item.attempts > 0 or item.outcome == "interrupted")
        and (item.step_id in planned or report.plan_id != plan.id)
    }
    if len(report.evidence) > limit:
        raise ValueError("reference_capacity")
    for item in report.evidence:
        if not _REFERENCE.fullmatch(item.evidence_id) or len(item.origins) > limit:
            raise ValueError("invalid_evidence_reference")
        observed = timestamp(item.observation_time) if item.observation_time else None
        if observed is not None and not plan.since <= observed < plan.until:
            raise ValueError("evidence_outside_window")
        for origin in item.origins:
            step = executed.get(origin.step_id)
            if (
                step is None
                or not _QUERY.fullmatch(origin.query_id)
                or not origin.snapshots
                or not set(origin.snapshots) <= set(step.snapshots)
                or any(
                    name not in _SOURCE or not _BOUNDARY.fullmatch(version)
                    for name, version in origin.snapshots
                )
            ):
                raise ValueError("invalid_evidence_provenance")
            entry = Reference(
                evidence_id=item.evidence_id,
                observation_time=observed,
                investigation_id=report.investigation_id,
                query_id=origin.query_id,
                snapshots=origin.snapshots,
            )
            refs.add(entry)
            restricted = any(value in ("redacted", "removed") for _, value in origin.availability)
            if restricted:
                gaps.add("privacy_restricted")
            if observed is not None and origin.time_basis in _TIME and not restricted:
                if (
                    origin.role != "intelligence_context"
                    and origin.mapping_version == _QUALIFIED_MAPPING
                ):
                    reviewable.add(entry)
            elif origin.role != "intelligence_context":
                gaps.add("uncertain_event_time" if not restricted else "privacy_restricted")
            if len(refs) > limit:
                raise ValueError("reference_capacity")
    return (
        tuple(sorted(refs, key=lambda item: item.model_dump_json())),
        frozenset(reviewable),
        frozenset(gaps),
    )


def _visibility(plan: HuntPlan, report: InvestigationReport) -> set[str]:
    values = set(plan.limitations) | set(report.limitations)
    values.update(item.coverage.value for item in plan.objectives)
    for item in report.steps:
        values.update(item.limitations)
    result = values & _GAPS
    if report.unresolved:
        result.add("unresolved_requirements")
    if report.state.value != "completed":
        result.add("investigation_incomplete")
    if plan.profile.value == "intelligence_context":
        result.add("intelligence_context_only")
    return result


class Engine:
    """Comparisons own no query reader or worker pool. Read and Resolve are trusted adapters."""

    def __init__(
        self,
        resolve: Resolve,
        read: Read,
        *,
        planner: Planner | None = None,
        policy: Policy = _DEFAULT,
        clock: Callable[[], datetime] = _now,
        reserve: Reserve | None = None,
        journal: Journal | None = None,
        bridge: Bridge | None = None,
    ) -> None:
        self._resolve, self._read = resolve, read
        self._planner, self._policy = planner or Planner(), policy
        self._clock, self._journal = clock, journal
        self._bridge = bridge
        self._reserve = journal.reserve_follow_up if journal is not None else reserve
        self._slots = BoundedSemaphore(policy.concurrent)
        self._lock = Lock()
        self._counts: Counter[str] = Counter()

    def diagnostics(self) -> dict[str, int]:
        with self._lock:
            return dict(self._counts)

    def assess(  # noqa: PLR0911 - explicit admission and resource outcomes
        self,
        payload: bytes,
        *,
        follow_up: bool = False,
        cancel: Event | None = None,
        qualifications: tuple[Request, ...] = (),
    ) -> Outcome:
        if not self._slots.acquire(blocking=False):
            return self._count(Disposition.DEFERRED, "comparison_capacity")
        deadline = monotonic() + self._policy.duration_ms / 1000
        try:
            plan = load_plan(payload)
            context = rebind(self._planner, plan, self._resolve, self._clock())
            record = self._read(plan)
            if record is None or not _checked_report(plan, record.investigation):
                return self._count(Disposition.REJECTED, "investigation_binding_unavailable")
            report = self._compare(plan, record, context.authorization.retained)
            if qualifications:
                report = self._qualify(report, plan, qualifications, deadline, cancel)
            if follow_up:
                if len(report.export()) > self._policy.report_bytes:
                    return self._count(Disposition.DEFERRED, "comparison_report_capacity")
                result = self._follow_up(plan, report, record.investigation, deadline, cancel)
                rebind(self._planner, plan, self._resolve, self._clock())
                report = report.model_copy(
                    update={
                        "follow_up_reason": result.reason,
                        "follow_up_reservation": result.resources,
                        "follow_up_attempts": result.investigation.query_attempts
                        if result.investigation
                        else 0,
                    }
                )
                if result.investigation is not None:
                    report = report.model_copy(
                        update={
                            "records_scanned": report.records_scanned
                            + result.investigation.records_scanned,
                            "records_returned": report.records_returned
                            + result.investigation.records_returned,
                        }
                    )
                    merged = self._merge(report, plan, result.investigation)
                    if len(merged.export()) <= self._policy.report_bytes:
                        report = merged
                    else:
                        report = report.model_copy(
                            update={"follow_up_reason": "follow_up_report_capacity"}
                        )
            if monotonic() >= deadline and not report.follow_up_attempts:
                return self._count(Disposition.DEFERRED, "comparison_deadline")
            if len(report.export()) > self._policy.report_bytes:
                return self._count(Disposition.DEFERRED, "comparison_report_capacity")
            return self._count(Disposition.ACCEPTED, "comparison_completed", report)
        except (AdmissionError, PlannerError, ValueError, TypeError, AttributeError):
            return self._count(Disposition.REJECTED, "comparison_validation_failed")
        finally:
            self._slots.release()

    def _qualify(
        self,
        report: Report,
        plan: HuntPlan,
        requests: tuple[Request, ...],
        deadline: float,
        cancel: Event | None,
    ) -> Report:
        if (
            self._bridge is None
            or len(requests) > _MAX_QUALIFICATIONS
            or sum(len(item.evidence) for item in requests) > self._policy.max_evidence
        ):
            return report.model_copy(
                update={
                    "visibility": tuple(sorted({*report.visibility, "qualification_unavailable"})),
                }
            )
        signal = cancel if cancel is not None else Event()
        normalized = {
            item.model_copy(
                update={
                    "evidence": tuple(sorted(set(item.evidence))),
                    "windows": tuple(sorted(item.windows)),
                }
            )
            for item in requests
        }
        proofs = {
            self._bridge.verify(
                plan, item, self._planner, self._resolve, self._clock, deadline, signal
            )
            for item in sorted(normalized, key=lambda item: item.model_dump_json())
        }
        retained_ids = {reference for proof in proofs for reference in proof.evidence}
        if len(retained_ids | set(report.shared_dependencies)) > self._policy.max_evidence:
            return report.model_copy(
                update={
                    "visibility": tuple(
                        sorted({*report.visibility, "qualification_reference_capacity"})
                    ),
                }
            )
        return report.model_copy(
            update={
                "qualifications": tuple(sorted(proofs, key=lambda proof: proof.id)),
                "shared_dependencies": tuple(
                    sorted(retained_ids | set(report.shared_dependencies))
                ),
            }
        )

    def _count(
        self, disposition: Disposition, reason: str, report: Report | None = None
    ) -> Outcome:
        with self._lock:
            self._counts[disposition.value] += 1
        return Outcome(disposition, reason, report)

    def _compare(self, plan: HuntPlan, record: Record, retained: tuple[Retained, ...]) -> Report:
        original = record.investigation
        refs, reviewable, gaps = _references(plan, original, self._policy.max_evidence)
        observed = frozenset(item.evidence_id for item in refs)
        visibility = _visibility(plan, original) | gaps
        source_versions: dict[str, set[str]] = {}
        for reference in refs:
            for source, version in reference.snapshots:
                source_versions.setdefault(source, set()).add(version)
        if any(len(versions) > 1 for versions in source_versions.values()):
            visibility.add("different_snapshot_boundaries")
        by_evidence = {(ref.evidence_id, ref.query_id, ref.snapshots): ref for ref in reviewable}
        bindings = {item.id: item for item in retained}
        explanations = generate(
            plan.profile, plan.objective, tuple(item.kind for item in plan.objectives)
        )
        requirements = {item.category: item.requirements for item in explanations}
        if len(record.reviews) > self._policy.max_evidence:
            raise ValueError("review_capacity")
        support: dict[Category, set[str]] = {category: set() for category in requirements}
        opposition: dict[Category, set[str]] = {category: set() for category in requirements}
        accepted: set[Review] = set()
        for review in record.reviews:
            ref = by_evidence.get((review.evidence_id, review.query_id, review.snapshots))
            retained_item = bindings.get(review.evidence_id)
            if (
                ref is None
                or retained_item is None
                or retained_item.observed != ref.observation_time
                or retained_item.kind != review.requirement
                or review.requirement not in requirements.get(review.category, ())
                or (review.hypothesis_id, review.hypothesis_revision)
                != (plan.hypothesis_id, plan.hypothesis_revision)
            ):
                visibility.add("unverified_discriminating_review")
                continue
            destination = support if review.direction == "supports" else opposition
            destination[review.category].add(review.evidence_id)
            accepted.add(review)
        propositions = tuple(
            compare(
                (plan.hypothesis_id, plan.hypothesis_revision),
                item,
                observed,
                frozenset(support[item.category]),
                frozenset(opposition[item.category]),
                bool(visibility),
            )
            for item in explanations
        )
        frequency = Counter(
            kind
            for item in explanations
            if item.category is not Category.ORIGINAL
            for kind in item.requirements
            if kind in original.unresolved
        )
        objectives = tuple(sorted(frequency, key=lambda item: (-frequency[item], item)))
        return Report(
            id="comparison_" + digest([1, plan.id]),
            hypothesis_id=plan.hypothesis_id,
            hypothesis_revision=plan.hypothesis_revision,
            tenant=plan.tenant,
            entity=plan.entity,
            since=plan.since,
            until=plan.until,
            profile=plan.profile,
            propositions=propositions,
            evidence=refs,
            qualified_reviews=tuple(sorted(accepted, key=lambda item: item.model_dump_json())),
            shared_dependencies=tuple(sorted(observed)),
            possible_opposition=tuple(sorted(observed.intersection(plan.contrary_evidence))),
            objectives=objectives,
            visibility=tuple(sorted(visibility)),
            original_reservation=plan.resources,
            original_attempts=original.query_attempts,
            records_scanned=original.records_scanned,
            records_returned=original.records_returned,
        )

    def _follow_up(  # noqa: PLR0911 - explicit reasons at each execution gate
        self,
        original: HuntPlan,
        report: Report,
        investigation: InvestigationReport,
        deadline: float,
        cancel: Event | None,
    ) -> _FollowUp:
        if self._reserve is None or not report.objectives:
            return _FollowUp("follow_up_unavailable")
        now = self._clock()
        context = rebind(self._planner, original, self._resolve, now)
        candidate = self._planner.generate(
            context.hypothesis,
            context.authorization,
            now,
            context.query_engine.capabilities(),
            context.views,
        ).plan
        attempts = self._policy.max_total_attempts - investigation.query_attempts
        remaining_ms = int((deadline - monotonic()) * 1000)
        if candidate is None or candidate.id == original.id or not candidate.steps:
            return _FollowUp("no_discriminating_plan")
        if (
            not {step.objective for step in candidate.steps} <= set(report.objectives)
            or len(candidate.steps) > self._policy.max_follow_up_steps
            or candidate.authorization != original.authorization
            or (candidate.tenant, candidate.entity, candidate.since, candidate.until)
            != (original.tenant, original.entity, original.since, original.until)
        ):
            return _FollowUp("no_discriminating_plan")
        if (
            attempts <= 0
            or remaining_ms < candidate.resources.execution_ms
            or not fits(add(original.resources, candidate.resources), self._planner.policy)
        ):
            return _FollowUp("follow_up_budget")
        authorize(self._planner, candidate, self._resolve, self._clock())
        try:
            reserved = (cancel is None or not cancel.is_set()) and self._reserve(
                original.tenant, investigation.investigation_id
            )
        except JournalError:
            return _FollowUp("follow_up_journal_unavailable")
        if not reserved:
            return _FollowUp("follow_up_refused")
        remaining_ms = int((deadline - monotonic()) * 1000)
        if remaining_ms < candidate.resources.execution_ms:
            return _FollowUp("follow_up_budget")

        def resolve_follow_up(plan: HuntPlan) -> Context | None:
            rebind(self._planner, original, self._resolve, self._clock())
            return self._resolve(plan)

        execution = Investigation(
            resolve_follow_up,
            planner=self._planner,
            clock=self._clock,
            journal=self._journal,
            policy=InvestigationPolicy(
                query_attempts=attempts,
                duration_ms=min(remaining_ms, candidate.resources.execution_ms),
                evidence_ids=self._policy.max_evidence,
            ),
        ).submit(candidate.model_dump_json().encode(), cancel=cancel)
        return _FollowUp(execution.reason, candidate.resources, execution.report)

    def _merge(self, report: Report, plan: HuntPlan, investigation: InvestigationReport) -> Report:
        refs, _, gaps = _references(plan, investigation, self._policy.max_evidence)
        combined = tuple(
            sorted(set(report.evidence + refs), key=lambda item: item.model_dump_json())
        )
        dependencies = set(report.shared_dependencies) | {item.evidence_id for item in combined}
        if max(len(combined), len(dependencies)) > self._policy.max_evidence:
            return report.model_copy(
                update={
                    "visibility": (*report.visibility, "follow_up_reference_capacity"),
                }
            )
        observed = {item.evidence_id for item in combined}
        return report.model_copy(
            update={
                "evidence": combined,
                "shared_dependencies": tuple(sorted(dependencies)),
                "propositions": tuple(
                    item.model_copy(
                        update={
                            "nondiscriminating": tuple(
                                sorted(observed - set(item.supporting) - set(item.contradicting))
                            ),
                        }
                    )
                    for item in report.propositions
                ),
                "visibility": tuple(
                    sorted(
                        set(report.visibility)
                        | _visibility(plan, investigation)
                        | gaps
                        | {"independent_investigation_snapshots"}
                    )
                ),
            }
        )
