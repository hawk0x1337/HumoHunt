"""Deterministic selection and full-envelope authorization revalidation."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from threading import BoundedSemaphore
from time import monotonic
from typing import Literal

from humohunt.hunt_planner.analysis import (
    AuthorizedWindow,
    capabilities_index,
    checked_window,
    context_query,
    intake,
    objective,
    opposing_context,
    source_gap,
)
from humohunt.hunt_planner.model import (
    Authorization,
    Condition,
    Coverage,
    HuntPlan,
    Kind,
    Objective,
    PlannerError,
    Policy,
    Report,
    Resources,
    Snapshot,
    SourceName,
    SourceView,
    Status,
    Step,
    digest,
)
from humohunt.hunt_planner.validation import add, fits, ordered, plan_id, resources_for, validate
from humohunt.hunting.model import (
    MAX_RETAINED_IDS,
    Budget,
    Capability,
    EntitySelector,
    Query,
    QueryError,
)
from humohunt.hunting.planner import plan as query_plan
from humohunt.hypothesis.model import Hypothesis, Profile
from humohunt.hypothesis.templates import CONTENT

_DEFAULT = Policy()
_EMPTY_ID = "plan_" + "0" * 64
_STOP = (
    "authorization_withdrawn",
    "hypothesis_inactive_or_expired",
    "required_identity_unresolved",
    "authorized_time_range_exceeded",
    "required_objectives_satisfied",
    "remaining_sources_unavailable",
    "query_capability_unsupported",
    "evidence_retention_gap",
    "investigation_budget_exhausted",
)
_BASE_CONDITIONS = (Condition(type="identity_still_authorized"), Condition(type="budget_remaining"))
_ENTITY_BUDGET = Budget(
    max_scanned=32,
    max_returned=16,
    max_join=16,
    max_graph_depth=1,
    max_nodes=64,
    max_edges=96,
    milliseconds=180,
    max_result_bytes=16384,
    max_concurrent=1,
)
_INDEX_BUDGET = Budget(
    max_scanned=1,
    max_returned=1,
    max_join=1,
    max_graph_depth=1,
    max_nodes=1,
    max_edges=1,
    milliseconds=80,
    max_result_bytes=8192,
    max_concurrent=1,
)
_INTEL_BUDGET = _INDEX_BUDGET.model_copy(update={"max_returned": 8, "milliseconds": 200})
_RETAINED_BUDGET = _INDEX_BUDGET.model_copy(
    update={
        "max_scanned": 2 * MAX_RETAINED_IDS,
        "max_returned": 2 * MAX_RETAINED_IDS,
        "milliseconds": 180,
    }
)
_BENIGN = {
    Profile.INTERPRETER: ("approved_automation", "interactive_administration"),
    Profile.NETWORK: ("approved_file_share", "backup_traffic"),
    Profile.ACCESS: ("diagnostics_tooling", "endpoint_security_tooling"),
    Profile.AUTH: ("credential_error", "stale_service_credentials"),
    Profile.FILE: ("approved_deployment", "local_development"),
    Profile.AUDIT: ("approved_maintenance", "log_capacity_management"),
    Profile.BEHAVIOR: ("changed_workload", "approved_maintenance"),
    Profile.BASELINE: ("changed_workload", "reference_population_change"),
    Profile.SEQUENCE: ("independent_authorized_activity", "maintenance_sequence"),
    Profile.INTELLIGENCE: ("shared_infrastructure", "unrelated_local_use"),
}
_PRIMARY: dict[Profile, Kind] = {
    Profile.INTERPRETER: "process_execution",
    Profile.NETWORK: "network_activity",
    Profile.ACCESS: "process_access",
    Profile.AUTH: "authentication",
    Profile.FILE: "file_creation",
    Profile.AUDIT: "audit_log_clearing",
    Profile.BEHAVIOR: "process_execution",
    Profile.BASELINE: "process_execution",
    Profile.SEQUENCE: "process_execution",
    Profile.INTELLIGENCE: "intelligence_freshness",
}


@dataclass(frozen=True)
class _Candidate:
    kind: Kind
    steps: tuple[Step, ...]
    resources: Resources
    score: int
    rationale: str


def _authorization(grant: Authorization) -> str:
    return digest(grant.model_dump(mode="json"))


def _step(
    *,
    kind: Kind,
    purpose: Literal[
        "collect_context",
        "collect_retained_context",
        "verify_retained_anchor",
        "review_intelligence",
    ],
    query: Query,
    budget: Budget,
    tenant: str,
    score: int,
    dependency: Step | None = None,
) -> Step:
    try:
        compiled = query_plan(query, tenant, budget)
    except QueryError:
        raise PlannerError("unsupported_query_step") from None
    expected: Literal["qualified_observations", "verified_evidence_id", "shareable_assertions"]
    if purpose in ("collect_context", "collect_retained_context"):
        expected = "qualified_observations"
    elif purpose == "verify_retained_anchor":
        expected = "verified_evidence_id"
    else:
        expected = "shareable_assertions"
    conditions: tuple[Condition, ...] = _BASE_CONDITIONS
    deps: tuple[str, ...] = ()
    rationale: tuple[str, ...] = (
        ("bounded_asset_window",) if purpose == "collect_context" else ("indexed_anchor",)
    )
    if query.entity is not None and query.entity.kind == "boot":
        rationale = ("bounded_boot_window",)
    if purpose == "collect_retained_context":
        rationale = ("authorized_retained_subset", "coverage_unresolved")
    if dependency is not None:
        deps = (dependency.id,)
        conditions = (
            *conditions,
            Condition(
                type="previous_complete_evidence",
                step=dependency.id,
                evidence=query.evidence_id,
            ),
        )
        rationale = ("indexed_anchor", "pinned_intelligence", "requires_verified_evidence")
    result = Step(
        id="step_" + digest([kind, purpose, query.model_dump(mode="json"), deps]),
        objective=kind,
        purpose=purpose,
        query=query,
        budget=budget,
        resources=Resources(),
        dependencies=deps,
        preconditions=conditions,
        sources=compiled.sources,  # type: ignore[arg-type]
        expected=expected,
        score=score,
        rationale=rationale,
    )
    return result.model_copy(update={"resources": resources_for(result, compiled.complexity)})


class Planner:
    """Plans are caller-owned. The planner retains no hypothesis or source state."""

    def __init__(self, policy: Policy = _DEFAULT) -> None:
        self._policy = policy
        self._slots = BoundedSemaphore(policy.max_concurrent)

    @property
    def policy(self) -> Policy:
        return self._policy

    def generate(
        self,
        hypothesis: Hypothesis,
        authorization: Authorization,
        evaluated: datetime,
        capabilities: tuple[Capability, ...],
        views: tuple[SourceView, ...] = (),
    ) -> Report:
        if not self._slots.acquire(blocking=False):
            return Report(status=Status.DEFERRED, reasons=("concurrent_planning_capacity",))
        try:
            return self._build(
                hypothesis,
                authorization,
                evaluated,
                capabilities,
                views,
                deadline=monotonic() + self._policy.planning_ms / 1000,
            )
        except PlannerError as exc:
            code = str(exc)
            status = {
                "hypothesis_expired": Status.EXPIRED,
                "identity_unresolved": Status.DEFERRED,
                "planning_deadline": Status.DEFERRED,
                "candidate_capacity": Status.DEFERRED,
                "plan_byte_capacity": Status.DEFERRED,
            }.get(code, Status.INVALIDATED)
            return Report(status=status, reasons=(code,))
        except (ValueError, TypeError, OverflowError, AttributeError):
            return Report(status=Status.INVALIDATED, reasons=("invalid_planning_input",))
        finally:
            self._slots.release()

    @staticmethod
    def _check_time(deadline: float) -> None:
        if monotonic() >= deadline:
            raise PlannerError("planning_deadline")

    def _build(  # noqa: PLR0912, PLR0915 - finite planning and publication stages
        self,
        h: Hypothesis,
        grant: Authorization,
        now: datetime,
        capabilities: tuple[Capability, ...],
        views: tuple[SourceView, ...],
        *,
        deadline: float,
    ) -> Report:
        bounds = checked_window(h, grant, now)
        requirements, input_limits, redundant = intake(h, grant, bounds)
        operations, revisions = capabilities_index(capabilities, views)
        objectives = {
            kind: objective(kind, requirements.get(kind), grant, bounds, revisions.get("spool"))
            for kind in grant.requirements
        }
        candidates = []
        attempted = 0
        for kind, item in sorted(objectives.items()):
            self._check_time(deadline)
            if item.coverage is Coverage.AVAILABLE:
                redundant += 1
                continue
            if item.coverage not in (Coverage.MISSING, Coverage.INCOMPLETE):
                continue
            if h.related_entities:
                objectives[kind] = Objective(
                    kind=kind,
                    coverage=Coverage.IDENTITY,
                    reason="related_scope_requires_resolution",
                )
                continue
            required: tuple[SourceName, ...] = (
                ("spool", "intelligence")
                if kind == "intelligence_freshness"
                else ("spool",)
                if kind == "retained_evidence_freshness"
                else ("graph", "spool")
            )
            gap = source_gap(required, operations, revisions, bounds, now, self._policy)
            retained = None
            if kind not in ("intelligence_freshness", "retained_evidence_freshness") and (
                source_gap(("spool",), operations, revisions, bounds, now, self._policy) is None
            ):
                retained = self._retained_candidate(grant, bounds, kind)
            if gap is not None and retained is None:
                coverage, reason = gap
                objectives[kind] = Objective(kind=kind, coverage=coverage, reason=reason)
                continue
            candidate = self._candidate(h.profile, grant, bounds, kind) if gap is None else retained
            if candidate is None:
                raise PlannerError("unsupported_query_step")
            if (
                retained is not None
                and gap is None
                and (
                    attempted + len(candidate.steps) + len(retained.steps)
                    <= self._policy.max_candidates
                )
            ):
                candidate = _Candidate(
                    kind,
                    (*candidate.steps, *retained.steps),
                    add(candidate.resources, retained.resources),
                    candidate.score,
                    candidate.rationale,
                )
            attempted += len(candidate.steps)
            if attempted > self._policy.max_candidates:
                raise PlannerError("candidate_capacity")
            candidates.append(candidate)
        steps, total = self._select(candidates, objectives, deadline)
        used: set[SourceName] = {name for step in steps for name in step.sources}
        limitations = set(input_limits)
        contrary, unverified = opposing_context(h, grant, bounds)
        if unverified:
            limitations.add("opposing_context_unverified")
        if "graph" in used:
            limitations.add("graph_coverage_unverified")
            view = revisions.get("graph")
            if view is None or not view.graph_lag_known:
                limitations.add("graph_lag_unknown")
        if len(used) > 1:
            limitations.add("independent_source_snapshots")
        if "spool" in used:
            limitations.add("restart_on_spool_mutation")
        if bounds.until > now:
            limitations.add("investigation_window_in_progress")
        limitations.add("ephemeral_analytics_visibility")
        snapshots = tuple(self._snapshot(name, revisions.get(name)) for name in sorted(used))
        complete = all(
            item.coverage in (Coverage.AVAILABLE, Coverage.PLANNED) for item in objectives.values()
        )
        status = (
            Status.READY
            if steps and complete
            else Status.PARTIAL
            if steps
            else Status.VALIDATED
            if complete
            else Status.DEFERRED
        )
        expires = min(bounds.expires, now + timedelta(seconds=self._policy.ttl_seconds))
        intel_view = revisions.get("intelligence")
        if "intelligence" in used and intel_view is not None and intel_view.evaluated is not None:
            expires = min(
                expires,
                intel_view.evaluated + timedelta(seconds=self._policy.intelligence_age_seconds),
            )
        value = HuntPlan(
            id=_EMPTY_ID,
            hypothesis_id=h.identifier,
            hypothesis_revision=h.revision,
            policy_version=self._policy.version,
            tenant=grant.authority.tenant,
            entity=bounds.entity,
            authorization=_authorization(grant),
            profile=h.profile,
            objective=CONTENT[h.profile].proposition,
            evaluated=now.astimezone(UTC),
            since=bounds.since,
            until=bounds.until,
            expires=expires.astimezone(UTC),
            contrary_evidence=contrary,
            benign_explanations=_BENIGN[h.profile],
            objectives=tuple(objectives[key] for key in sorted(objectives)),
            steps=ordered(tuple(steps)),
            resources=total,
            snapshots=snapshots,
            stop=_STOP,
            limitations=tuple(sorted(limitations)),
            status=status,
        )
        value = value.model_copy(update={"id": plan_id(value)})
        validate(value, self._policy)
        self._check_time(deadline)
        return Report(status=status, plan=value, candidates=attempted, redundant=redundant)

    @staticmethod
    def _retained_candidate(
        grant: Authorization, bounds: AuthorizedWindow, kind: Kind
    ) -> _Candidate | None:
        references = tuple(
            sorted(
                item.id
                for item in grant.retained
                if item.kind == kind and bounds.since <= item.observed < bounds.until
            )
        )
        if not 2 <= len(references) <= MAX_RETAINED_IDS:  # noqa: PLR2004 - paged retained subset
            return None
        scoped = context_query(kind, bounds)
        step = _step(
            kind=kind,
            purpose="collect_retained_context",
            query=Query(
                retained_ids=references,
                since=bounds.since,
                until=bounds.until,
                family=scoped.family,
                where=scoped.where,
                page_size=2,
            ),
            budget=_RETAINED_BUDGET,
            tenant=grant.authority.tenant,
            score=10,
        )
        return _Candidate(kind, (step,), step.resources, 10, "authorized_retained_subset")

    def _candidate(
        self,
        profile: Profile,
        grant: Authorization,
        bounds: AuthorizedWindow,
        kind: Kind,
    ) -> _Candidate:
        relevance = 20 if _PRIMARY[profile] == kind else 12
        if kind not in ("intelligence_freshness", "retained_evidence_freshness"):
            scheduled = _step(
                kind=kind,
                purpose="collect_context",
                query=context_query(kind, bounds).model_copy(
                    update={
                        "page_size": _ENTITY_BUDGET.max_returned,
                        "entity": EntitySelector(kind="boot" if grant.authority.boot else "asset"),
                    },
                ),
                budget=_ENTITY_BUDGET,
                tenant=grant.authority.tenant,
                score=relevance,
            )
            return _Candidate(
                kind, (scheduled,), scheduled.resources, relevance, "required_asset_context"
            )
        evidence = (
            grant.intelligence_anchor if kind == "intelligence_freshness" else grant.evidence_anchor
        )
        if evidence is None:
            raise PlannerError("unbound_intelligence_anchor")
        verify = _step(
            kind=kind,
            purpose="verify_retained_anchor",
            query=Query(evidence_id=evidence, since=bounds.since, until=bounds.until, page_size=1),
            budget=_INDEX_BUDGET,
            tenant=grant.authority.tenant,
            score=relevance + 8,
        )
        if kind == "retained_evidence_freshness":
            return _Candidate(
                kind, (verify,), verify.resources, relevance + 8, "explicit_evidence_freshness"
            )
        review = _step(
            kind=kind,
            purpose="review_intelligence",
            query=Query(
                operation="intelligence",
                evidence_id=evidence,
                since=bounds.since,
                until=bounds.until,
                page_size=_INTEL_BUDGET.max_returned,
            ),
            budget=_INTEL_BUDGET,
            tenant=grant.authority.tenant,
            score=relevance + 6,
            dependency=verify,
        )
        return _Candidate(
            kind,
            (verify, review),
            add(verify.resources, review.resources),
            relevance + 8,
            "conditional_intelligence_review",
        )

    def _select(
        self,
        candidates: list[_Candidate],
        objectives: dict[Kind, Objective],
        deadline: float,
    ) -> tuple[list[Step], Resources]:
        total = Resources()
        steps: list[Step] = []
        for candidate in sorted(
            candidates,
            key=lambda item: (
                -item.score,
                item.resources.scanned,
                item.resources.execution_ms,
                item.kind,
            ),
        ):
            self._check_time(deadline)
            proposed = add(total, candidate.resources)
            selected = candidate.steps
            if len(steps) + len(selected) > self._policy.max_steps or not fits(
                proposed, self._policy
            ):
                primary = tuple(
                    step for step in selected if step.purpose != "collect_retained_context"
                )
                if primary and primary != selected:
                    selected = primary
                    proposed = add(total, primary[0].resources)
            if len(steps) + len(selected) > self._policy.max_steps or not fits(
                proposed, self._policy
            ):
                objectives[candidate.kind] = Objective(
                    kind=candidate.kind,
                    coverage=Coverage.BUDGET,
                    reason="aggregate_budget_exhausted",
                )
                continue
            steps.extend(selected)
            total = proposed
            objectives[candidate.kind] = Objective(
                kind=candidate.kind,
                coverage=Coverage.PLANNED,
                reason=candidate.rationale,
            )
        return steps, total

    @staticmethod
    def _snapshot(name: SourceName, view: SourceView | None) -> Snapshot:
        return Snapshot(
            source=name,
            mode="pinned_intelligence" if name == "intelligence" else "fresh_single_transaction",
            binding=digest(view.model_dump(mode="json")) if view is not None else None,
            evaluated=view.evaluated if name == "intelligence" and view is not None else None,
        )

    def revalidate(  # noqa: PLR0917
        self,
        value: HuntPlan,
        hypothesis: Hypothesis,
        authorization: Authorization,
        now: datetime,
        capabilities: tuple[Capability, ...],
        views: tuple[SourceView, ...] = (),
    ) -> Report:
        """Reject tampering and stale scope. Never accept a plan from hash alone."""
        if not self._slots.acquire(blocking=False):
            return Report(status=Status.DEFERRED, reasons=("concurrent_planning_capacity",))
        try:
            deadline = monotonic() + self._policy.planning_ms / 1000
            validate(value, self._policy)
            if now.utcoffset() is None:
                raise PlannerError("timezone_required")  # noqa: TRY301
            if now >= value.expires:
                return Report(status=Status.EXPIRED, reasons=("plan_expired",))
            bounds = checked_window(hypothesis, authorization, now)
            if (
                now < value.evaluated
                or value.hypothesis_id != hypothesis.identifier
                or value.hypothesis_revision != hypothesis.revision
                or value.authorization != _authorization(authorization)
            ):
                raise PlannerError("stale_plan_binding")  # noqa: TRY301
            operations, revisions = capabilities_index(capabilities, views)
            for step in value.steps:
                self._check_time(deadline)
                if (
                    source_gap(step.sources, operations, revisions, bounds, now, self._policy)
                    is not None
                ):
                    raise PlannerError("stale_source_capability")  # noqa: TRY301
            reference = self._build(
                hypothesis,
                authorization,
                value.evaluated,
                capabilities,
                views,
                deadline=deadline,
            )
            if reference.plan != value:
                raise PlannerError("plan_regeneration_mismatch")  # noqa: TRY301
        except PlannerError as exc:
            reason = str(exc)
            status = {
                "hypothesis_expired": Status.EXPIRED,
                "planning_deadline": Status.DEFERRED,
            }.get(reason, Status.INVALIDATED)
            return Report(status=status, reasons=(reason,))
        except (ValueError, TypeError, OverflowError, AttributeError):
            return Report(status=Status.INVALIDATED, reasons=("invalid_planning_input",))
        else:
            return reference
        finally:
            self._slots.release()


def retrieve(value: HuntPlan, step_id: str) -> Step | None:
    """Lookup inside a caller-owned immutable plan."""
    return next((step for step in value.steps if step.id == step_id), None)
