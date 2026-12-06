"""Submission boundary and live authorization checks."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from humohunt.hunt_planner.analysis import checked_window
from humohunt.hunt_planner.engine import Planner
from humohunt.hunt_planner.model import (
    Authorization,
    HuntPlan,
    PlannerError,
    SourceView,
    Status,
    digest,
)
from humohunt.hunt_planner.validation import validate
from humohunt.hunting.engine import Engine as QueryEngine
from humohunt.hypothesis.model import Hypothesis
from humohunt.intelligence.model import Snapshot


class AdmissionError(RuntimeError):
    """Fixed code describing a refused submission."""


class Disposition(StrEnum):
    ACCEPTED = "accepted"
    DEFERRED = "deferred"
    REJECTED = "rejected"


@dataclass(frozen=True)
class Context:
    """Resolve from trusted local state, including the current hypothesis revision."""

    hypothesis: Hypothesis
    authorization: Authorization
    query_engine: QueryEngine
    views: tuple[SourceView, ...] = ()
    intelligence: Snapshot | None = None


class Resolve(Protocol):
    def __call__(self, plan: HuntPlan, /) -> Context | None: ...


def intelligence_revision(snapshot: Snapshot) -> str:
    return digest([snapshot.store_id, snapshot.generation])


def authorize(planner: Planner, plan: HuntPlan, resolve: Resolve, now: datetime) -> Context:
    context = resolve(plan)
    if context is None or not context.query_engine.authorized_for(context.authorization.authority):
        raise AdmissionError("authorization_unavailable")
    verdict = planner.revalidate(
        plan,
        context.hypothesis,
        context.authorization,
        now,
        context.query_engine.capabilities(),
        context.views,
    )
    if verdict.plan != plan:
        reason = verdict.reasons[0] if verdict.reasons else "invalid_plan"
        if verdict.status is Status.EXPIRED:
            raise AdmissionError("plan_expired")
        raise AdmissionError(reason)
    if any("intelligence" in step.sources for step in plan.steps):
        snapshot = context.intelligence
        if snapshot is None or not any(
            view.source == "intelligence"
            and view.evaluated == snapshot.evaluation_time
            and view.revision == intelligence_revision(snapshot)
            for view in context.views
        ):
            raise AdmissionError("intelligence_binding_unavailable")
    return context


def rebind(planner: Planner, plan: HuntPlan, resolve: Resolve, now: datetime) -> Context:
    """Recheck an already admitted plan against the grant, independently of old source views."""
    context = resolve(plan)
    if context is None or not context.query_engine.authorized_for(context.authorization.authority):
        raise AdmissionError("authorization_unavailable")
    if now.utcoffset() is None:
        raise AdmissionError("timezone_required")
    if now >= plan.expires:
        raise AdmissionError("plan_expired")
    try:
        validate(plan, planner.policy)
        bounds = checked_window(context.hypothesis, context.authorization, now)
    except PlannerError:
        raise AdmissionError("authorization_scope") from None
    if (
        now < plan.evaluated
        or plan.authorization != digest(context.authorization.model_dump(mode="json"))
        or plan.hypothesis_revision != context.hypothesis.revision
        or plan.hypothesis_id != context.hypothesis.identifier
        or plan.tenant != context.authorization.authority.tenant
        or (plan.entity, plan.since, plan.until) != (bounds.entity, bounds.since, bounds.until)
    ):
        raise AdmissionError("stale_plan_binding")
    return context
