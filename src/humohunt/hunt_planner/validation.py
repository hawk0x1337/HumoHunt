"""Structural, safety and aggregate validation for prospective plans."""

from heapq import heappop, heappush

from humohunt.hunt_planner.model import (
    MAX_STEPS,
    Coverage,
    HuntPlan,
    PlannerError,
    Policy,
    Resources,
    Status,
    Step,
    canonical,
    digest,
)
from humohunt.hunting.model import QueryError
from humohunt.hunting.planner import plan

_INTELLIGENCE_INTERMEDIATE = 1024


def ordered(steps: tuple[Step, ...]) -> tuple[Step, ...]:
    if len(steps) > MAX_STEPS:
        raise PlannerError("step_capacity")
    index = {step.id: step for step in steps}
    if len(index) != len(steps):
        raise PlannerError("duplicate_step")
    incoming = {key: len(step.dependencies) for key, step in index.items()}
    edges: dict[str, list[str]] = {key: [] for key in index}
    ready: list[tuple[int, str]] = []
    for key, step in index.items():
        if len(set(step.dependencies)) != len(step.dependencies):
            raise PlannerError("duplicate_dependency")
        for dependency in step.dependencies:
            if dependency not in index:
                raise PlannerError("unknown_dependency")
            edges[dependency].append(key)
        if not incoming[key]:
            heappush(ready, (-step.score, key))
    result = []
    while ready:
        _, key = heappop(ready)
        result.append(index[key])
        for child in edges[key]:
            incoming[child] -= 1
            if not incoming[child]:
                heappush(ready, (-index[child].score, child))
    if len(result) != len(steps):
        raise PlannerError("dependency_cycle")
    return tuple(result)


def add(left: Resources, right: Resources) -> Resources:
    return Resources(
        scanned=left.scanned + right.scanned,
        returned=left.returned + right.returned,
        intermediate=left.intermediate + right.intermediate,
        graph_depth=max(left.graph_depth, right.graph_depth),
        nodes=left.nodes + right.nodes,
        edges=left.edges + right.edges,
        execution_ms=left.execution_ms + right.execution_ms,
        complexity=left.complexity + right.complexity,
    )


def fits(resources: Resources, policy: Policy) -> bool:
    return all(
        (
            resources.scanned <= policy.max_scanned,
            resources.returned <= policy.max_returned,
            resources.intermediate <= policy.max_intermediate,
            resources.graph_depth <= policy.max_graph_depth,
            resources.nodes <= policy.max_nodes,
            resources.edges <= policy.max_edges,
            resources.execution_ms <= policy.max_execution_ms,
            resources.complexity <= policy.max_complexity,
        )
    )


def resources_for(step: Step, complexity: int) -> Resources:
    budget = step.budget
    graph = step.query.operation == "entity"
    intel = step.query.operation == "intelligence"
    return Resources(
        scanned=budget.max_scanned,
        returned=budget.max_returned,
        intermediate=(
            budget.max_nodes + budget.max_edges + 2 * budget.max_join + budget.max_returned
            if graph
            else _INTELLIGENCE_INTERMEDIATE
            if intel
            else budget.max_returned
        ),
        graph_depth=step.query.graph_depth if graph else 0,
        nodes=budget.max_nodes if graph else 0,
        edges=budget.max_edges if graph else 0,
        execution_ms=budget.milliseconds,
        complexity=complexity,
    )


def plan_id(value: HuntPlan) -> str:
    return "plan_" + digest(value.model_dump(mode="json", exclude={"id"}))


def _conditions(step: Step, index: dict[str, Step]) -> None:
    mandatory = {"budget_remaining", "identity_still_authorized"}
    types = {item.type for item in step.preconditions}
    if not mandatory <= types or len(types) != len(step.preconditions):
        raise PlannerError("invalid_conditions")
    linked = []
    for condition in step.preconditions:
        if condition.type in mandatory:
            if condition.step is not None or condition.evidence is not None:
                raise PlannerError("invalid_condition_parameters")
            continue
        if condition.step not in step.dependencies or condition.evidence is None:
            raise PlannerError("unbound_condition")
        parent = index[condition.step]
        if (
            parent.purpose != "verify_retained_anchor"
            or parent.query.evidence_id != condition.evidence
            or step.purpose != "review_intelligence"
            or step.query.evidence_id != condition.evidence
        ):
            raise PlannerError("incompatible_condition")
        linked.append(condition.step)
    if tuple(linked) != step.dependencies or (step.purpose == "review_intelligence") != bool(
        linked
    ):
        raise PlannerError("invalid_dependency_conditions")


def validate(value: HuntPlan, policy: Policy) -> Resources:  # noqa: PLR0912
    """Structural validation. Authority is separately enforced by regeneration."""
    canonical_order = ordered(value.steps)
    if canonical_order != value.steps:
        raise PlannerError("noncanonical_step_order")
    if (
        len(value.steps) > min(policy.max_candidates, policy.max_steps)
        or value.policy_version != policy.version
    ):
        raise PlannerError("plan_policy_mismatch")
    if value.id != plan_id(value):
        raise PlannerError("plan_integrity_mismatch")
    if value.since >= value.until or value.evaluated >= value.expires:
        raise PlannerError("invalid_plan_interval")
    if len({item.kind for item in value.objectives}) != len(value.objectives):
        raise PlannerError("duplicate_objective")
    all_covered = all(
        item.coverage in (Coverage.AVAILABLE, Coverage.PLANNED) for item in value.objectives
    )
    expected = (
        Status.READY
        if value.steps and all_covered
        else Status.PARTIAL
        if value.steps
        else Status.VALIDATED
        if all_covered
        else Status.DEFERRED
    )
    objectives = {item.kind for item in value.objectives if item.coverage is Coverage.PLANNED}
    if expected is not value.status or objectives != {step.objective for step in value.steps}:
        raise PlannerError("invalid_plan_state")
    snapshots = {snapshot.source: snapshot for snapshot in value.snapshots}
    if len(snapshots) != len(value.snapshots):
        raise PlannerError("duplicate_snapshot")
    totals = Resources()
    index = {step.id: step for step in value.steps}
    used_sources: set[str] = set()
    for step in value.steps:
        _conditions(step, index)
        if (
            step.objective not in objectives
            or step.query.since != value.since
            or step.query.until != value.until
        ):
            raise PlannerError("step_outside_plan_scope")
        try:
            compiled = plan(step.query, value.tenant, step.budget)
        except QueryError:
            raise PlannerError("invalid_query_step") from None
        expected_op, expected_result = {
            "collect_context": ("entity", "qualified_observations"),
            "collect_retained_context": ("evidence", "qualified_observations"),
            "verify_retained_anchor": ("evidence", "verified_evidence_id"),
            "review_intelligence": ("intelligence", "shareable_assertions"),
        }[step.purpose]
        if (
            step.query.operation != expected_op
            or step.expected != expected_result
            or (
                expected_op == "entity"
                and (step.query.entity is None or step.query.entity.kind not in ("asset", "boot"))
            )
            or (step.purpose == "collect_retained_context" and not step.query.retained_ids)
            or (
                step.purpose in ("verify_retained_anchor", "review_intelligence")
                and step.query.evidence_id is None
            )
            or compiled.sources != step.sources
            or resources_for(step, compiled.complexity) != step.resources
        ):
            raise PlannerError("invalid_step_reservation")
        used_sources.update(step.sources)
        totals = add(totals, step.resources)
    if set(snapshots) != used_sources or any(
        snapshot.mode
        != ("pinned_intelligence" if name == "intelligence" else "fresh_single_transaction")
        or (name == "intelligence" and (snapshot.binding is None or snapshot.evaluated is None))
        or (name != "intelligence" and snapshot.evaluated is not None)
        for name, snapshot in snapshots.items()
    ):
        raise PlannerError("invalid_snapshot_constraints")
    if totals != value.resources or not fits(totals, policy):
        raise PlannerError("aggregate_budget_exceeded")
    if len(canonical(value)) > policy.max_serialized_bytes:
        raise PlannerError("plan_byte_capacity")
    return totals
