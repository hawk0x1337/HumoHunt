import json
from dataclasses import replace
from datetime import timedelta

import pytest

from humohunt.hunt_planner.engine import Planner, retrieve
from humohunt.hunt_planner.model import (
    Authorization,
    Coverage,
    PlannerError,
    Policy,
    Retained,
    SourceView,
    Status,
    canonical,
    load_plan,
)
from humohunt.hunt_planner.validation import ordered, plan_id, validate
from humohunt.hunting.model import Capability, EntitySelector, Query
from humohunt.hypothesis.engine import Engine
from humohunt.hypothesis.grounding import Inputs
from humohunt.hypothesis.model import Availability, Profile, Requirement, State
from humohunt.hypothesis.model import Policy as HypothesisPolicy
from test_correlation_engine import AUTH, BASE, event

NOW = BASE + timedelta(minutes=2)
SPOOL = Capability("spool", True, ("evidence", "aggregate"), "fixture", ())
GRAPH = Capability("graph", True, ("entity", "graph", "finding"), "fixture", ())
INTEL = Capability("intelligence", True, ("intelligence",), "fixture", ())
CAPS = (SPOOL, GRAPH)
VIEWS = (
    SourceView(source="spool", revision="read-1"),
    SourceView(source="graph", revision="graph-1"),
    SourceView(source="intelligence", revision="intel-1", evaluated=NOW),
)


def audit_fixture(verified=True):
    record = event(1, 1102, {}, channel="Security")
    (h,) = Engine(AUTH.tenant, capabilities=CAPS).generate(AUTH, Inputs((record,)), NOW).hypotheses
    grant = Authorization(
        id="operator-1",
        revision=1,
        authority=AUTH,
        hypothesis_id=h.identifier,
        profile=h.profile,
        since=BASE - timedelta(hours=2),
        until=BASE + timedelta(hours=1),
        valid_from=BASE,
        expires=BASE + timedelta(minutes=30),
        requirements=("audit_log_clearing", "authentication"),
        retained=(
            Retained(id=record.event_id, kind="audit_log_clearing", observed=record.event_time),
        )
        if verified
        else (),
    )
    return h, grant


def intel_fixture():
    h, grant = audit_fixture()
    record = event(2, 22, {"QueryName": "synthetic.example"})
    h = replace(h, profile=Profile.INTELLIGENCE, support=(record.event_id,), requirements=())
    grant = grant.model_copy(
        update={
            "profile": Profile.INTELLIGENCE,
            "requirements": ("intelligence_freshness",),
            "intelligence_anchor": record.event_id,
            "retained": (
                Retained(id=record.event_id, kind="dns_activity", observed=record.event_time),
            ),
        }
    )
    return h, grant


def ready_intel():
    h, grant = intel_fixture()
    planner = Planner()
    report = planner.generate(h, grant, NOW, (*CAPS, INTEL), VIEWS)
    assert report.status is Status.READY and report.plan is not None
    return planner, h, grant, report.plan


def test_phase14_interop_preserves_asset_scope_and_eliminates_available_query() -> None:
    h, grant = audit_fixture()
    report = Planner().generate(h, grant, NOW, CAPS)
    assert report.status is Status.READY and report.plan
    assert report.redundant == 1 and report.candidates == 1
    assert [(obj.kind, obj.coverage) for obj in report.plan.objectives] == [
        ("audit_log_clearing", Coverage.AVAILABLE),
        ("authentication", Coverage.PLANNED),
    ]
    (step,) = report.plan.steps
    assert step.query.operation == "entity" and step.query.entity == EntitySelector(kind="boot")
    assert step.sources == ("graph", "spool")
    assert "independent_source_snapshots" in report.plan.limitations
    assert "graph_coverage_unverified" in report.plan.limitations
    assert "investigation_window_in_progress" in report.plan.limitations
    assert retrieve(report.plan, step.id) == step
    assert load_plan(canonical(report.plan).encode()) == report.plan


@pytest.mark.parametrize(
    "profile, requirement",
    [
        (Profile.INTERPRETER, "process_execution"),
        (Profile.NETWORK, "network_activity"),
        (Profile.AUTH, "authentication"),
        (Profile.ACCESS, "process_access"),
        (Profile.FILE, "file_creation"),
        (Profile.BEHAVIOR, "network_activity"),
        (Profile.BASELINE, "authentication"),
        (Profile.SEQUENCE, "process_execution"),
    ],
)
def test_supported_profiles_offer_only_authorized_evidence_operations(profile, requirement) -> None:
    h, grant = audit_fixture()
    h = replace(h, profile=profile, requirements=(Requirement(requirement, Availability.MISSING),))
    grant = grant.model_copy(update={"profile": profile, "requirements": (requirement,)})
    report = Planner().generate(h, grant, NOW, CAPS)
    assert report.status is Status.READY and report.plan
    (step,) = report.plan.steps
    assert step.objective == requirement and step.query.operation == "entity"
    assert step.query.evidence_id is None


def test_real_operator_objective_and_unavailable_source_replanning() -> None:
    (h,) = (
        Engine(AUTH.tenant, HypothesisPolicy(allow_objectives=True))
        .objective(
            AUTH,
            Profile.AUTH,
            BASE,
            BASE + timedelta(seconds=30),
            NOW,
        )
        .hypotheses
    )
    _, fixture = audit_fixture()
    grant = fixture.model_copy(
        update={
            "hypothesis_id": h.identifier,
            "profile": Profile.AUTH,
            "requirements": ("authentication",),
            "retained": (),
        }
    )
    report = Planner().generate(h, grant, NOW, CAPS)
    assert report.status is Status.READY and report.plan
    assert "authorized_objective" in report.plan.limitations
    assert not report.plan.objectives[0].evidence


def test_intelligence_has_indexed_prerequisite_and_pinned_snapshot() -> None:
    planner, h, grant, value = ready_intel()
    parent, child = value.steps
    assert parent.query.operation == "evidence"
    assert child.query.operation == "intelligence"
    assert child.dependencies == (parent.id,)
    assert parent.query.evidence_id == child.query.evidence_id == grant.intelligence_anchor
    checked = child.preconditions[-1]
    assert (
        checked.type == "previous_complete_evidence"
        and checked.evidence == grant.intelligence_anchor
    )
    assert any(
        snapshot.mode == "pinned_intelligence" and snapshot.binding for snapshot in value.snapshots
    )
    assert (
        planner.revalidate(value, h, grant, NOW + timedelta(seconds=1), (*CAPS, INTEL), VIEWS).plan
        == value
    )
    assert validate(value, planner.policy).scanned == 2


def test_intelligence_requires_fresh_view_and_whole_dependency_budget() -> None:
    h, grant = intel_fixture()
    planner = Planner()
    for views in ((), (SourceView(source="intelligence", revision="stale", evaluated=BASE),)):
        report = planner.generate(h, grant, NOW + timedelta(minutes=6), (*CAPS, INTEL), views)
        assert report.status is Status.DEFERRED and report.plan is not None
        assert not report.plan.steps
    tight = Planner(Policy(max_steps=1)).generate(h, grant, NOW, (*CAPS, INTEL), VIEWS)
    assert tight.status is Status.DEFERRED and tight.plan
    assert not tight.plan.steps and tight.plan.objectives[0].coverage is Coverage.BUDGET


def test_unavailable_unsupported_and_retention_do_not_fall_back_to_broad_scan() -> None:
    h, grant = audit_fixture()
    planner = Planner()
    missing = planner.generate(h, grant, NOW, (SPOOL,))
    unsupported = planner.generate(h, grant, NOW, (SPOOL, replace(GRAPH, operations=("graph",))))
    retention = planner.generate(
        h, grant, NOW, CAPS, (SourceView(source="spool", retained_since=BASE),)
    )
    for result, reason in (
        (missing, "required_source_unavailable"),
        (unsupported, "query_capability_unsupported"),
        (retention, "declared_retention_gap"),
    ):
        assert result.status is Status.DEFERRED and result.plan is not None
        assert result.plan.steps == ()
        assert reason in {item.reason for item in result.plan.objectives}


def test_restricted_requirement_and_caller_bound_baseline_remain_visible() -> None:
    h, grant = audit_fixture()
    h = replace(
        h,
        requirements=(
            *h.requirements,
            Requirement("qualified_field_context", Availability.RESTRICTED),
        ),
        limitations=("caller_bound_baseline_context", "secret-do-not-export"),
    )
    grant = grant.model_copy(
        update={"requirements": (*grant.requirements, "qualified_field_context")}
    )
    report = Planner().generate(h, grant, NOW, CAPS)
    assert report.status is Status.PARTIAL and report.plan
    assert len(report.plan.steps) == 1
    assert "caller_bound_baseline_context" in report.plan.limitations
    assert "secret-do-not-export" not in canonical(report.plan)
    assert any(item.coverage is Coverage.PRIVACY for item in report.plan.objectives)


@pytest.mark.parametrize(
    "variant", ["tenant", "asset", "boot", "identity", "window", "query", "requirement"]
)
def test_scope_expansion_and_query_injection_rejected(variant) -> None:
    h, grant = audit_fixture()
    if variant == "tenant":
        h = replace(h, tenant="other")
    elif variant in ("asset", "boot"):
        grant = grant.model_copy(update={"authority": replace(AUTH, **{variant: "other"})})
    elif variant == "identity":
        grant = grant.model_copy(update={"authority": replace(AUTH, asset=None)})
    elif variant == "window":
        grant = grant.model_copy(update={"since": BASE})
    elif variant == "query":
        h = replace(h, requirements=(Requirement("authentication", Availability.MISSING, Query()),))
    else:
        h = replace(h, requirements=(Requirement("process_access", Availability.MISSING),))
    result = Planner().generate(h, grant, NOW, CAPS)
    assert result.plan is None
    assert result.status in (Status.INVALIDATED, Status.DEFERRED)


def test_dependency_structure_cycle_unknown_and_condition_tampering() -> None:
    planner, h, grant, value = ready_intel()
    left, right = value.steps
    bad_parent = left.model_copy(update={"dependencies": (right.id,)})
    with pytest.raises(PlannerError, match="dependency_cycle"):
        ordered((bad_parent, right))
    with pytest.raises(PlannerError, match="unknown_dependency"):
        ordered((right,))
    bad_child = right.model_copy(update={"preconditions": right.preconditions[:-1]})
    forged = value.model_copy(update={"steps": (left, bad_child)})
    forged = forged.model_copy(update={"id": plan_id(forged)})
    with pytest.raises(PlannerError, match="invalid_dependency_conditions"):
        validate(forged, planner.policy)
    enlarged = left.model_copy(
        update={"budget": left.budget.model_copy(update={"max_scanned": 99})}
    )
    forged = value.model_copy(update={"steps": (enlarged, right)})
    forged = forged.model_copy(update={"id": plan_id(forged)})
    assert (
        planner.revalidate(forged, h, grant, NOW, (*CAPS, INTEL), VIEWS).status
        is Status.INVALIDATED
    )


def test_snapshot_revision_lifecycle_and_authorization_withdrawal() -> None:
    planner, h, grant, value = ready_intel()
    later = NOW + timedelta(seconds=5)
    assert (
        planner.revalidate(
            value, replace(h, revision=h.revision + 1), grant, later, (*CAPS, INTEL), VIEWS
        ).status
        is Status.INVALIDATED
    )
    assert (
        planner.revalidate(
            value, replace(h, state=State.INVALIDATED), grant, later, (*CAPS, INTEL), VIEWS
        ).status
        is Status.INVALIDATED
    )
    assert (
        planner.revalidate(
            value, h, grant.model_copy(update={"active": False}), later, (*CAPS, INTEL), VIEWS
        ).status
        is Status.INVALIDATED
    )
    changed = tuple(replace_view.model_copy(update={"revision": "next"}) for replace_view in VIEWS)
    assert (
        planner.revalidate(value, h, grant, later, (*CAPS, INTEL), changed).status
        is Status.INVALIDATED
    )
    assert (
        planner.revalidate(value, h, grant, value.expires, (*CAPS, INTEL), VIEWS).status
        is Status.EXPIRED
    )


def test_determinism_budget_ranking_and_no_planner_state() -> None:
    h, grant = audit_fixture(verified=False)
    planner = Planner(Policy(max_steps=1))
    first = planner.generate(h, grant, NOW, CAPS)
    second = Planner(Policy(max_steps=1)).generate(h, grant, NOW, tuple(reversed(CAPS)))
    assert first == second and first.status is Status.PARTIAL and first.plan
    assert first.plan.steps[0].objective == "audit_log_clearing"
    assert first.plan.resources.graph_depth == 1
    assert first.plan.resources.scanned == 32
    assert "restart_on_spool_mutation" in first.plan.limitations
    capped = Planner(Policy(max_candidates=1)).generate(h, grant, NOW, CAPS)
    assert capped.reasons == ("candidate_capacity",) and capped.plan is None


def test_duplicate_requirements_and_concurrency_admission() -> None:
    h, grant = audit_fixture()
    planner = Planner(Policy(max_concurrent=1))
    repeated = replace(h, requirements=(*h.requirements, h.requirements[-1]))
    result = planner.generate(repeated, grant, NOW, CAPS)
    assert result.redundant == 2 and result.plan and len(result.plan.steps) == 1
    assert planner._slots.acquire(blocking=False)
    try:
        assert planner.generate(h, grant, NOW, CAPS).reasons == ("concurrent_planning_capacity",)
    finally:
        planner._slots.release()


@pytest.mark.parametrize(
    "payload",
    [
        b'{"schema_version":true}',
        b'{"schema_version":1,"schema_version":1}',
        b'{"schema_version":1,"commands":["run"]}',
        b"[" * 900,
        b" " * 65537,
    ],
)
def test_reject_malformed_serialized_plans(payload) -> None:
    with pytest.raises(PlannerError):
        load_plan(payload)


def test_recomputed_hash_cannot_authorize_a_weaker_query() -> None:
    h, grant = audit_fixture()
    planner = Planner()
    original = planner.generate(h, grant, NOW, CAPS).plan
    assert original
    (step,) = original.steps
    altered_query = step.query.model_copy(update={"where": None})
    altered_step = step.model_copy(update={"query": altered_query})
    forged = original.model_copy(update={"steps": (altered_step,)})
    forged = forged.model_copy(update={"id": plan_id(forged)})
    result = planner.revalidate(forged, h, grant, NOW, CAPS)
    assert result.status is Status.INVALIDATED and result.plan is None
    assert json.loads(canonical(original))["schema_version"] == 1


def test_verified_opposing_evidence_and_retention_statement() -> None:
    from humohunt.hypothesis.model import Contradiction  # noqa: PLC0415

    h, grant = audit_fixture()
    h = replace(
        h,
        contradictions=(Contradiction("synthetic", (h.support[0], "ev_" + "f" * 40)),),
    )
    report = Planner().generate(h, grant, NOW, CAPS)
    assert report.plan
    assert report.plan.contrary_evidence == h.support
    assert "opposing_context_unverified" in report.plan.limitations
    assert "approved_maintenance" in report.plan.benign_explanations
    retention = Planner().generate(
        h,
        grant,
        NOW,
        CAPS,
        (SourceView(source="spool", retained_since=BASE + timedelta(seconds=4)),),
    )
    assert retention.plan and not retention.plan.steps
    assert all(item.coverage is Coverage.RETENTION for item in retention.plan.objectives)


def test_structurally_valid_different_predicate_requires_regeneration() -> None:
    h, grant = audit_fixture()
    planner = Planner()
    original = planner.generate(h, grant, NOW, CAPS).plan
    assert original
    (step,) = original.steps
    where = step.query.where
    assert where is not None
    left, right = where.args
    family, code = left.args
    changed = family.model_copy(update={"value": "windows.sysmon"})
    left = left.model_copy(update={"args": (changed, code)})
    where = where.model_copy(update={"args": (left, right)})
    replaced = step.model_copy(update={"query": step.query.model_copy(update={"where": where})})
    forged = original.model_copy(update={"steps": (replaced,)})
    forged = forged.model_copy(update={"id": plan_id(forged)})
    assert validate(forged, planner.policy) == original.resources
    report = planner.revalidate(forged, h, grant, NOW, CAPS)
    assert report.reasons == ("plan_regeneration_mismatch",)


def test_opaque_related_entity_blocks_broader_scope_search() -> None:
    h, grant = audit_fixture()
    h = replace(h, profile=Profile.SEQUENCE, related_entities=("a" * 64,))
    grant = grant.model_copy(update={"profile": Profile.SEQUENCE})
    report = Planner().generate(h, grant, NOW, CAPS)
    assert report.status is Status.DEFERRED and report.plan
    assert not report.plan.steps
    assert any(
        item.reason == "related_scope_requires_resolution" for item in report.plan.objectives
    )


def test_single_source_freshness_uses_only_explicitly_bound_indexed_evidence() -> None:
    h, grant = audit_fixture()
    h = replace(h, requirements=())
    grant = grant.model_copy(
        update={
            "requirements": ("retained_evidence_freshness",),
            "evidence_anchor": h.support[0],
        }
    )
    planner = Planner()
    result = planner.generate(h, grant, NOW, (SPOOL,))
    assert result.status is Status.READY and result.plan is not None
    (step,) = result.plan.steps
    assert step.sources == ("spool",) and step.query.operation == "evidence"
    assert step.query.evidence_id == h.support[0] and step.dependencies == ()
    assert planner.revalidate(result.plan, h, grant, NOW, (SPOOL,)).status is Status.READY
    forged = grant.model_copy(update={"evidence_anchor": "ev_" + "e" * 40})
    assert not planner.generate(h, forged, NOW, (SPOOL,)).plan
