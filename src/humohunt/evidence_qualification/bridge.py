"""Resolve small scoped evidence proofs against existing local stores."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from functools import cache
from itertools import pairwise
from pathlib import Path
from threading import Event
from time import monotonic

from humohunt.behavior.features import FeatureKind
from humohunt.context.contract import AssessmentKind, ContextError
from humohunt.context.contract import Lifecycle as BaselineLifecycle
from humohunt.context.entities import Authority, resolve
from humohunt.context.store import BaselineStore
from humohunt.correlation.engine import Correlator, Finding
from humohunt.correlation.rules import RuleSet, load_rules
from humohunt.data.model import NormalizedEvent, TimeBasis
from humohunt.hunt_planner.engine import Planner
from humohunt.hunt_planner.model import HuntPlan, Identifier, digest
from humohunt.hunting.adapters import SpoolReader
from humohunt.hunting.model import QueryError
from humohunt.hypothesis.model import Profile
from humohunt.intelligence.match import shareable_lifecycle
from humohunt.intelligence.model import IntelError, State, stamp
from humohunt.intelligence.store import Store
from humohunt.investigation.admission import Context, Resolve, authorize

from .model import Boundary, Claim, Cohort, Coverage, Lifecycle, Qualification, Request, Status

_MAX_WINDOWS = 17
_MAX_ASSERTIONS = 16
_MAX_STAGES = 8
_MIN_STAGES = 2
_MAPPING = 3
_VISIBILITY_WINDOWS = 2
_COHORT_COUNTS = frozenset((2, 3))
_TIME_BASES = frozenset((TimeBasis.HOST_UTC, TimeBasis.RECORD_UTC))
_PROFILES = {
    Claim.SEQUENCE: Profile.SEQUENCE,
    Claim.SAMPLING: Profile.BASELINE,
    Claim.VISIBILITY: Profile.BEHAVIOR,
    Claim.INTELLIGENCE: Profile.INTELLIGENCE,
}
_PROPOSITIONS = {
    Claim.SEQUENCE: "The retained records establish the ordered scoped relationship.",
    Claim.SAMPLING: "The selected reference cohort changes the observed deviation classification.",
    Claim.VISIBILITY: "Qualified coverage differs between the selected observation windows.",
    Claim.INTELLIGENCE: "The scoped assertions have a current lifecycle or conflict limitation.",
}


@cache
def _rules() -> RuleSet:
    return load_rules(Path(__file__).parents[1] / "correlation" / "starter-v1.json")


@dataclass(frozen=True)
class Sources:
    """Trusted adapter binds the physical sources and independent coverage observations."""

    authority: Authority
    spool: SpoolReader
    spool_identity: Identifier
    coverage: tuple[Coverage, ...] = ()
    baselines: tuple[BaselineStore, ...] | None = None
    metric: FeatureKind | None = None
    intelligence: Store | None = None


@dataclass(frozen=True)
class _Proof:
    status: Status
    limitations: tuple[str, ...]
    lifecycle: tuple[Lifecycle, ...] = ()
    metric: str | None = None
    revisions: tuple[int, ...] = ()
    counts: tuple[int, ...] = ()
    cohorts: tuple[Cohort, ...] = ()


def _unresolved(reason: str, *, degraded: bool = True) -> _Proof:
    return _Proof(Status.DEGRADED if degraded else Status.INSUFFICIENT, (reason,))


def _quality(event: NormalizedEvent) -> bool:
    quality = event.quality
    return (
        quality is not None
        and quality.schema_validated
        and quality.mapping_version == _MAPPING
        and not quality.clock_uncertain
        and not quality.time_fallback
        and event.time_basis in _TIME_BASES
    )


def _window_rows(
    windows: tuple[Coverage, ...],
    rows: dict[str, NormalizedEvent],
    plan: HuntPlan,
    context: Context,
) -> bool:
    grant = context.authorization
    return all(
        window.tenant == plan.tenant
        and window.entity == plan.entity
        and grant.since <= window.since < window.until <= grant.until
        and all(
            reference in rows
            and rows[reference].source_type == window.family
            and window.since <= rows[reference].event_time < window.until
            and all(
                not start <= rows[reference].event_time < end for start, end in window.interruptions
            )
            and rows[reference].quality is not None
            and rows[reference].quality.privacy_mode == window.privacy  # type: ignore[union-attr]
            for reference in window.evidence
        )
        for window in windows
    )


def _comparable(windows: tuple[Coverage, ...]) -> bool:
    first = windows[0]
    return all(
        (item.source, item.family, item.policy, item.privacy)
        == (first.source, first.family, first.policy, first.privacy)
        and item.until - item.since == first.until - first.since
        for item in windows
    ) and all(left.until <= right.since for left, right in pairwise(windows))


def _visibility(windows: tuple[Coverage, ...]) -> _Proof:
    if len(windows) != _VISIBILITY_WINDOWS or not _comparable(windows):
        return _unresolved("noncomparable_visibility_windows")
    first, second = windows
    if first.health == second.health == "verified" and first.complete and second.complete:
        return _Proof(Status.CONTRADICTS, ("verified_coverage_stable_for_selected_windows",))
    if first.complete and second.health == "interrupted":
        return _Proof(Status.SUPPORTS, ("verified_interruption_in_observation_window",))
    return _unresolved("coverage_unknown")


def _sampling(  # noqa: PLR0911, PLR0912 - fail closed at independent coverage and store boundaries
    sources: Sources,
    windows: tuple[Coverage, ...],
    rows: dict[str, NormalizedEvent],
    plan: HuntPlan,
    deadline: float,
) -> _Proof:
    if sources.baselines is None or sources.metric is None or not windows:
        return _unresolved("baseline_sources_unavailable", degraded=False)
    if len(sources.baselines) not in _COHORT_COUNTS:
        return _unresolved("baseline_cohort_capacity")
    entity = resolve(sources.authority, "asset")
    current = windows[-1]
    if (
        entity is None
        or not _comparable(windows)
        or not all(item.complete for item in windows)
        or not plan.since <= current.since < current.until <= plan.until
    ):
        return _unresolved("noncomparable_historical_windows")
    snapshots = []
    outcomes = []
    consumed: set[datetime] = set()
    by_start = {int(item.since.timestamp()): item for item in windows[:-1]}
    for store in sources.baselines:
        if monotonic() >= deadline:
            return _unresolved("qualification_deadline")
        config = store.config
        if config.hourly or config != sources.baselines[0].config:
            return _unresolved("noncomparable_baseline_policy")
        profile = store.snapshot(entity, sources.metric)
        if len(profile.reference) < config.required_windows:
            return _unresolved("insufficient_reviewed_windows", degraded=False)
        snapshots.append(profile)
        for sample in profile.reference:
            item = by_start.get(sample.start)
            if (
                item is None
                or item.since.timestamp() != sample.start
                or item.until.timestamp() - sample.start != config.window_seconds
                or item.until > current.since
                or len(item.evidence) != sample.count
                or item.since in consumed
            ):
                return _unresolved("baseline_reference_binding_unavailable")
            retained = tuple(rows[reference] for reference in item.evidence)
            measured = store.assess_retained_window(
                entity, sources.metric, sample.start, retained, profile
            )
            if measured.count != sample.count or measured.kind is AssessmentKind.UNKNOWN:
                return _unresolved("baseline_reference_binding_unavailable")
            consumed.add(item.since)
        if current.until.timestamp() - current.since.timestamp() != config.window_seconds:
            return _unresolved("noncomparable_baseline_policy")
        outcomes.append(
            store.assess_retained_window(
                entity,
                sources.metric,
                int(current.since.timestamp()),
                tuple(rows[reference] for reference in current.evidence),
                profile,
            )
        )
    if len(consumed) != len(by_start):
        return _unresolved("independent_reference_cohort_unavailable")
    if any(item.lifecycle is not BaselineLifecycle.ESTABLISHED for item in outcomes):
        return _unresolved("baseline_not_current")
    observed = tuple(item.kind for item in outcomes)
    if observed[0] is not AssessmentKind.DEVIATION or not set(observed) <= {
        AssessmentKind.DEVIATION,
        AssessmentKind.EXPECTED,
    }:
        return _unresolved("no_qualified_sampling_comparison", degraded=False)
    alternatives = set(observed[1:])
    status = (
        Status.MIXED
        if len(alternatives) > 1
        else Status.SUPPORTS
        if AssessmentKind.EXPECTED in alternatives
        else Status.CONTRADICTS
    )
    return _Proof(
        status,
        ("conditional_on_independently_attested_windows", "cohort_sensitivity_only"),
        metric=sources.metric.value,
        revisions=tuple(item.baseline_version for item in snapshots),
        counts=(*(len(item.reference) for item in snapshots), len(current.evidence)),
        cohorts=tuple(
            Cohort(
                revision=profile.baseline_version,
                windows=tuple(by_start[sample.start].id for sample in profile.reference),
                outcome="deviation" if outcome is AssessmentKind.DEVIATION else "expected",
            )
            for profile, outcome in zip(snapshots, observed, strict=True)
        ),
    )


def _sequence(rows: dict[str, NormalizedEvent], context: Context) -> _Proof:
    hypothesis = context.hypothesis
    if not _MIN_STAGES <= len(rows) <= _MAX_STAGES or set(rows) != set(hypothesis.support):
        return _unresolved("sequence_stage_binding_unavailable", degraded=False)
    correlator = Correlator(_rules())
    findings: list[Finding] = []
    for row in sorted(rows.values(), key=lambda item: (item.event_time, item.event_id)):
        findings.extend(correlator.push(row, context.authorization.authority).findings)
    findings.extend(correlator.finish().findings)
    if not any(
        finding.finding_id in hypothesis.findings
        and finding.entity_scope in hypothesis.related_entities
        and {item.evidence_id for item in finding.sequence} == set(rows)
        for finding in findings
    ):
        return _unresolved("sequence_replay_did_not_verify")
    return _Proof(Status.SUPPORTS, ("ordered_relationship_only", "causal_explanation_unresolved"))


def _intelligence(
    sources: Sources,
    rows: dict[str, NormalizedEvent],
    context: Context,
    now: datetime,
) -> _Proof:
    store, pinned = sources.intelligence, context.intelligence
    anchor = context.authorization.intelligence_anchor
    if (
        store is None
        or pinned is None
        or anchor is None
        or set(rows) != {anchor}
        or store.tenant != context.authorization.authority.tenant
        or pinned.evaluation_time > now
    ):
        return _unresolved("intelligence_pin_unavailable")
    event = rows[anchor]
    current = store.snapshot(now)
    if current.store_id != pinned.store_id:
        return _unresolved("intelligence_store_mismatch")
    previous = shareable_lifecycle(store, event, pinned)
    live = shareable_lifecycle(store, event, current)
    if not previous or not live or len(previous) + len(live) > _MAX_ASSERTIONS:
        return _unresolved("shareable_lifecycle_unavailable")
    live_keys = {(item.source, item.object_id) for item in live}
    if not {(item.source, item.object_id) for item in previous} <= live_keys:
        return _unresolved("assertion_lineage_discontinuous")
    references: set[Lifecycle] = set()
    for snapshot, entries in ((pinned, previous), (current, live)):
        conflicting = {"benign", "suspicious"} <= {
            item.assertion for item in entries if item.observed is State.ACTIVE
        }
        references.update(
            Lifecycle(
                assertion=digest([item.source, item.object_id]),
                source=digest([item.source, item.version, item.upstream]),
                revision=item.revision,
                snapshot=digest(
                    [snapshot.store_id, snapshot.generation, snapshot.evaluation_time.isoformat()]
                ),
                valid_from=item.valid_from,
                valid_until=item.valid_until,
                observed=event.event_time,
                evaluated=snapshot.evaluation_time,
                at_observation=(
                    item.observed.value
                    if item.revision <= stamp(event.event_time)
                    else "revision_not_established_at_observation"
                ),
                at_evaluation=item.evaluated.value,
                conflicting=conflicting,
                evidence_id=anchor,
            )
            for item in entries
        )
    if any(
        item.observed is State.UNVERIFIED or item.evaluated is State.UNVERIFIED
        for item in (*previous, *live)
    ):
        return _unresolved("assertion_validity_unverified")
    current_conflict = {"benign", "suspicious"} <= {
        item.assertion for item in live if item.observed is State.ACTIVE
    }
    limited = current_conflict or any(
        item.observed is not State.ACTIVE or item.evaluated is not State.ACTIVE for item in live
    )
    active = any(item.observed is State.ACTIVE and item.evaluated is State.ACTIVE for item in live)
    status = (
        Status.MIXED
        if limited and active and not current_conflict
        else (Status.SUPPORTS if limited else Status.CONTRADICTS)
    )
    return _Proof(
        status,
        ("shareable_lifecycle_only", "intent_unresolved"),
        lifecycle=tuple(sorted(references, key=lambda item: item.model_dump_json())),
    )


class Bridge:
    """The caller supplies a trusted, tenant-aware local source registry."""

    def __init__(self, sources: Callable[[HuntPlan], Sources | None]) -> None:
        self._sources = sources

    def verify(  # noqa: PLR0917
        self,
        plan: HuntPlan,
        request: Request,
        planner: Planner,
        resolve_live: Resolve,
        clock: Callable[[], datetime],
        deadline: float,
        cancel: Event,
    ) -> Qualification:
        now = clock()
        context = authorize(planner, plan, resolve_live, now)
        sources = self._sources(plan)
        context = authorize(planner, plan, resolve_live, clock())
        proof, windows, boundaries = self._read(
            plan, request, context, sources, now, deadline, cancel
        )
        authorize(planner, plan, resolve_live, clock())
        return self._export(plan, request, proof, windows, boundaries)

    def _read(  # noqa: PLR0917, PLR0911
        self,
        plan: HuntPlan,
        request: Request,
        context: Context,
        sources: Sources | None,
        now: datetime,
        deadline: float,
        cancel: Event,
    ) -> tuple[_Proof, tuple[Coverage, ...], tuple[Boundary, ...]]:
        grant = context.authorization
        bindings = {item.id: item for item in grant.retained}
        if (
            _PROFILES[request.claim] is not plan.profile
            or sources is None
            or sources.authority != grant.authority
            or sources.spool.tenant != plan.tenant
            or not set(request.evidence) <= bindings.keys()
            or len(request.windows) != len(set(request.windows))
            or len(sources.coverage) > _MAX_WINDOWS
            or cancel.is_set()
            or monotonic() >= deadline
        ):
            return _unresolved("qualification_scope_unavailable"), (), ()
        index = {item.id: item for item in sources.coverage}
        if len(index) != len(sources.coverage) or not set(request.windows) <= index.keys():
            return _unresolved("coverage_reference_unavailable"), (), ()
        windows = tuple(
            sorted((index[key] for key in request.windows), key=lambda item: item.since)
        )
        ids = set(request.evidence)
        if (
            (request.claim in (Claim.VISIBILITY, Claim.SAMPLING)) != bool(windows)
            or (windows and ids != {key for window in windows for key in window.evidence})
            or (
                not windows
                and any(not plan.since <= bindings[key].observed < plan.until for key in ids)
            )
            or any(
                item.tenant != plan.tenant
                or item.entity != plan.entity
                or not grant.since <= item.since < item.until <= grant.until
                for item in windows
            )
        ):
            return _unresolved("qualification_window_unavailable"), (), ()
        if request.claim is Claim.INTELLIGENCE and ids != {grant.intelligence_anchor}:
            return _unresolved("intelligence_anchor_unavailable"), (), ()
        if request.claim is Claim.SEQUENCE and ids != set(context.hypothesis.support):
            return _unresolved("sequence_stage_binding_unavailable", degraded=False), (), ()
        rows: dict[str, NormalizedEvent] = {}
        try:
            with sources.spool.read(deadline, cancel) as boundary:
                for identifier in sorted(ids):
                    if monotonic() >= deadline or cancel.is_set():
                        return _unresolved("qualification_deadline"), (), ()
                    item = sources.spool.by_id(identifier)
                    if (
                        item is None
                        or item.event.event_time != bindings[identifier].observed
                        or not _quality(item.event)
                    ):
                        return _unresolved("retained_qualification_evidence_unavailable"), (), ()
                    rows[identifier] = item.event
                if not _window_rows(windows, rows, plan, context):
                    return _unresolved("coverage_evidence_binding_unverified"), (), ()
                spool = Boundary(
                    source="spool",
                    snapshot=digest(
                        [
                            sources.spool_identity,
                            boundary.version,
                            boundary.first,
                            boundary.high,
                            [
                                (key, digest(rows[key].model_dump(mode="json")))
                                for key in sorted(rows)
                            ],
                        ]
                    ),
                )
            proof = self._assess(
                request.claim, rows, windows, context, plan, sources, now, deadline
            )
            if monotonic() >= deadline or cancel.is_set():
                return _unresolved("qualification_deadline"), (), ()
        except (ContextError, IntelError, QueryError):
            return _unresolved("qualification_source_unavailable"), (), ()
        return proof, windows, (spool,)

    @staticmethod
    def _assess(  # noqa: PLR0917
        claim: Claim,
        rows: dict[str, NormalizedEvent],
        windows: tuple[Coverage, ...],
        context: Context,
        plan: HuntPlan,
        sources: Sources,
        now: datetime,
        deadline: float,
    ) -> _Proof:
        if claim is Claim.SEQUENCE:
            return _sequence(rows, context)
        if claim is Claim.INTELLIGENCE:
            return _intelligence(sources, rows, context, now)
        if claim is Claim.VISIBILITY:
            if not plan.since <= windows[-1].since < windows[-1].until <= plan.until:
                return _unresolved("visibility_observation_outside_plan")
            return _visibility(windows)
        return _sampling(sources, windows, rows, plan, deadline)

    @staticmethod
    def _export(
        plan: HuntPlan,
        request: Request,
        proof: _Proof,
        windows: tuple[Coverage, ...],
        boundaries: tuple[Boundary, ...],
    ) -> Qualification:
        result = Qualification(
            id="",
            claim=request.claim,
            status=proof.status,
            proposition=_PROPOSITIONS[request.claim],
            tenant=plan.tenant,
            entity=plan.entity,
            hypothesis_id=plan.hypothesis_id,
            hypothesis_revision=plan.hypothesis_revision,
            authorization=plan.authorization,
            since=plan.since,
            until=plan.until,
            evidence=tuple(sorted(set(request.evidence))) if boundaries else (),
            boundaries=boundaries,
            coverage=windows,
            lifecycle=proof.lifecycle,
            metric=proof.metric,
            baseline_revisions=proof.revisions,
            sample_counts=proof.counts,
            cohorts=proof.cohorts,
            limitations=proof.limitations,
        )
        excluded = {"id"} if proof.cohorts else {"id", "cohorts"}
        identifier = "qual_" + digest(result.model_dump(mode="json", exclude=excluded))
        if request.expected_id is not None and identifier != request.expected_id:
            return Bridge._export(
                plan,
                request.model_copy(update={"expected_id": None}),
                _unresolved("qualification_reference_mismatch"),
                (),
                (),
            )
        return result.model_copy(update={"id": identifier})
