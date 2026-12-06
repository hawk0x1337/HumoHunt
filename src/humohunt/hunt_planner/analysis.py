"""Authorization, hypothesis intake and source capability evaluation."""

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import cast, get_args

from humohunt.context.entities import resolve
from humohunt.hunt_planner.model import (
    MAX_OBJECTIVES,
    Authorization,
    Coverage,
    Kind,
    Objective,
    PlannerError,
    Policy,
    SourceName,
    SourceView,
    digest,
)
from humohunt.hunting.model import Capability, EntitySelector, Predicate, Query
from humohunt.hunting.templates import event_history
from humohunt.hypothesis.model import Availability, Hypothesis, Profile, Requirement, State
from humohunt.hypothesis.templates import CONTENT

_MAX_REFERENCES = 64
_MAX_LIMITATIONS = 32
_EVIDENCE = re.compile(r"ev_[0-9a-f]{40}")
_ENTITY_DIGEST = re.compile(r"[0-9a-f]{64}")
_HYPOTHESIS = re.compile(r"hyp_[0-9a-f]{64}")
_CODE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_KINDS = frozenset(get_args(Kind))
_SPECIAL = frozenset(("qualified_field_context", "timely_evidence", "qualified_observation"))
_ANCHORED = frozenset(("intelligence_freshness", "retained_evidence_freshness"))
_FLEXIBLE = frozenset((Profile.BEHAVIOR, Profile.BASELINE, Profile.SEQUENCE, Profile.INTELLIGENCE))
_TERMINAL = frozenset((State.EXPIRED, State.INVALIDATED, State.SUPERSEDED))
_KNOWN_LIMITS = frozenset(
    (
        "caller_bound_baseline_context",
        "query_coverage_incomplete",
        "privacy_restricted_context",
        "evidence_temporally_unavailable",
        "unqualified_observation",
        "sequence_unverified",
        "behavior_unverified",
        "intelligence_stale_snapshot",
        "authorized_objective",
    )
)
_SOURCES: dict[str, SourceName] = {
    "spool": "spool",
    "graph": "graph",
    "intelligence": "intelligence",
}
_OPERATIONS = frozenset(("evidence", "entity", "intelligence"))


@dataclass(frozen=True)
class AuthorizedWindow:
    entity: str
    since: datetime
    until: datetime
    expires: datetime


def timestamp(value: str) -> datetime:
    if not isinstance(value, str) or not 1 <= len(value) <= 40:  # noqa: PLR2004
        raise PlannerError("invalid_hypothesis_timestamp")
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is None:
            raise PlannerError("invalid_hypothesis_timestamp")
        return parsed.astimezone(UTC)
    except (ValueError, OverflowError):
        raise PlannerError("invalid_hypothesis_timestamp") from None


def checked_window(h: Hypothesis, grant: Authorization, now: datetime) -> AuthorizedWindow:
    if now.utcoffset() is None:
        raise PlannerError("timezone_required")
    asset, boot = resolve(grant.authority, "asset"), resolve(grant.authority, "boot")
    if asset is None:
        raise PlannerError("identity_unresolved")
    entity = digest([1, asset.tenant, asset.key, boot.key if boot else None])
    if (
        not grant.active
        or h.tenant != asset.tenant
        or h.entity_id != entity
        or h.identifier != grant.hypothesis_id
        or h.profile is not grant.profile
        or not grant.valid_from <= now < grant.expires
    ):
        raise PlannerError("authorization_scope")
    if (
        h.schema_version != 1
        or h.template_version != 1
        or not _HYPOTHESIS.fullmatch(h.identifier)
        or type(h.revision) is not int
        or not 1 <= h.revision <= 2**31 - 1
        or not isinstance(h.state, State)
    ):
        raise PlannerError("unsupported_hypothesis_version")
    if h.state in _TERMINAL:
        raise PlannerError("hypothesis_inactive")
    start, end, expires = timestamp(h.start), timestamp(h.end), timestamp(h.expires)
    if expires <= now:
        raise PlannerError("hypothesis_expired")
    if timestamp(h.evaluated) > now or timestamp(h.created) > timestamp(h.evaluated):
        raise PlannerError("hypothesis_time_invalid")
    if not grant.since <= start < end <= grant.until or end - start > timedelta(days=31):
        raise PlannerError("authorization_window")
    return AuthorizedWindow(entity, start, end, min(expires, grant.expires))


def context_query(kind: Kind, bounds: AuthorizedWindow) -> Query:
    scope = EntitySelector(kind="asset")
    if kind == "dns_activity":
        return Query(
            operation="entity",
            entity=scope,
            family="windows.sysmon",
            since=bounds.since,
            until=bounds.until,
            where=Predicate(op="eq", field="code", value=22),
        )
    if kind in (
        "process_execution",
        "network_activity",
        "authentication",
        "process_access",
        "file_creation",
        "audit_log_clearing",
    ):
        return event_history(kind, bounds.since, bounds.until, scope)
    raise PlannerError("unsupported_requirement")


def intake(
    h: Hypothesis,
    grant: Authorization,
    bounds: AuthorizedWindow,
) -> tuple[dict[Kind, Requirement], tuple[str, ...], int]:
    if (
        len(h.requirements) > MAX_OBJECTIVES
        or len(h.support) > _MAX_REFERENCES
        or len(h.findings) > _MAX_REFERENCES
        or len(h.limitations) > _MAX_LIMITATIONS
        or len(h.related_entities) > 16  # noqa: PLR2004
        or any(not _ENTITY_DIGEST.fullmatch(item) for item in h.related_entities)
        or any(not _EVIDENCE.fullmatch(item) for item in h.support)
        or any(not _CODE.fullmatch(item) for item in h.findings)
    ):
        raise PlannerError("hypothesis_input_capacity")
    allowed = set(grant.requirements)
    if h.profile not in _FLEXIBLE and allowed.difference(
        CONTENT[h.profile].requirements, _SPECIAL, _ANCHORED
    ):
        raise PlannerError("profile_requirement_scope")
    objectives: dict[Kind, Requirement] = {}
    redundant = 0
    for item in h.requirements:
        kind = cast("Kind", item.kind)
        if kind not in _KINDS or kind not in allowed or kind in _ANCHORED:
            raise PlannerError("unauthorized_requirement")
        if (
            not isinstance(item.availability, Availability)
            or len(item.evidence_ids) > 16  # noqa: PLR2004
            or any(not _EVIDENCE.fullmatch(ref) for ref in item.evidence_ids)
        ):
            raise PlannerError("invalid_requirement")
        if item.query is not None and item.query != context_query(kind, bounds):
            raise PlannerError("unapproved_query_shape")
        if kind in objectives:
            if objectives[kind] != item:
                raise PlannerError("conflicting_requirement")
            redundant += 1
        else:
            objectives[kind] = item
    _validate_anchors(h, grant, bounds, allowed)
    limits = tuple(sorted(set(h.limitations).intersection(_KNOWN_LIMITS)))
    return objectives, limits, redundant


def _validate_anchors(
    h: Hypothesis, grant: Authorization, bounds: AuthorizedWindow, allowed: set[Kind]
) -> None:
    if not allowed:
        raise PlannerError("no_authorized_objectives")
    for goal, anchor in (
        ("intelligence_freshness", grant.intelligence_anchor),
        ("retained_evidence_freshness", grant.evidence_anchor),
    ):
        if (goal in allowed) != (anchor is not None):
            raise PlannerError("unbound_anchor_objective")
        if anchor is not None and (
            anchor not in h.support
            or any(
                item.id == anchor and not bounds.since <= item.observed < bounds.until
                for item in grant.retained
            )
        ):
            raise PlannerError("unauthorized_evidence_anchor")
    if grant.intelligence_anchor is not None and grant.profile is not Profile.INTELLIGENCE:
        raise PlannerError("unauthorized_intelligence_anchor")


def objective(
    kind: Kind,
    requirement: Requirement | None,
    grant: Authorization,
    bounds: AuthorizedWindow,
    spool: SourceView | None = None,
) -> Objective:
    if requirement is not None:
        if requirement.availability is Availability.AVAILABLE:
            verified = tuple(
                sorted(
                    {
                        item.id
                        for item in grant.retained
                        if item.kind == kind
                        and item.id in requirement.evidence_ids
                        and bounds.since <= item.observed < bounds.until
                    }
                )
            )
            if verified and spool is not None:
                trusted = {
                    item.id
                    for item in grant.retained
                    if (spool.retained_since is None or item.observed >= spool.retained_since)
                    and (spool.retained_until is None or item.observed < spool.retained_until)
                }
                verified = tuple(ref for ref in verified if ref in trusted)
                if not verified:
                    return Objective(
                        kind=kind, coverage=Coverage.RETENTION, reason="declared_retention_gap"
                    )
            if verified:
                return Objective(
                    kind=kind,
                    coverage=Coverage.AVAILABLE,
                    evidence=verified,
                    reason="qualified_retained_binding",
                )
        coverage = {
            Availability.RESTRICTED: Coverage.PRIVACY,
            Availability.EXPIRED: Coverage.EXPIRED,
            Availability.UNSUPPORTED: Coverage.UNSUPPORTED,
            Availability.AMBIGUOUS: Coverage.IDENTITY,
            Availability.INCOMPLETE: Coverage.INCOMPLETE,
        }.get(requirement.availability)
        if coverage is not None:
            return Objective(kind=kind, coverage=coverage, reason=coverage.value)
    if kind in _SPECIAL:
        return Objective(kind=kind, coverage=Coverage.UNSUPPORTED, reason="no_supported_query")
    return Objective(kind=kind, coverage=Coverage.MISSING, reason="qualified_observation_needed")


def capabilities_index(
    entries: tuple[Capability, ...],
    views: tuple[SourceView, ...],
) -> tuple[dict[str, frozenset[str] | None], dict[str, SourceView]]:
    if len(entries) > 16 or len(views) > 3:  # noqa: PLR2004
        raise PlannerError("source_metadata_capacity")
    index: dict[str, frozenset[str] | None] = {}
    for item in entries:
        if item.source not in _SOURCES:
            continue
        if item.source in index or len(item.operations) > 16:  # noqa: PLR2004
            raise PlannerError("invalid_source_capability")
        index[item.source] = (
            frozenset(item.operations).intersection(_OPERATIONS) if item.available else None
        )
    revisions: dict[str, SourceView] = {item.source: item for item in views}
    if len(revisions) != len(views):
        raise PlannerError("duplicate_source_view")
    return index, revisions


def source_gap(  # noqa: PLR0917
    required: tuple[SourceName, ...],
    operations: dict[str, frozenset[str] | None],
    revisions: dict[str, SourceView],
    bounds: AuthorizedWindow,
    now: datetime,
    policy: Policy,
) -> tuple[Coverage, str] | None:
    required_op = {"spool": "evidence", "graph": "entity", "intelligence": "intelligence"}
    for name in required:
        advertised = operations.get(name)
        if advertised is None:
            return Coverage.SOURCE, "required_source_unavailable"
        if required_op[name] not in advertised:
            return Coverage.UNSUPPORTED, "query_capability_unsupported"
        view = revisions.get(name)
        if view is None:
            if name == "intelligence":
                return Coverage.SOURCE, "intelligence_snapshot_required"
            continue
        if (view.retained_since is not None and view.retained_since > bounds.since) or (
            view.retained_until is not None and view.retained_until < bounds.until
        ):
            return Coverage.RETENTION, "declared_retention_gap"
        if name == "intelligence" and (
            view.revision is None
            or view.evaluated is None
            or view.evaluated > now
            or now - view.evaluated >= timedelta(seconds=policy.intelligence_age_seconds)
        ):
            return Coverage.SOURCE, "intelligence_snapshot_stale"
    return None


def opposing_context(
    h: Hypothesis,
    grant: Authorization,
    bounds: AuthorizedWindow,
) -> tuple[tuple[str, ...], bool]:
    if len(h.contradictions) > 16:  # noqa: PLR2004
        raise PlannerError("contradiction_capacity")
    declared: set[str] = set()
    for item in h.contradictions:
        if len(item.evidence_ids) > 16:  # noqa: PLR2004
            raise PlannerError("contradiction_capacity")
        declared.update(item.evidence_ids)
    trusted = {item.id for item in grant.retained if bounds.since <= item.observed < bounds.until}
    accepted = tuple(sorted(declared & trusted))
    if len(accepted) > 16:  # noqa: PLR2004
        raise PlannerError("contradiction_capacity")
    return accepted, bool(declared - trusted)
