"""Plan-compatible evidence requirements and deterministic priority."""

from datetime import datetime
from typing import Literal

from humohunt.data.model import NormalizedEvent
from humohunt.hunting.model import Budget, Capability, EntitySelector, Predicate, Query, QueryError
from humohunt.hunting.planner import plan
from humohunt.hunting.templates import EventTemplate, event_history
from humohunt.hypothesis.grounding import Signal
from humohunt.hypothesis.model import Availability, Policy, Profile, Requirement, State
from humohunt.hypothesis.templates import CONTENT, Template

_FAMILIES = {
    "dns_activity": (("windows.sysmon", 22),),
    "process_execution": (("windows.sysmon", 1), ("windows.security", 4688)),
    "network_activity": (("windows.sysmon", 3),),
    "authentication": (("windows.security", 4624), ("windows.security", 4625)),
    "process_access": (("windows.sysmon", 10),),
    "audit_log_clearing": (("windows.security", 1102),),
    "file_creation": (("windows.sysmon", 11),),
}
RequirementName = EventTemplate | Literal["dns_activity"]
_FEATURE_REQUIREMENTS: dict[str, RequirementName] = {
    "dns": "dns_activity",
    "execution": "process_execution",
    "interpreter": "process_execution",
    "process_access": "process_access",
    "network": "network_activity",
    "file_create": "file_creation",
    "auth_failure": "authentication",
}
_SEQUENCE_REQUIREMENTS: dict[str, tuple[EventTemplate, ...]] = {
    "interpreter-then-network": ("process_execution", "network_activity"),
    "execution-then-file": ("process_execution", "file_creation"),
    "failed-then-successful-logon": ("authentication",),
    "execution-then-broad-access": ("process_execution", "process_access"),
    "script-host-then-log-clear": ("process_execution", "audit_log_clearing"),
    "network-finding-then-burst": ("network_activity",),
}


def names(signal: Signal, observations: tuple[NormalizedEvent, ...]) -> tuple[RequirementName, ...]:
    profile = signal.profile
    if profile is Profile.SEQUENCE:
        return _SEQUENCE_REQUIREMENTS.get(signal.discriminator, CONTENT[profile].requirements)
    if profile in (Profile.BEHAVIOR, Profile.BASELINE):
        required = _FEATURE_REQUIREMENTS.get(signal.discriminator)
        return (required,) if required else ()
    if profile is Profile.INTELLIGENCE and observations:
        families = {(item.source_type, item.event_code) for item in observations}
        lookup: tuple[RequirementName, ...] = (
            "process_execution",
            "authentication",
            "network_activity",
            "dns_activity",
        )
        return tuple(name for name in lookup if families.intersection(_FAMILIES[name]))
    return CONTENT[profile].requirements


def build(  # noqa: PLR0917
    required: tuple[RequirementName, ...],
    families: dict[tuple[str, int], str],
    tenant: str,
    start: datetime,
    end: datetime,
    capabilities: tuple[Capability, ...],
    limitations: set[str],
) -> tuple[Requirement, ...]:
    available = {
        capability.source: capability.available and "entity" in capability.operations
        for capability in capabilities
        if capability.source == "graph"
    }
    spool = any(
        item.source == "spool" and item.available and "evidence" in item.operations
        for item in capabilities
    )
    result = []
    for name in required:
        refs = sorted(families[family] for family in _FAMILIES[name] if family in families)
        if refs:
            result.append(Requirement(name, Availability.AVAILABLE, evidence_ids=(refs[0],)))
            continue
        if not spool or not available.get("graph"):
            result.append(Requirement(name, Availability.UNAVAILABLE))
            continue
        scope = EntitySelector(kind="asset")
        query = (
            Query(
                operation="entity",
                entity=scope,
                family="windows.sysmon",
                since=start,
                until=end,
                where=Predicate(op="eq", field="code", value=22),
            )
            if name == "dns_activity"
            else event_history(name, start, end, scope)
        )
        try:
            plan(query, tenant, Budget())
        except QueryError:
            result.append(Requirement(name, Availability.UNSUPPORTED))
            continue
        status = (
            Availability.INCOMPLETE
            if "query_coverage_incomplete" in limitations
            else Availability.MISSING
        )
        result.append(Requirement(name, status, query))
    optional = {
        "privacy_restricted_context": ("qualified_field_context", Availability.RESTRICTED),
        "evidence_temporally_unavailable": ("timely_evidence", Availability.EXPIRED),
        "unqualified_observation": ("qualified_observation", Availability.UNSUPPORTED),
    }
    for reason, (kind, status) in optional.items():
        if reason in limitations:
            result.append(Requirement(kind, status))
    return tuple(sorted(result, key=lambda item: item.kind))


def lifecycle(requirements: tuple[Requirement, ...]) -> State:
    if any(item.availability is Availability.UNAVAILABLE for item in requirements):
        return State.DEFERRED
    if any(item.availability is not Availability.AVAILABLE for item in requirements):
        return State.PENDING_EVIDENCE
    return State.READY_FOR_PLANNING if requirements else State.PENDING_EVIDENCE


def priority(  # noqa: PLR0917
    policy: Policy,
    template: Template,
    references: int,
    contradictory: bool,
    requirements: tuple[Requirement, ...],
    reviewed: bool,
) -> tuple[int, tuple[str, ...]]:
    score = template.impact
    rationale = ["template_impact"]
    if references > 1:
        score += policy.diversity_bonus
        rationale.append("distinct_evidence_references")
    if reviewed:
        score += 1
        rationale.append("reviewed_intelligence")
    if any(item.availability is not Availability.AVAILABLE for item in requirements):
        score -= 1
        rationale.append("additional_investigation_work")
    if contradictory:
        score -= policy.contradiction_penalty
        rationale.append("contradictory_local_context")
    return max(0, score), tuple(rationale)
