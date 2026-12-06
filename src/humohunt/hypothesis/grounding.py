"""Conservative adapters for existing evidence and analytical contracts."""

import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from humohunt.behavior.engine import ANALYZER, ANALYZER_VERSION, Analyzer, Scope
from humohunt.behavior.engine import Finding as Behavior
from humohunt.behavior.features import extract
from humohunt.context.contract import Assessment, AssessmentKind, Lifecycle
from humohunt.context.entities import Authority
from humohunt.correlation.context import Analytics, references
from humohunt.correlation.engine import Correlator
from humohunt.correlation.engine import Finding as Correlation
from humohunt.correlation.rules import load_rules as sequence_rules
from humohunt.data.model import (
    FieldAvailability,
    MappingStatus,
    NormalizedEvent,
    TimeBasis,
    make_event_id,
)
from humohunt.detection.engine import Detector
from humohunt.detection.engine import Finding as Detection
from humohunt.detection.rules import load_rules
from humohunt.hunting.model import Result as QueryResult
from humohunt.hypothesis.model import HypothesisError, Policy, Profile
from humohunt.intelligence.match import match
from humohunt.intelligence.model import Enrichment, IntelError, Snapshot, State
from humohunt.intelligence.store import Store

_ROOT = Path(__file__).resolve().parents[1]
_MAPPING_VERSION = 3
_MIN_DISTINCT = 2
_MAX_STAGES = 16
_MAX_STAGE_REFERENCES = 2
_SCOPE_COMPONENTS = 3
_MAX_WINDOW_REFERENCES = 32
_MAX_WINDOW_SECONDS = 3600
_MIN_REVIEWED_WINDOWS = 3
_PERIOD_ENDPOINTS = 2
_SHA = re.compile(r"[0-9a-f]{64}")
_RESTRICTED = {FieldAvailability.REDACTED, FieldAvailability.REMOVED}
_FAMILIES = {
    "windows.sysmon": frozenset((1, 3, 5, 10, 11, 22)),
    "windows.security": frozenset((4624, 4625, 4688, 4689, 1102)),
}
_RULE_PROFILES = {
    "script-host-process": Profile.INTERPRETER,
    "powershell-encoded-argument": Profile.INTERPRETER,
    "broad-process-access": Profile.ACCESS,
    "smb-destination-port": Profile.NETWORK,
    "script-file-created": Profile.FILE,
    "security-log-cleared": Profile.AUDIT,
    "failed-logon": Profile.AUTH,
}


@dataclass(frozen=True)
class BaselineContext:
    """Caller-bound, local reviewed assessment and its just-observed evidence."""

    assessment: Assessment
    authority: Authority
    evidence_ids: tuple[str, ...]


@dataclass(frozen=True)
class IntelContext:
    store: Store
    snapshot: Snapshot
    enrichments: tuple[Enrichment, ...]


@dataclass(frozen=True)
class Inputs:
    evidence: tuple[NormalizedEvent, ...] = ()
    detection: tuple[Detection, ...] = ()
    behavior: tuple[Behavior, ...] = ()
    correlation: tuple[Correlation, ...] = ()
    baseline: BaselineContext | None = None
    intelligence: IntelContext | None = None
    query_result: QueryResult | None = None


@dataclass
class Signal:
    profile: Profile
    support: set[str] = field(default_factory=set)
    findings: set[str] = field(default_factory=set)
    discriminator: str = ""
    reviewed_intelligence: bool = False
    attack: set[str] = field(default_factory=set)
    related_entity: str = ""


def _qualified(event: NormalizedEvent) -> bool:
    quality = event.quality
    return (
        event.event_code in _FAMILIES.get(event.source_type, ())
        and event.mapping is MappingStatus.MAPPED
        and event.ocsf is not None
        and quality is not None
        and quality.schema_validated
        and quality.mapping_version == _MAPPING_VERSION
        and "unsupported_source_version" not in quality.flags
        and not quality.clock_uncertain
        and not quality.time_fallback
        and event.time_basis in (TimeBasis.HOST_UTC, TimeBasis.RECORD_UTC)
        and event.event_time.utcoffset() is not None
    )


def _restricted(event: NormalizedEvent) -> bool:
    quality = event.quality
    return quality is not None and (
        any(item in _RESTRICTED for item in quality.field_availability.values())
        or any(action in ("redacted", "removed") for action in quality.field_actions.values())
    )


class Grounder:
    """Validate bounded retained evidence and recheck supported analytical references."""

    def __init__(self) -> None:
        self.detector = Detector(load_rules(_ROOT / "detection" / "starter-v1.json"))
        self.rules = sequence_rules(_ROOT / "correlation" / "starter-v1.json")

    def collect(  # noqa: PLR0912
        self,
        inputs: Inputs,
        authority: Authority,
        now: datetime,
        policy: Policy,
    ) -> tuple[dict[str, NormalizedEvent], tuple[Signal, ...], tuple[str, ...], set[str]]:
        events: dict[str, NormalizedEvent] = {}
        observed: dict[str, NormalizedEvent] = {}
        limits: set[str] = set()
        intel_count = len(inputs.intelligence.enrichments) if inputs.intelligence is not None else 0
        total = len(inputs.detection) + len(inputs.behavior) + len(inputs.correlation) + intel_count
        if len(inputs.evidence) > policy.max_input_events or total > policy.max_input_findings:
            raise HypothesisError("input_capacity")
        oldest = now - timedelta(seconds=policy.max_age_seconds)
        signals: list[Signal] = []
        for event in inputs.evidence:
            if event.tenant_id != authority.tenant:
                raise HypothesisError("tenant_mismatch")
            if not _SHA.fullmatch(event.raw_sha256) or event.event_id != make_event_id(
                event.tenant_id, event.source_type, event.raw_sha256
            ):
                raise HypothesisError("invalid_evidence_reference")
            previous = observed.get(event.event_id)
            if previous is not None:
                if event != previous:
                    raise HypothesisError("conflicting_evidence")
                continue
            observed[event.event_id] = event
            if not _qualified(event):
                limits.add("unqualified_observation")
                continue
            if not oldest <= event.event_time <= now:
                limits.add("evidence_temporally_unavailable")
                continue
            if _restricted(event):
                limits.add("privacy_restricted_context")
            events[event.event_id] = event
            if (event.source_type, event.event_code) == ("windows.security", 1102):
                signals.append(Signal(Profile.AUDIT, {event.event_id}))
        detections = self._detections(inputs.detection, authority, events, signals, limits)
        behaviors = _behaviors(inputs.behavior, authority, events, detections, signals, limits)
        self._sequences(
            inputs.correlation, authority, events, detections, behaviors, signals, limits
        )
        contradictions = _baseline(inputs.baseline, authority, events, signals, limits)
        _intelligence(inputs.intelligence, authority, events, now, signals, limits)
        if inputs.query_result is not None:
            result = inputs.query_result
            if result.tenant != authority.tenant:
                raise HypothesisError("tenant_mismatch")
            if result.schema_version != 1 or result.plan_version != 1:
                limits.add("unsupported_query_snapshot")
            elif result.completion.value != "complete_for_declared_scope":
                limits.add("query_coverage_incomplete")
        return events, tuple(signals), contradictions, limits

    def _detections(
        self,
        source: tuple[Detection, ...],
        authority: Authority,
        events: dict[str, NormalizedEvent],
        signals: list[Signal],
        limits: set[str],
    ) -> dict[str, Detection]:
        accepted: dict[str, Detection] = {}
        for item in source:
            if item.tenant_id != authority.tenant:
                raise HypothesisError("tenant_mismatch")
            event = events.get(item.evidence_id)
            profile = _RULE_PROFILES.get(item.rule_id)
            if (
                profile is None
                or event is None
                or item.schema_version != 1
                or item.rule_version != 1
            ):
                limits.add("detection_unverified")
                continue
            candidates = self.detector.evaluate(event)
            if not any(result.finding == item for result in candidates):
                limits.add("detection_unverified")
                continue
            if item.finding_id not in accepted:
                attack = (
                    {"T1070.001"}
                    if item.rule_id == "security-log-cleared" and "T1070.001" in item.attack
                    else set()
                )
                signals.append(Signal(profile, {event.event_id}, {item.finding_id}, attack=attack))
                accepted[item.finding_id] = item
        return accepted

    def _sequences(  # noqa: PLR0917
        self,
        source: tuple[Correlation, ...],
        authority: Authority,
        events: dict[str, NormalizedEvent],
        detections: dict[str, Detection],
        behaviors: dict[str, Behavior],
        signals: list[Signal],
        limits: set[str],
    ) -> None:
        for item in source:
            if item.tenant != authority.tenant:
                raise HypothesisError("tenant_mismatch")
            if (
                item.schema_version != 1
                or item.rule_version != 1
                or item.configuration_version != 1
                or not _MIN_DISTINCT <= len(item.sequence) <= _MAX_STAGES
            ):
                limits.add("sequence_unverified")
                continue
            proof: list[Correlation] = []
            replay = Correlator(self.rules)
            for stage in item.sequence:
                event = events.get(stage.evidence_id)
                if event is None or len(stage.analytical_ids) > _MAX_STAGE_REFERENCES:
                    break
                detection = next(
                    (detections[x] for x in stage.analytical_ids if x in detections), None
                )
                behavior = next(
                    (behaviors[x] for x in stage.analytical_ids if x in behaviors), None
                )
                proof.extend(replay.push(event, authority, Analytics(detection, behavior)).findings)
            else:
                proof.extend(replay.finish().findings)
                if item in proof:
                    signals.append(
                        Signal(
                            Profile.SEQUENCE,
                            {stage.evidence_id for stage in item.sequence},
                            {item.finding_id},
                            item.rule_id,
                            related_entity=item.entity_scope,
                        )
                    )
                    continue
            limits.add("sequence_unverified")


def _behaviors(  # noqa: PLR0917
    source: tuple[Behavior, ...],
    authority: Authority,
    events: dict[str, NormalizedEvent],
    detections: dict[str, Detection],
    signals: list[Signal],
    limits: set[str],
) -> dict[str, Behavior]:
    accepted = {}
    actual: dict[str, Behavior] = {}
    if source and authority.asset is not None and authority.boot is not None:
        analyzer = Analyzer()
        scope = Scope(authority.asset, authority.boot)
        for event in sorted(events.values(), key=lambda item: (item.event_time, item.event_id)):
            for feature in analyzer.ingest(event, scope).features:
                if feature.finding is not None:
                    actual[feature.finding.finding_id] = feature.finding
    for item in source:
        if len(item.scope) != _SCOPE_COMPONENTS or item.scope[0] != authority.tenant:
            raise HypothesisError("tenant_mismatch")
        if (
            actual.get(item.finding_id) != item
            or item.analyzer != ANALYZER
            or item.analyzer_version != ANALYZER_VERSION
            or item.schema_version != 1
            or item.configuration_version != 1
            or not _SHA.fullmatch(item.configuration_digest)
            or not _MIN_DISTINCT <= len(item.evidence_ids) <= _MAX_WINDOW_REFERENCES
            or not 0 < item.window_end - item.window_start <= _MAX_WINDOW_SECONDS
            or item.reference_windows < _MIN_REVIEWED_WINDOWS
            or item.scope != (authority.tenant, authority.asset, authority.boot)
            or authority.boot is None
            or any(key not in events for key in item.evidence_ids)
        ):
            limits.add("behavior_unverified")
            continue
        current = {
            key
            for key in item.evidence_ids
            if item.window_start <= events[key].event_time.timestamp() < item.window_end
            and any(feature.kind == item.feature for feature in extract(events[key]).features)
        }
        if len(current) < _MIN_DISTINCT or not any(
            references(
                events[key],
                authority,
                Analytics(behavior=item),
            )[1]
            is not None
            for key in current
        ):
            limits.add("behavior_unverified")
            continue
        accepted[item.finding_id] = item
        for detection in detections.values():
            if detection.evidence_id in current:
                signals.append(
                    Signal(
                        Profile.BEHAVIOR,
                        current,
                        {item.finding_id, detection.finding_id},
                        item.feature.value,
                    )
                )
    return accepted


def _baseline(
    context: BaselineContext | None,
    authority: Authority,
    events: dict[str, NormalizedEvent],
    signals: list[Signal],
    limits: set[str],
) -> tuple[str, ...]:
    if context is None:
        return ()
    if context.authority.tenant != authority.tenant:
        raise HypothesisError("tenant_mismatch")
    assessment = context.assessment
    if (
        context.authority != authority
        or assessment.schema_version != 1
        or assessment.lifecycle is not Lifecycle.ESTABLISHED
        or assessment.reference_windows < _MIN_REVIEWED_WINDOWS
        or assessment.reference_period is None
        or len(assessment.reference_period) != _PERIOD_ENDPOINTS
        or not 1 <= len(context.evidence_ids) <= _MAX_WINDOW_REFERENCES
        or any(key not in events for key in context.evidence_ids)
    ):
        limits.add("baseline_unverified")
        return ()
    first, last = assessment.reference_period
    ids = tuple(sorted(set(context.evidence_ids)))
    if first > last or any(
        events[key].event_time.timestamp() <= last
        or not any(feature.kind == assessment.feature for feature in extract(events[key]).features)
        for key in ids
    ):
        limits.add("baseline_unverified")
        return ()
    median, mad, delta = assessment.reference_median, assessment.reference_mad, assessment.deviation
    if (
        assessment.baseline_version < 1
        or assessment.count != len(ids)
        or median is None
        or mad is None
        or delta is None
        or not all(math.isfinite(value) for value in (median, mad, delta))
        or median < 0
        or mad < 0
        or delta != assessment.count - median
        or (assessment.kind is AssessmentKind.DEVIATION) != (abs(delta) >= max(3, 3 * mad))
    ):
        limits.add("baseline_unverified")
        return ()
    limits.add("caller_bound_baseline_context")
    if assessment.kind is AssessmentKind.DEVIATION:
        signals.append(Signal(Profile.BASELINE, set(ids), discriminator=assessment.feature.value))
    return ids if assessment.kind is AssessmentKind.EXPECTED else ()


def _intelligence(  # noqa: PLR0917
    context: IntelContext | None,
    authority: Authority,
    events: dict[str, NormalizedEvent],
    now: datetime,
    signals: list[Signal],
    limits: set[str],
) -> None:
    if context is None:
        return
    if context.store.tenant != authority.tenant:
        raise HypothesisError("tenant_mismatch")
    if context.snapshot.evaluation_time != now:
        limits.add("intelligence_stale_snapshot")
        return
    verified: dict[str, tuple[Enrichment, ...]] = {}
    for item in context.enrichments:
        if item.tenant != authority.tenant:
            raise HypothesisError("tenant_mismatch")
        event = events.get(item.evidence_id)
        if event is None or item.schema_version != 1:
            limits.add("intelligence_unverified")
            continue
        if item.evidence_id not in verified:
            try:
                verified[item.evidence_id] = match(
                    context.store, event, context.snapshot
                ).enrichments
            except IntelError:
                limits.add("intelligence_unavailable")
                return
        if (
            item not in verified[item.evidence_id]
            or item.attribution.state is not State.ACTIVE
            or item.conflict
            or item.attribution.historical
            or item.attribution.handling != "shareable"
            or item.attribution.assertion != "suspicious"
            or item.attribution.source.trust != "reviewed"
        ):
            limits.add("intelligence_unverified")
            continue
        signals.append(
            Signal(
                Profile.INTELLIGENCE,
                {event.event_id},
                {item.enrichment_id},
                discriminator=event.event_id + ":" + item.observation_field,
                reviewed_intelligence=True,
            )
        )
