"""Event-time sequence evaluation with bounded greedy partial state."""

import hashlib
import heapq
import json
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import cast

from pydantic import BaseModel, ConfigDict, Field

from humohunt.behavior.features import FeatureKind
from humohunt.context.entities import Authority, resolve
from humohunt.correlation.context import LABEL, Analytics, interpreter, join_key, references
from humohunt.correlation.rules import Rule, RuleSet, Stage, compile_rules
from humohunt.data.model import MappingStatus, NormalizedEvent, TimeBasis
from humohunt.detection.rules import Family

SCHEMA_VERSION = 1
_EMPTY_ANALYTICS = Analytics()
_US = 1_000_000
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
SequenceKey = tuple[str, str, str]
ReplayKey = tuple[str, str, str, str]


class Config(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    version: int = Field(default=1, ge=1, le=2**31 - 1)
    lateness_ms: int = Field(default=250, ge=0, le=30000)
    max_sequences: int = Field(default=256, ge=1, le=4096)
    max_per_rule: int = Field(default=128, ge=1, le=4096)
    max_scopes: int = Field(default=128, ge=1, le=4096)
    max_reorder: int = Field(default=256, ge=1, le=1024)
    max_seen: int = Field(default=8192, ge=1, le=65536)


class Disposition(StrEnum):
    BUFFERED = "buffered"
    IRRELEVANT = "irrelevant"
    UNKNOWN = "unknown"
    LATE = "late"
    DUPLICATE = "duplicate"
    DEGRADED = "degraded"
    CLOSED = "closed"


@dataclass(frozen=True)
class StageEvidence:
    stage: int
    evidence_id: str
    event_time: datetime
    reception_time: datetime
    time_basis: TimeBasis
    analytical_ids: tuple[str, ...]


@dataclass(frozen=True)
class Finding:
    schema_version: int
    finding_id: str
    rule_id: str
    rule_version: int
    configuration_version: int
    tenant: str
    entity_scope: str
    join: str
    window_seconds: int
    sequence: tuple[StageEvidence, ...]
    severity: str
    rationale: str
    limitations: tuple[str, ...]


@dataclass(frozen=True)
class Batch:
    disposition: Disposition
    findings: tuple[Finding, ...] = ()
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Signal:
    replay_key: ReplayKey
    tick: int
    family: Family
    basis: TimeBasis
    time: datetime
    reception: datetime
    candidates: tuple[tuple[Rule, str], ...]
    interpreter: bool | None
    detection: tuple[str, str] | None
    behavior: tuple[FeatureKind, str] | None
    limitations: tuple[str, ...]


@dataclass
class _Partial:
    start: int
    last: int
    deadline: int
    stage: int = 0
    count: int = 0
    evidence: list[StageEvidence] = field(default_factory=list)
    limits: set[str] = field(default_factory=set)


def _ticks(stamp: datetime) -> int:
    delta = stamp - _EPOCH
    return (delta.days * 86400 + delta.seconds) * _US + delta.microseconds


def _qualifier(stage: Stage, signal: _Signal) -> tuple[str, ...] | None:
    if stage.family != signal.family or (stage.interpreter and signal.interpreter is not True):
        return None
    ids = []
    if stage.detection is not None:
        if signal.detection is None or signal.detection[0] != stage.detection:
            return None
        ids.append(signal.detection[1])
    if stage.behavior is not None:
        if signal.behavior is None or signal.behavior[0] != stage.behavior:
            return None
        ids.append(signal.behavior[1])
    return tuple(ids)


class Correlator:
    """A single-owner, ephemeral sequence engine. finish seals the replay."""

    def __init__(self, rules: RuleSet, config: Config | None = None) -> None:
        self.config = config or Config()
        self._index = compile_rules(rules)
        self._digest = hashlib.sha256(self.config.model_dump_json().encode()).hexdigest()
        self.reset()

    def reset(self) -> None:
        self._closed = False
        self._highest: int | None = None
        self._pending: list[tuple[int, ReplayKey, _Signal]] = []
        self._queued: set[ReplayKey] = set()
        self._seen: OrderedDict[ReplayKey, int] = OrderedDict()
        self._partials: dict[SequenceKey, _Partial] = {}
        self._deadlines: list[tuple[int, SequenceKey]] = []
        self._scopes: Counter[tuple[str, str]] = Counter()
        self._rules: Counter[str] = Counter()
        self._counts: Counter[str] = Counter()

    def diagnostics(self) -> dict[str, int]:
        return {
            **self._counts,
            "partial_matches": len(self._partials),
            "active_scopes": len(self._scopes),
            "reorder_depth": len(self._pending),
            "duplicate_keys": len(self._seen),
        }

    def _report(self, state: Disposition, findings: list[Finding], *limits: str) -> Batch:
        self._counts[state.value] += 1
        return Batch(state, tuple(findings), tuple(sorted(set(limits))))

    def push(  # noqa: PLR0911, PLR0912 - finite admission outcomes
        self,
        event: NormalizedEvent,
        authority: Authority,
        analytics: Analytics = _EMPTY_ANALYTICS,
    ) -> Batch:
        self._counts["received"] += 1
        if self._closed:
            return self._report(Disposition.CLOSED, [])
        family = cast("Family", (event.source_type, event.event_code))
        rules = self._index.get(family, ())
        if not rules:
            return self._report(Disposition.IRRELEVANT, [])
        asset = resolve(authority, "asset")
        if (
            asset is None
            or event.tenant_id != authority.tenant
            or not LABEL.fullmatch(event.event_id)
        ):
            return self._report(Disposition.UNKNOWN, [], "unqualified_authority")
        quality = event.quality
        if (
            quality is None
            or not quality.schema_validated
            or quality.mapping_version != 3  # noqa: PLR2004
            or "unsupported_source_version" in quality.flags
            or event.mapping is not MappingStatus.MAPPED
            or event.ocsf is None
        ):
            return self._report(Disposition.UNKNOWN, [], "unqualified_projection")
        if (
            quality.clock_uncertain
            or quality.time_fallback
            or event.time_basis not in (TimeBasis.HOST_UTC, TimeBasis.RECORD_UTC)
            or event.time_basis not in (TimeBasis.HOST_UTC, TimeBasis.RECORD_UTC)
            or event.event_time.utcoffset() is None
            or event.ingest_time.utcoffset() is None
            or event.event_time > event.ingest_time
        ):
            return self._report(Disposition.UNKNOWN, [], "unreliable_event_time")
        tick = _ticks(event.event_time)
        replay_key = (authority.tenant, asset.key[0], authority.boot or "", event.event_id)
        if replay_key in self._queued or replay_key in self._seen:
            return self._report(Disposition.DUPLICATE, [])
        lateness = self.config.lateness_ms * 1000
        if self._highest is not None and tick < self._highest - lateness:
            return self._report(Disposition.LATE, [])
        joins = {join: join_key(event, authority, join) for join in {rule.join for rule in rules}}
        candidates = tuple((rule, key) for rule in rules if (key := joins[rule.join]) is not None)
        if not candidates:
            return self._report(Disposition.UNKNOWN, [], "missing_qualified_join")
        limits = []
        if len(candidates) != len(rules):
            limits.append("some_joins_unavailable")
        if {"source_version_unknown", "source_version_unverified"}.intersection(quality.flags):
            limits.append("source_version_unverified")
        is_interpreter = interpreter(event, family)
        if is_interpreter is None and any(
            stage.interpreter and stage.family == family
            for rule, _ in candidates
            for stage in rule.stages
        ):
            limits.append("interpreter_unavailable")
        detector, behavior = references(event, authority, analytics)
        if (analytics.detection is not None and detector is None) or (
            analytics.behavior is not None and behavior is None
        ):
            limits.append("analytical_reference_mismatch")
        signal = _Signal(
            replay_key,
            tick,
            family,
            event.time_basis,
            event.event_time,
            event.ingest_time,
            candidates,
            is_interpreter,
            detector,
            behavior,
            tuple(limits),
        )
        self._highest = tick if self._highest is None else max(self._highest, tick)
        boundary = self._highest - lateness
        saturated_before = self._counts["partial_saturated"]
        ties_before = self._counts["equal_time_blocked"]
        findings = self._drain(boundary)
        if self._counts["equal_time_blocked"] > ties_before:
            limits.append("drained_equal_time_ambiguity")
        if self._counts["partial_saturated"] > saturated_before:
            limits.append("drained_partial_capacity")
        if (
            len(self._pending) >= self.config.max_reorder
            or len(self._seen) + len(self._pending) >= self.config.max_seen
        ):
            return self._report(Disposition.DEGRADED, findings, "ingress_capacity")
        heapq.heappush(self._pending, (tick, replay_key, signal))
        self._queued.add(replay_key)
        return self._report(Disposition.BUFFERED, findings, *limits)

    def _remove(self, key: SequenceKey) -> None:
        del self._partials[key]
        scope = key[1:]
        self._scopes[scope] -= 1
        self._rules[key[0]] -= 1
        if self._scopes[scope] == 0:
            del self._scopes[scope]
        if self._rules[key[0]] == 0:
            del self._rules[key[0]]

    def _expire(self, tick: int) -> None:
        while self._deadlines and self._deadlines[0][0] < tick:
            deadline, key = heapq.heappop(self._deadlines)
            partial = self._partials.get(key)
            if partial is not None and partial.deadline == deadline:
                self._remove(key)
                self._counts["expired"] += 1
        while self._seen and next(iter(self._seen.values())) < tick - max(
            _US, self.config.lateness_ms * 1000
        ):
            self._seen.popitem(last=False)

    def _drain(self, boundary: int | None) -> list[Finding]:
        findings = []
        while self._pending and (boundary is None or self._pending[0][0] < boundary):
            _, replay_key, signal = heapq.heappop(self._pending)
            self._queued.remove(replay_key)
            self._expire(signal.tick)
            self._seen[replay_key] = signal.tick
            self._counts["processed"] += 1
            for rule, digest in signal.candidates:
                found = self._advance(rule, digest, signal)
                if found is not None:
                    findings.append(found)
        if boundary is not None:
            self._expire(boundary)
        return findings

    def _advance(self, rule: Rule, digest: str, signal: _Signal) -> Finding | None:
        key = (rule.id, signal.replay_key[0], digest)
        state = self._partials.get(key)
        initial = state is None
        stage = 0 if state is None else state.stage
        analytical = _qualifier(rule.stages[stage], signal)
        if analytical is not None and state is not None and signal.tick == state.last:
            self._counts["equal_time_blocked"] += 1
        if analytical is None or (state is not None and signal.tick <= state.last):
            if state is not None and _qualifier(rule.stages[0], signal) is not None:
                self._counts["overlap_suppressed"] += 1
            return None
        if state is None:
            if (
                len(self._partials) >= self.config.max_sequences
                or self._rules[rule.id] >= self.config.max_per_rule
                or (key[1:] not in self._scopes and len(self._scopes) >= self.config.max_scopes)
            ):
                self._counts["partial_saturated"] += 1
                return None
            state = _Partial(signal.tick, signal.tick, signal.tick)
            self._partials[key] = state
            self._scopes[key[1:]] += 1
            self._rules[rule.id] += 1
        if not initial and stage > 0 and _qualifier(rule.stages[0], signal) is not None:
            self._counts["overlap_suppressed"] += 1
        state.evidence.append(
            StageEvidence(
                stage,
                signal.replay_key[-1],
                signal.time,
                signal.reception,
                signal.basis,
                analytical,
            )
        )
        state.limits.update(signal.limitations)
        state.last = signal.tick
        state.count += 1
        if state.count == rule.stages[stage].count:
            state.stage += 1
            state.count = 0
        if state.stage == len(rule.stages):
            self._remove(key)
            self._counts["findings"] += 1
            return self._finding(rule, key, state)
        state.deadline = min(
            state.start + rule.window_seconds * _US, signal.tick + rule.gap_seconds * _US
        )
        heapq.heappush(self._deadlines, (state.deadline, key))
        if len(self._deadlines) > 2 * self.config.max_sequences:
            self._deadlines = [
                (part.deadline, part_key) for part_key, part in self._partials.items()
            ]
            heapq.heapify(self._deadlines)
        return None

    def _finding(self, rule: Rule, key: SequenceKey, state: _Partial) -> Finding:
        identity = json.dumps(
            [
                SCHEMA_VERSION,
                self._digest,
                key,
                rule.version,
                [item.evidence_id for item in state.evidence],
            ]
        )
        return Finding(
            SCHEMA_VERSION,
            "correlation_" + hashlib.sha256(identity.encode()).hexdigest(),
            rule.id,
            rule.version,
            self.config.version,
            key[1],
            key[2],
            rule.join,
            rule.window_seconds,
            tuple(state.evidence),
            rule.severity,
            rule.rationale,
            tuple(sorted(state.limits | {"greedy_positive_sequence", "temporal_association_only"})),
        )

    def finish(self) -> Batch:
        if self._closed:
            return Batch(Disposition.CLOSED)
        saturated_before = self._counts["partial_saturated"]
        ties_before = self._counts["equal_time_blocked"]
        findings = self._drain(None)
        self._counts["incomplete_at_finish"] += len(self._partials)
        self._partials.clear()
        self._deadlines.clear()
        self._scopes.clear()
        self._rules.clear()
        self._seen.clear()
        self._closed = True
        limits = ["incomplete_sequences_are_not_negative_evidence"]
        if self._counts["partial_saturated"] > saturated_before:
            limits.append("drained_partial_capacity")
        if self._counts["equal_time_blocked"] > ties_before:
            limits.append("drained_equal_time_ambiguity")
        return Batch(Disposition.CLOSED, tuple(findings), tuple(limits))
