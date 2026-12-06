"""Short, bounded windows over caller-scoped, already normalized evidence."""

import hashlib
import json
import re
from collections import Counter, OrderedDict, deque
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from statistics import median

from pydantic import BaseModel, ConfigDict, Field

from humohunt.behavior.features import Feature, FeatureKind, extract
from humohunt.data.model import NormalizedEvent, TimeBasis

SCHEMA_VERSION = 1
ANALYZER = "short-window-frequency"
ANALYZER_VERSION = 1
_LABEL = re.compile(r"[A-Za-z0-9_.:-]{1,96}")
_MAX_REFERENCES = 4
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


class Config(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")
    version: int = Field(default=1, ge=1, le=2**31 - 1)
    window_seconds: int = Field(default=10, ge=1, le=300)
    reference_windows: int = Field(default=5, ge=3, le=12)
    min_windows: int = Field(default=3, ge=3, le=12)
    max_scopes: int = Field(default=256, ge=1, le=1024)
    max_seen: int = Field(default=32768, ge=1, le=65536)
    max_categories: int = Field(default=16, ge=1, le=32)
    min_category_samples: int = Field(default=5, ge=1, le=1000)
    min_burst: int = Field(default=8, ge=2, le=65536)


@dataclass(frozen=True)
class Scope:
    """Caller-established opaque asset and boot identity, never inferred from a hostname."""

    asset: str
    boot: str


class Outcome(StrEnum):
    OBSERVED = "observed"
    DEVIATION = "deviation"
    INSUFFICIENT = "insufficient"
    UNKNOWN = "unknown"
    DUPLICATE = "duplicate"
    LATE = "late"
    SATURATED = "saturated"


@dataclass(frozen=True)
class Finding:
    schema_version: int
    finding_id: str
    analyzer: str
    analyzer_version: int
    configuration_version: int
    configuration_digest: str
    scope: tuple[str, str, str]
    feature: FeatureKind
    window_start: int
    window_end: int
    evidence_ids: tuple[str, ...]
    count: int
    events_per_second: float
    reference_windows: int
    reference_median: float
    reference_mad: float
    threshold: float
    explanation: str
    limitations: tuple[str, ...]


@dataclass(frozen=True)
class FeatureResult:
    feature: FeatureKind
    outcome: Outcome
    count: int
    category_observation: str | None = None
    finding: Finding | None = None


@dataclass(frozen=True)
class Evaluation:
    schema_version: int
    outcome: Outcome
    limitations: tuple[str, ...] = ()
    features: tuple[FeatureResult, ...] = ()


@dataclass(frozen=True)
class Diagnostics:
    active_scopes: int
    feature_states: int
    duplicate_keys: int
    expired_scopes: int
    expired_keys: int
    saturated: int
    category_saturated: int
    duplicate: int
    late: int


@dataclass
class _Window:
    bucket: int
    reference: deque[tuple[int, str]]
    count: int = 0
    categories: Counter[int] = field(default_factory=Counter)
    last_categories: Counter[int] | None = None
    category_complete: bool = True
    alerted: bool = False
    refs: list[str] = field(default_factory=list)
    center: float = 0.0
    mad: float = 0.0

    def advance(self, bucket: int) -> None:
        consecutive = self.bucket + 1 == bucket
        self.last_categories = (
            self.categories if consecutive and self.category_complete and not self.alerted else None
        )
        if not consecutive or self.alerted:
            self.reference.clear()
        else:
            self.reference.append((self.count, self.refs[-1]))
        values = [count for count, _ in self.reference]
        self.center = float(median(values)) if values else 0.0
        self.mad = float(median(abs(value - self.center) for value in values)) if values else 0.0
        self.bucket = bucket
        self.count = 0
        self.categories = Counter()
        self.category_complete = True
        self.alerted = False
        self.refs.clear()


ScopeKey = tuple[str, str, str]
States = dict[FeatureKind, _Window]


class Analyzer:
    """Single-owner, deterministic state. Reset before replaying a new ordered stream."""

    def __init__(self, config: Config | None = None) -> None:
        self.config = config or Config()
        if self.config.min_windows > self.config.reference_windows:
            raise ValueError("minimum_exceeds_reference_windows")
        serialized = json.dumps(self.config.model_dump(), sort_keys=True).encode()
        self._digest = hashlib.sha256(serialized).hexdigest()
        self.reset()

    def reset(self) -> None:
        self._states: OrderedDict[ScopeKey, tuple[int, States]] = OrderedDict()
        self._seen: OrderedDict[tuple[ScopeKey, str], int] = OrderedDict()
        self._watermark: int | None = None
        self._expired_scopes = self._expired_keys = self._saturated = 0
        self._category_saturated = self._duplicates = self._late = 0

    def diagnostics(self) -> Diagnostics:
        return Diagnostics(
            len(self._states),
            sum(len(states) for _, states in self._states.values()),
            len(self._seen),
            self._expired_scopes,
            self._expired_keys,
            self._saturated,
            self._category_saturated,
            self._duplicates,
            self._late,
        )

    def _expire(self, epoch_us: int) -> None:
        horizon = (
            epoch_us - (self.config.reference_windows + 1) * self.config.window_seconds * 1_000_000
        )
        while self._states and next(iter(self._states.values()))[0] < horizon:
            self._states.popitem(last=False)
            self._expired_scopes += 1
        while self._seen and next(iter(self._seen.values())) < horizon:
            self._seen.popitem(last=False)
            self._expired_keys += 1

    def _admit(self, key: ScopeKey, event_id: str, epoch: int) -> Outcome | None:
        seen_key = (key, event_id)
        if seen_key in self._seen:
            self._duplicates += 1
            return Outcome.DUPLICATE
        if self._watermark is not None and epoch < self._watermark:
            self._late += 1
            return Outcome.LATE
        self._watermark = epoch
        self._expire(epoch)
        if len(self._seen) >= self.config.max_seen:
            self._saturated += 1
            # Lost observations can no longer support a complete comparison window.
            self._states.clear()
            return Outcome.SATURATED
        if key not in self._states and len(self._states) >= self.config.max_scopes:
            self._saturated += 1
            return Outcome.SATURATED
        self._seen[seen_key] = epoch
        return None

    def ingest(self, event: NormalizedEvent, scope: Scope | None = None) -> Evaluation:
        if scope is None or not all(
            _LABEL.fullmatch(label)
            for label in (event.tenant_id, event.event_id, scope.asset, scope.boot)
        ):
            return Evaluation(SCHEMA_VERSION, Outcome.UNKNOWN, ("ambiguous_scope_or_id",))
        observation = extract(event)
        if not observation.features:
            return Evaluation(SCHEMA_VERSION, Outcome.UNKNOWN, observation.limitations)
        quality = event.quality
        if (
            quality is None
            or quality.clock_uncertain
            or quality.time_fallback
            or event.time_basis not in (TimeBasis.HOST_UTC, TimeBasis.RECORD_UTC)
            or event.event_time.utcoffset() is None
            or event.ingest_time.utcoffset() is None
            or event.event_time > event.ingest_time
        ):
            return Evaluation(SCHEMA_VERSION, Outcome.UNKNOWN, ("unreliable_event_time",))
        delta = event.event_time - _EPOCH
        epoch = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
        key = (event.tenant_id, scope.asset, scope.boot)
        if blocked := self._admit(key, event.event_id, epoch):
            return Evaluation(SCHEMA_VERSION, blocked, (blocked.value,))
        _, states = self._states.pop(key, (epoch, {}))
        self._states[key] = (epoch, states)
        limits = set(observation.limitations)
        if (
            "source_version_unverified" in quality.flags
            or "source_version_unknown" in quality.flags
        ):
            limits.add("source_version_unverified")
        bucket = epoch // (self.config.window_seconds * 1_000_000)
        results = tuple(
            self._observe(states, key, bucket, feature, event.event_id, limits)
            for feature in observation.features
        )
        outcomes = {result.outcome for result in results}
        outcome = next(
            state
            for state in (Outcome.DEVIATION, Outcome.OBSERVED, Outcome.INSUFFICIENT)
            if state in outcomes
        )
        return Evaluation(SCHEMA_VERSION, outcome, tuple(sorted(limits)), results)

    def _category(self, window: _Window, category: int | None) -> str | None:
        if category is None:
            window.category_complete = False
            return None
        if (
            category not in window.categories
            and len(window.categories) >= self.config.max_categories
        ):
            self._category_saturated += 1
            window.category_complete = False
            return "category_saturated"
        seen = category in window.categories
        window.categories[category] += 1
        prior = window.last_categories
        if seen or prior is None or sum(prior.values()) < self.config.min_category_samples:
            return None
        if not prior[category]:
            return "novel_in_previous_observed_window"
        if prior[category] * 10 <= sum(prior.values()):
            return "rare_in_previous_observed_window"
        return None

    def _observe(  # noqa: PLR0917 - per-observation context
        self,
        states: States,
        scope: ScopeKey,
        bucket: int,
        feature: Feature,
        evidence_id: str,
        limitations: set[str],
    ) -> FeatureResult:
        window = states.get(feature.kind)
        if window is None:
            window = _Window(bucket, deque(maxlen=self.config.reference_windows))
            states[feature.kind] = window
        elif window.bucket != bucket:
            window.advance(bucket)
        window.count += 1
        if len(window.refs) < _MAX_REFERENCES:
            window.refs.append(evidence_id)
        category = (
            self._category(window, feature.category)
            if feature.kind in (FeatureKind.NETWORK, FeatureKind.DNS)
            else None
        )
        if len(window.reference) < self.config.min_windows:
            return FeatureResult(feature.kind, Outcome.INSUFFICIENT, window.count, category)
        threshold = max(float(self.config.min_burst), window.center + max(3.0, 3 * window.mad))
        if not window.alerted and window.count >= threshold:
            window.alerted = True
            finding = self._finding(
                window, scope, feature.kind, evidence_id, threshold, limitations
            )
            return FeatureResult(feature.kind, Outcome.DEVIATION, window.count, category, finding)
        return FeatureResult(
            feature.kind,
            Outcome.DEVIATION if window.alerted else Outcome.OBSERVED,
            window.count,
            category,
        )

    def _finding(  # noqa: PLR0917 - immutable finding inputs
        self,
        window: _Window,
        scope: ScopeKey,
        feature: FeatureKind,
        evidence_id: str,
        threshold: float,
        limitations: set[str],
    ) -> Finding:
        start = window.bucket * self.config.window_seconds
        identity = json.dumps(
            [
                SCHEMA_VERSION,
                ANALYZER,
                ANALYZER_VERSION,
                self._digest,
                scope,
                feature,
                start,
                evidence_id,
            ]
        )
        references = tuple(
            dict.fromkeys([*window.refs, evidence_id, *(ref for _, ref in window.reference)])
        )
        return Finding(
            SCHEMA_VERSION,
            "behavior_" + hashlib.sha256(identity.encode()).hexdigest(),
            ANALYZER,
            ANALYZER_VERSION,
            self.config.version,
            self._digest,
            scope,
            feature,
            start,
            start + self.config.window_seconds,
            references,
            window.count,
            window.count / self.config.window_seconds,
            len(window.reference),
            window.center,
            window.mad,
            threshold,
            "Count reached the short-window deviation threshold.",
            tuple(
                sorted(limitations | {"accepted_observations_only", "reference_evidence_sampled"})
            ),
        )

    def stream(
        self, events: Iterable[tuple[NormalizedEvent, Scope | None]]
    ) -> Iterator[Evaluation]:
        for event, scope in events:
            yield self.ingest(event, scope)


def as_record(result: Evaluation) -> dict[str, object]:
    return asdict(result)
