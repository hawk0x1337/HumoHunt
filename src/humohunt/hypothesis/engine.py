"""Bounded, tenant-local generation and lifecycle state."""

import hashlib
import heapq
import json
from collections import Counter, deque
from collections.abc import Iterable, Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from threading import Lock

from humohunt.context.entities import Authority, resolve
from humohunt.data.model import NormalizedEvent
from humohunt.hunting.model import Capability, QueryError, utc
from humohunt.hypothesis.grounding import Grounder, Inputs, Signal
from humohunt.hypothesis.model import (
    Availability,
    Contradiction,
    Disposition,
    Hypothesis,
    HypothesisError,
    Policy,
    Profile,
    Requirement,
    Result,
    State,
)
from humohunt.hypothesis.requirements import build, lifecycle, names, priority
from humohunt.hypothesis.templates import CONTENT, DEFAULT, Catalog

_DEFAULT_POLICY = Policy()
_MAX_CAPABILITIES = 16
_TERMINAL = frozenset((State.INVALIDATED, State.SUPERSEDED, State.EXPIRED))


def _stamp(value: datetime) -> str:
    try:
        return utc(value)
    except QueryError:
        raise HypothesisError("unqualified_time") from None


def _hash(values: object) -> str:
    return hashlib.sha256(
        json.dumps(values, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    ).hexdigest()


def _pending(requirements: tuple[Requirement, ...]) -> int:
    return sum(
        item.query is not None and item.availability is not Availability.AVAILABLE
        for item in requirements
    )


class Engine:
    """One authorized tenant, ordered evaluation times, no persistence or workers."""

    def __init__(
        self,
        tenant: str,
        policy: Policy = _DEFAULT_POLICY,
        catalog: Catalog = DEFAULT,
        capabilities: tuple[Capability, ...] = (),
    ) -> None:
        if resolve(Authority(tenant), "tenant") is None or len(capabilities) > _MAX_CAPABILITIES:
            raise HypothesisError("invalid_configuration")
        self._tenant, self._policy, self._capabilities = tenant, policy, capabilities
        self._templates = {item.profile: item for item in catalog.templates}
        self._policy_digest = _hash(policy.model_dump(mode="json"))
        self._grounder = Grounder()
        self._lock = Lock()
        self._active: dict[str, Hypothesis] = {}
        self._entities: Counter[str] = Counter()
        self._expiry: list[tuple[str, str]] = []
        self._history: deque[Hypothesis] = deque(maxlen=policy.max_history)
        self._counts: Counter[str] = Counter()
        self._watermark: str | None = None
        self._pending = 0

    def _scope(self, authority: Authority) -> str:
        if authority.tenant != self._tenant:
            raise HypothesisError("tenant_mismatch")
        asset = resolve(authority, "asset")
        if asset is None:
            raise HypothesisError("ambiguous_asset")
        boot = resolve(authority, "boot")
        return _hash([1, asset.tenant, asset.key, boot.key if boot else None])

    def _advance(self, now: str) -> None:
        if self._watermark is not None and now < self._watermark:
            raise HypothesisError("evaluation_time_regression")
        self._watermark = now
        while self._expiry and self._expiry[0][0] <= now:
            _, identity = heapq.heappop(self._expiry)
            current = self._active.pop(identity)
            self._entities[current.entity_id] -= 1
            if not self._entities[current.entity_id]:
                del self._entities[current.entity_id]
            if current.state not in _TERMINAL:
                self._pending -= _pending(current.requirements)
                self._history.append(
                    replace(
                        current, state=State.EXPIRED, evaluated=now, revision=current.revision + 1
                    )
                )
                self._counts["expired"] += 1
            else:
                self._history.append(current)

    def generate(self, authority: Authority, inputs: Inputs, now: datetime) -> Result:
        if not self._lock.acquire(blocking=False):
            return Result(Disposition.DEGRADED, reasons=("engine_busy",))
        try:
            current = _stamp(now)
            entity = self._scope(authority)
            events, signals, contradictions, limits = self._grounder.collect(
                inputs,
                authority,
                now,
                self._policy,
            )
            self._advance(current)
            return self._generate_signals(entity, events, signals, contradictions, now, limits)
        except HypothesisError as exc:
            reason = str(exc)
            status = (
                Disposition.DEGRADED
                if reason in ("input_capacity", "ambiguous_asset")
                else Disposition.REJECTED
            )
            self._counts[reason] += 1
            return Result(status, reasons=(reason,))
        except (ValueError, TypeError, OverflowError, AttributeError):
            self._counts["rejected"] += 1
            return Result(Disposition.REJECTED, reasons=("input_rejected",))
        finally:
            self._lock.release()

    def _generate_signals(  # noqa: PLR0917
        self,
        entity: str,
        events: dict[str, NormalizedEvent],
        signals: tuple[Signal, ...],
        contradictions: tuple[str, ...],
        now: datetime,
        limits: set[str],
    ) -> Result:
        pooled: dict[tuple[Profile, str, str, datetime], Signal] = {}
        for signal in signals:
            if signal.profile not in self._templates:
                continue
            anchor = max(events[key].event_time for key in signal.support)
            bucket = (
                int(anchor.timestamp()) // self._policy.bucket_seconds * self._policy.bucket_seconds
            )
            start = datetime.fromtimestamp(bucket, UTC)
            combined = pooled.setdefault(
                (signal.profile, signal.discriminator, signal.related_entity, start),
                Signal(
                    signal.profile,
                    discriminator=signal.discriminator,
                    related_entity=signal.related_entity,
                ),
            )
            combined.support.update(signal.support)
            combined.findings.update(signal.findings)
            combined.attack.update(signal.attack)
            combined.reviewed_intelligence |= signal.reviewed_intelligence
        if len(pooled) > self._policy.max_candidates:
            self._counts["candidate_saturation"] += 1
            return Result(Disposition.DEGRADED, reasons=("candidate_capacity",))
        results = []
        for (_, _, _, start), signal in sorted(pooled.items()):
            lower = start - timedelta(seconds=3600)
            upper = start + timedelta(seconds=self._policy.bucket_seconds)
            observations = tuple(events[key] for key in sorted(signal.support))
            if any(item.event_time < lower or item.event_time >= upper for item in observations):
                limits.add("candidate_window_exceeded")
                continue
            if (
                len(signal.support) > self._policy.max_support
                or len(signal.findings) > self._policy.max_support
            ):
                limits.add("reference_capacity")
                continue
            proof = tuple(key for key in contradictions if key in signal.support)
            context = tuple(item for item in events.values() if lower <= item.event_time < upper)
            candidate = self._candidate(
                entity,
                signal,
                observations,
                proof,
                lower,
                upper,
                now,
                limits,
                context=context,
            )
            if candidate is None:
                limits.add("expired_candidate")
            else:
                results.append(self._admit(candidate, signal.reviewed_intelligence))
        return self._combine(results, limits)

    def _candidate(  # noqa: PLR0917
        self,
        entity: str,
        signal: Signal,
        observations: tuple[NormalizedEvent, ...],
        contradictions: tuple[str, ...],
        start: datetime,
        end: datetime,
        now: datetime,
        limits: set[str],
        *,
        objective: bool = False,
        context: tuple[NormalizedEvent, ...] = (),
    ) -> Hypothesis | None:
        template = self._templates[signal.profile]
        expires = end + timedelta(seconds=self._policy.lifetime_seconds)
        if expires <= now:
            return None
        required = names(signal, observations)
        requirements = build(
            required,
            {
                (item.source_type, item.event_code): item.event_id
                for item in sorted(
                    (*observations, *context), key=lambda event: event.event_id, reverse=True
                )
            },
            self._tenant,
            start,
            end,
            self._capabilities,
            limits,
        )
        counter = (
            (Contradiction("reviewed_baseline_expected_for_shared_evidence", contradictions),)
            if contradictions
            else ()
        )
        score, rationale = priority(
            self._policy,
            template,
            len(signal.support),
            bool(counter),
            requirements,
            signal.reviewed_intelligence,
        )
        identity = "hyp_" + _hash(
            [
                1,
                self._tenant,
                entity,
                template.id,
                template.version,
                template.impact,
                self._policy_digest,
                signal.discriminator,
                signal.related_entity,
                _stamp(start),
                _stamp(end),
                objective,
            ]
        )
        return Hypothesis(
            identity,
            signal.profile,
            template.id,
            template.version,
            self._policy.version,
            self._tenant,
            entity,
            _stamp(start),
            _stamp(end),
            CONTENT[signal.profile].proposition,
            tuple(sorted(signal.support)),
            tuple(sorted(signal.findings)),
            counter,
            requirements,
            tuple(sorted(limits | {"investigative_proposition"})),
            tuple(sorted(signal.attack)),
            score,
            rationale,
            lifecycle(requirements),
            _stamp(now),
            _stamp(now),
            _stamp(expires),
            related_entities=(signal.related_entity,) if signal.related_entity else (),
        )

    def _admit(self, candidate: Hypothesis, reviewed: bool) -> Result:
        policy = self._policy
        previous = self._active.get(candidate.identifier)
        if previous is not None and previous.state in _TERMINAL:
            self._counts["terminal_deduplication"] += 1
            return Result(Disposition.DUPLICATE, (previous,), ("terminal_hypothesis",))
        if previous is None and (
            len(self._active) >= min(policy.max_active, policy.max_per_tenant)
            or self._entities[candidate.entity_id] >= policy.max_per_entity
        ):
            self._counts["active_saturation"] += 1
            return Result(Disposition.DEGRADED, reasons=("active_capacity",))
        if previous is not None:
            candidate = self._merge(previous, candidate, reviewed)
        if (
            len(candidate.support) > policy.max_support
            or len(candidate.findings) > policy.max_support
            or sum(len(item.evidence_ids) for item in candidate.contradictions) > policy.max_support
            or len(candidate.requirements) > policy.max_requirements
        ):
            self._counts["reference_saturation"] += 1
            return Result(Disposition.DEGRADED, reasons=("reference_or_requirement_capacity",))
        pending = self._pending + _pending(candidate.requirements)
        if previous is not None:
            pending -= _pending(previous.requirements)
            if candidate == replace(
                previous, evaluated=candidate.evaluated, revision=candidate.revision
            ):
                self._counts["duplicate"] += 1
                return Result(Disposition.DUPLICATE, (previous,))
        if pending > policy.max_pending_requirements:
            self._counts["pending_saturation"] += 1
            return Result(Disposition.DEGRADED, reasons=("pending_requirement_capacity",))
        self._pending = pending
        if previous is None:
            heapq.heappush(self._expiry, (candidate.expires, candidate.identifier))
            self._entities[candidate.entity_id] += 1
            disposition = Disposition.GENERATED
        else:
            self._history.append(previous)
            disposition = Disposition.UPDATED
        self._active[candidate.identifier] = candidate
        self._counts[disposition.value] += 1
        return Result(disposition, (candidate,))

    def _merge(self, previous: Hypothesis, candidate: Hypothesis, reviewed: bool) -> Hypothesis:
        support = tuple(sorted(set(previous.support).union(candidate.support)))
        findings = tuple(sorted(set(previous.findings).union(candidate.findings)))
        contrary: set[str] = set()
        for counter in (*previous.contradictions, *candidate.contradictions):
            contrary.update(counter.evidence_ids)
        contradictions = (
            (
                Contradiction(
                    "reviewed_baseline_expected_for_shared_evidence", tuple(sorted(contrary))
                ),
            )
            if contrary
            else ()
        )
        merged = {item.kind: item for item in previous.requirements}
        for item in candidate.requirements:
            old = merged.get(item.kind)
            if old is None or old.availability is not Availability.AVAILABLE:
                merged[item.kind] = item
        requirements = tuple(merged[key] for key in sorted(merged))
        score, rationale = priority(
            self._policy,
            self._templates[candidate.profile],
            len(support),
            bool(contradictions),
            requirements,
            reviewed or "reviewed_intelligence" in previous.rationale,
        )
        return replace(
            candidate,
            created=previous.created,
            expires=previous.expires,
            revision=previous.revision + 1,
            support=support,
            findings=findings,
            contradictions=contradictions,
            attack=tuple(sorted(set(previous.attack).union(candidate.attack))),
            requirements=requirements,
            priority=score,
            rationale=rationale,
            state=lifecycle(requirements),
            limitations=tuple(sorted(set(previous.limitations).union(candidate.limitations))),
        )

    @staticmethod
    def _combine(results: list[Result], limits: set[str]) -> Result:
        hypotheses = tuple(
            sorted(
                (item for result in results for item in result.hypotheses),
                key=lambda item: (-item.priority, item.identifier),
            )
        )
        outcomes = {result.disposition for result in results}
        reasons = set(limits)
        for item in results:
            reasons.update(item.reasons)
        if Disposition.DEGRADED in outcomes or reasons.intersection(
            {"reference_capacity", "candidate_window_exceeded", "expired_candidate"},
        ):
            status = Disposition.DEGRADED
        else:
            status = next(
                (
                    item
                    for item in (Disposition.GENERATED, Disposition.UPDATED, Disposition.DUPLICATE)
                    if item in outcomes
                ),
                Disposition.NO_CANDIDATE,
            )
        return Result(status, hypotheses, tuple(sorted(reasons)))

    def objective(
        self,
        authority: Authority,
        profile: Profile,
        start: datetime,
        end: datetime,
        now: datetime,
    ) -> Result:
        """Explicit operator route. Never called by evidence generation."""
        with self._lock:
            if (
                not self._policy.allow_objectives
                or profile
                not in (
                    Profile.INTERPRETER,
                    Profile.NETWORK,
                    Profile.ACCESS,
                    Profile.AUTH,
                    Profile.FILE,
                    Profile.AUDIT,
                )
                or profile not in self._templates
            ):
                raise HypothesisError("objective_not_authorized")
            _stamp(start)
            _stamp(end)
            current = _stamp(now)
            if not start < end <= now or end - start > timedelta(days=7):
                raise HypothesisError("invalid_objective_window")
            entity = self._scope(authority)
            self._advance(current)
            candidate = self._candidate(
                entity,
                Signal(profile),
                (),
                (),
                start,
                end,
                now,
                {"authorized_objective"},
                objective=True,
            )
            return (
                self._admit(candidate, False)
                if candidate
                else Result(
                    Disposition.DEGRADED,
                    reasons=("expired_objective",),
                )
            )

    def get(self, identifier: str) -> Hypothesis | None:
        with self._lock:
            return self._active.get(identifier)

    def history(self) -> tuple[Hypothesis, ...]:
        with self._lock:
            return tuple(self._history)

    def transition(self, identifier: str, state: State, now: datetime) -> Hypothesis:
        with self._lock:
            if state not in (State.INVALIDATED, State.SUPERSEDED):
                raise HypothesisError("unsupported_transition")
            current = _stamp(now)
            self._advance(current)
            original = self._active.get(identifier)
            if original is None or original.state in _TERMINAL:
                raise HypothesisError("hypothesis_unavailable")
            self._history.append(original)
            updated = replace(
                original, state=state, evaluated=current, revision=original.revision + 1
            )
            self._active[identifier] = updated
            self._pending -= _pending(original.requirements)
            self._counts[state.value] += 1
            return updated

    def expire(self, now: datetime) -> int:
        with self._lock:
            before = self._counts["expired"]
            self._advance(_stamp(now))
            return self._counts["expired"] - before

    def diagnostics(self) -> dict[str, int]:
        with self._lock:
            return {
                **self._counts,
                "tracked_hypotheses": len(self._active),
                "pending_requirements": self._pending,
                "historical_versions": len(self._history),
            }

    def replay(
        self,
        stream: Iterable[tuple[Authority, Inputs, datetime]],
    ) -> Iterator[Result]:
        for authority, inputs, now in stream:
            yield self.generate(authority, inputs, now)
