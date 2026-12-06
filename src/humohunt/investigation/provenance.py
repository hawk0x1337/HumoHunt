"""Validate Query v1 envelopes and project a minimal evidence ledger."""

import re
from dataclasses import dataclass, field
from typing import get_args

from humohunt.data.model import FieldAvailability, TimeBasis
from humohunt.hunt_planner.analysis import timestamp
from humohunt.hunt_planner.model import HuntPlan, Step
from humohunt.hunting.model import (
    PLAN_VERSION,
    Budget,
    Completion,
    FieldName,
    QueryError,
    Result,
    utc,
)

from .model import Evidence, Origin

_EVIDENCE = re.compile(r"ev_[0-9a-f]{40}")
_CODE = re.compile(r"[a-z][a-z0-9_]{0,95}")
_MAX_LIMITATIONS = 64
_FIELDS = frozenset(get_args(FieldName))
_AVAILABILITY = frozenset(item.value for item in FieldAvailability) | {"invalid"}
_TIME_BASIS = frozenset(item.value for item in TimeBasis)
_BOUNDARY = re.compile(r"[0-9T:.Z+-]{1,96}")


def validate_result(  # noqa: PLR0917
    result: Result, plan: HuntPlan, step: Step, query_id: str, budget: Budget, returned: int
) -> None:
    if (
        not isinstance(result.completion, Completion)
        or result.schema_version != 1
        or result.plan_version != PLAN_VERSION
        or result.query_id != query_id
        or result.tenant != plan.tenant
        or result.evaluation_time != utc(plan.evaluated)
        or not 0 <= result.unknown <= result.scanned <= budget.max_scanned
        or not 0 <= returned <= budget.max_returned
        or result.links
        or result.groups
        or result.finding_ids
        or (result.cursor is not None and step.query.operation != "evidence")
        or sorted(item.source for item in result.coverage) != sorted(step.sources)
        or len(result.snapshots) > len(step.sources)
        or len(dict(result.snapshots)) != len(result.snapshots)
        or any(
            source not in step.sources or not _BOUNDARY.fullmatch(boundary)
            for source, boundary in result.snapshots
        )
        or len(result.limitations) > _MAX_LIMITATIONS
        or any(not _CODE.fullmatch(code) for code in result.limitations)
        or (result.intelligence and step.query.operation != "intelligence")
        or (result.observations and step.query.operation == "intelligence")
    ):
        raise QueryError("invalid_result_envelope")
    for item in result.observations:
        if (
            not _EVIDENCE.fullmatch(item.evidence_id)
            or not plan.since <= timestamp(item.observation_time) < plan.until
            or (step.query.evidence_id is not None and item.evidence_id != step.query.evidence_id)
            or (step.query.retained_ids and item.evidence_id not in step.query.retained_ids)
            or len(item.availability) != len(_FIELDS)
            or {key for key, _ in item.availability} != _FIELDS
            or item.mapping_version not in (None, 1, 2, 3)
            or item.time_basis not in _TIME_BASIS
            or any(status not in _AVAILABILITY for _, status in item.availability)
        ):
            raise QueryError("invalid_observation")
    for reference in result.intelligence:
        if reference.evidence_id != step.query.evidence_id:
            raise QueryError("invalid_intelligence_reference")
    if returned and set(dict(result.snapshots)) != set(step.sources):
        raise QueryError("missing_result_provenance")


@dataclass
class Ledger:
    limit: int
    entries: dict[tuple[str, str | None], set[Origin]] = field(default_factory=dict)

    def add(self, step: Step, result: Result, contrary: tuple[str, ...]) -> bool:
        for item in result.observations:
            origin = Origin(
                step_id=step.id,
                query_id=result.query_id,
                snapshots=result.snapshots,
                availability=item.availability,
                mapping_version=item.mapping_version,
                time_basis=item.time_basis,
                role="opposing_context" if item.evidence_id in contrary else "observation",
            )
            if not self._add(item.evidence_id, item.observation_time, origin):
                return False
        for reference in result.intelligence:
            if not self._add(
                reference.evidence_id,
                None,
                Origin(
                    step_id=step.id,
                    query_id=result.query_id,
                    snapshots=result.snapshots,
                    role="intelligence_context",
                ),
            ):
                return False
        return True

    def _add(self, reference: str, observed: str | None, origin: Origin) -> bool:
        key = (reference, observed)
        if key not in self.entries and len(self.entries) >= self.limit:
            return False
        self.entries.setdefault(key, set()).add(origin)
        return True

    def checkpoint(self) -> tuple[Evidence, ...]:
        return tuple(
            Evidence(
                evidence_id=reference,
                observation_time=observed,
                origins=tuple(
                    sorted(origins, key=lambda origin: origin.model_dump_json()),
                ),
            )
            for (reference, observed), origins in self.entries.items()
        )

    def export(self) -> tuple[Evidence, ...]:
        grouped: dict[str, list[tuple[str | None, set[Origin]]]] = {}
        for (reference, observed), origins in self.entries.items():
            grouped.setdefault(reference, []).append((observed, origins))
        return tuple(
            Evidence(
                evidence_id=reference,
                observation_time=next(iter(times))
                if len(times := {time for time, _ in items if time is not None}) == 1
                else None,
                origins=tuple(
                    sorted(
                        set().union(*(origins for _, origins in items)),
                        key=lambda origin: origin.model_dump_json(),
                    )
                ),
            )
            for reference, items in sorted(grouped.items())
        )
