"""Typed analytical projections. Analytical edges preserve attribution, not causality."""

import hashlib
import json
from dataclasses import dataclass, fields, is_dataclass
from datetime import UTC, datetime

from humohunt.behavior.engine import Finding as Behavior
from humohunt.context.contract import Assessment
from humohunt.correlation.engine import Finding as Correlation
from humohunt.detection.engine import Finding as Detection
from humohunt.detection.engine import Outcome
from humohunt.graph.model import GraphError, Node, NodeKind, digest
from humohunt.graph.project import reference_node

_MAX_SUPPORT = 64
_MAX_TEXT = 1024
_MAX_INTEGER = 2**63 - 1
_MAX_WINDOW = 86400


def _bounded(value: object, depth: int = 0) -> object:
    if depth > 5:  # noqa: PLR2004 - fixed contract nesting
        raise GraphError("analytical_metadata_capacity")
    if value is None or isinstance(value, bool | float):
        return value
    if isinstance(value, str) and len(value) <= _MAX_TEXT:
        return value
    if isinstance(value, int) and -_MAX_INTEGER <= value <= _MAX_INTEGER:
        return value
    if isinstance(value, datetime) and value.utcoffset() is not None:
        return value.astimezone(UTC).isoformat(timespec="microseconds")
    if isinstance(value, tuple) and len(value) <= _MAX_SUPPORT:
        return [_bounded(item, depth + 1) for item in value]
    if is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: _bounded(getattr(value, field.name), depth + 1) for field in fields(value)
        }
    raise GraphError("invalid_analytical_metadata")


@dataclass(frozen=True)
class BaselineObservation:
    assessment: Assessment
    evidence_id: str


@dataclass(frozen=True)
class Support:
    reference: str
    timestamp: str | None = None
    stage: int = 0
    analytical_ids: tuple[str, ...] = ()
    time_basis: str | None = None
    window: tuple[int, int] | None = None


@dataclass(frozen=True)
class FindingProjection:
    node: Node
    support: tuple[Support, ...]
    fingerprint: str
    requires_boot: bool
    join: tuple[str, str] | None


AnalyticalFinding = Detection | Behavior | Correlation | BaselineObservation


def analytical(  # noqa: PLR0912, PLR0915 - four versioned analytical contracts
    value: AnalyticalFinding, tenant: str, asset: str, boot: str | None
) -> FindingProjection:
    content = _bounded(value)
    requires_boot = False
    supports: tuple[Support, ...]
    if isinstance(value, Detection):
        if value.outcome is not Outcome.MATCH or value.tenant_id != tenant:
            raise GraphError("invalid_analytical_scope")
        expected = "finding_" + digest(
            [1, tenant, value.evidence_id, value.rule_id, value.rule_version]
        )
        if expected != value.finding_id or value.event_time.utcoffset() is None:
            raise GraphError("invalid_analytical_reference")
        kind, reference, version = NodeKind.DETECTION, value.finding_id, value.schema_version
        supports = (
            Support(
                value.evidence_id,
                value.event_time.astimezone(UTC).isoformat(timespec="microseconds"),
            ),
        )
    elif isinstance(value, Behavior):
        if boot is None or value.scope != (tenant, asset, boot):
            raise GraphError("invalid_analytical_scope")
        kind, reference, version = NodeKind.BEHAVIOR, value.finding_id, value.schema_version
        if (
            not 1 <= len(value.evidence_ids) <= _MAX_SUPPORT
            or value.window_start >= value.window_end
        ):
            raise GraphError("invalid_analytical_reference")
        supports = tuple(Support(reference) for reference in value.evidence_ids)
        anchor = next(
            (
                item.reference
                for item in supports
                if value.finding_id
                == "behavior_"
                + hashlib.sha256(
                    json.dumps(
                        [
                            value.schema_version,
                            value.analyzer,
                            value.analyzer_version,
                            value.configuration_digest,
                            value.scope,
                            value.feature,
                            value.window_start,
                            item.reference,
                        ]
                    ).encode()
                ).hexdigest()
            ),
            None,
        )
        if anchor is None:
            raise GraphError("invalid_analytical_reference")
        supports = tuple(
            Support(item.reference, window=(value.window_start, value.window_end))
            if item.reference == anchor
            else item
            for item in supports
        )
        requires_boot = True
    elif isinstance(value, Correlation):
        if value.tenant != tenant or value.join not in ("asset", "process", "account"):
            raise GraphError("invalid_analytical_scope")
        kind, reference, version = NodeKind.CORRELATION, value.finding_id, value.schema_version
        if not 2 <= len(value.sequence) <= _MAX_SUPPORT:  # noqa: PLR2004
            raise GraphError("invalid_analytical_reference")
        supports_list = []
        previous: datetime | None = None
        if not 1 <= value.window_seconds <= _MAX_WINDOW:
            raise GraphError("invalid_analytical_reference")
        for item in value.sequence:
            if (
                item.event_time.utcoffset() is None
                or not 0 <= item.stage <= _MAX_SUPPORT
                or len(item.analytical_ids) > 2  # noqa: PLR2004
                or (previous is not None and previous >= item.event_time)
            ):
                raise GraphError("invalid_analytical_reference")
            previous = item.event_time
            stamp = previous.astimezone(UTC).isoformat(timespec="microseconds")
            supports_list.append(
                Support(item.evidence_id, stamp, item.stage, item.analytical_ids, item.time_basis)
            )
        if previous is None:
            raise GraphError("invalid_analytical_time")
        if (previous - value.sequence[0].event_time).total_seconds() > value.window_seconds:
            raise GraphError("invalid_analytical_time")
        supports = tuple(supports_list)
        requires_boot = value.join == "process"
    elif isinstance(value, BaselineObservation):
        kind, version = NodeKind.BASELINE, value.assessment.schema_version
        reference = "baseline_" + digest(
            [tenant, asset, value.evidence_id, _bounded(value.assessment)]
        )
        supports = (Support(value.evidence_id),)
    else:
        raise GraphError("unsupported_analytical_type")
    if version != 1 or not reference.startswith(
        {
            NodeKind.DETECTION: "finding_",
            NodeKind.BEHAVIOR: "behavior_",
            NodeKind.CORRELATION: "correlation_",
            NodeKind.BASELINE: "baseline_",
        }[kind]
    ):
        raise GraphError("unsupported_analytical_version")
    join = (value.join, value.entity_scope) if isinstance(value, Correlation) else None
    return FindingProjection(
        reference_node(tenant, kind, reference),
        supports,
        digest([tenant, asset, boot if requires_boot else None, content]),
        requires_boot,
        join,
    )
