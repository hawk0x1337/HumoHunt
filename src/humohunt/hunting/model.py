"""Bounded declarative query and result contracts."""

import json
import re
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Literal, Self, cast

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    ValidationError,
    model_serializer,
    model_validator,
)

FieldName = Literal["family", "code", "class_uid", "activity_id", "dst_port", "logon_type"]
Scalar = str | int
Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9_.:-]{1,128}$")]
GraphID = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
RetainedID = Annotated[str, Field(pattern=r"^ev_[a-f0-9]{40}$")]
MAX_RETAINED_IDS = 8
MAX_QUERY_BYTES = 16384
_MAX_JSON_DEPTH = 24
PLAN_VERSION = 1


class QueryError(RuntimeError):
    """Fixed diagnostics suitable for untrusted request boundaries."""


class Completion(StrEnum):
    COMPLETE_FOR_DECLARED_SCOPE = "complete_for_declared_scope"
    PARTIAL = "partial"
    TRUNCATED = "truncated"
    UNKNOWN = "unknown"
    SOURCE_UNAVAILABLE = "source_unavailable"
    CANCELLED = "cancelled"


class Contract(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)


class Predicate(Contract):
    op: Literal["eq", "ne", "lt", "le", "gt", "ge", "in", "exists", "and", "or", "not"]
    field: FieldName | None = None
    value: Scalar | None = None
    values: tuple[Scalar, ...] = Field(default=(), max_length=16)
    args: tuple["Predicate", ...] = Field(default=(), max_length=8)

    @model_validator(mode="after")
    def shape(self) -> Self:
        if self.op in ("and", "or", "not"):
            minimum = 1 if self.op == "not" else 2
            if (
                len(self.args) < minimum
                or (self.op == "not" and len(self.args) != 1)
                or self.field is not None
                or self.value is not None
                or self.values
            ):
                raise ValueError("invalid_boolean_shape")
            return self
        if self.field is None or self.args:
            raise ValueError("invalid_comparison_shape")
        if self.op == "in":
            if not self.values or self.value is not None:
                raise ValueError("invalid_membership")
        elif self.values or (self.value is None) != (self.op == "exists"):
            raise ValueError("invalid_comparison_shape")
        for value in (
            self.values if self.op == "in" else (() if self.value is None else (self.value,))
        ):
            if self.field == "family":
                if self.op in ("lt", "le", "gt", "ge") or value not in (
                    "windows.sysmon",
                    "windows.security",
                ):
                    raise ValueError("unsupported_family_comparison")
            elif type(value) is not int or not 0 <= value <= 2**31 - 1:
                raise ValueError("invalid_numeric_operand")
        return self


class EntitySelector(Contract):
    kind: Literal["asset", "boot", "account", "process"]
    identifier: Annotated[str, Field(pattern=r"^[A-Za-z0-9{}_.:-]{1,128}$")] | None = None

    @model_validator(mode="after")
    def shape(self) -> Self:
        if (self.identifier is not None) != (self.kind in ("account", "process")):
            raise ValueError("invalid_entity_selector")
        return self


class Query(Contract):
    schema_version: Literal[1] = 1
    operation: Literal["evidence", "aggregate", "entity", "graph", "finding", "intelligence"] = (
        "evidence"
    )
    evidence_id: Identifier | None = None
    retained_ids: tuple[RetainedID, ...] = Field(default=(), max_length=MAX_RETAINED_IDS)
    family: Literal["windows.sysmon", "windows.security"] | None = None
    since: datetime | None = None
    until: datetime | None = None
    where: Predicate | None = None
    page_size: int = Field(default=50, ge=1, le=256)
    order: Literal["asc", "desc"] = "asc"
    group_by: FieldName | None = None
    entity: EntitySelector | None = None
    root: GraphID | None = None
    finding_id: Identifier | None = None
    finding_kind: Literal["detection", "behavior", "baseline_assessment", "correlation"] | None = (
        None
    )
    direction: Literal["in", "out", "both"] = "both"
    relationship: (
        Literal["parent_of", "accessed_process", "connected_to", "created_file", "associated_with"]
        | None
    ) = None
    graph_depth: int = Field(default=1, ge=1, le=8)

    @model_serializer(mode="wrap")
    def omit_empty_retained_ids(self, handler: SerializerFunctionWrapHandler) -> dict[str, object]:
        values = cast("dict[str, object]", handler(self))
        if not self.retained_ids:
            values.pop("retained_ids", None)
        return values

    @model_validator(mode="after")
    def shape(self) -> Self:
        for value in (self.since, self.until):
            if value is not None and value.utcoffset() is None:
                raise ValueError("timezone_required")
        if self.since is not None and self.until is not None and self.since >= self.until:
            raise ValueError("invalid_time_range")
        if self.relationship is not None and self.operation != "graph":
            raise ValueError("unsupported_relationship_filter")
        if self.retained_ids and (
            self.operation != "evidence"
            or self.evidence_id is not None
            or self.order != "asc"
            or self.since is None
            or self.until is None
            or tuple(sorted(set(self.retained_ids))) != self.retained_ids
        ):
            raise ValueError("invalid_retained_selector")
        required = {
            "entity": self.entity,
            "graph": self.root,
            "finding": self.finding_id if self.finding_kind is not None else None,
            "intelligence": self.evidence_id,
            "aggregate": self.group_by,
        }
        if self.operation in required and required[self.operation] is None:
            raise ValueError("required_selector_missing")
        if (
            (self.entity is not None and self.operation != "entity")
            or (self.root is not None and self.operation != "graph")
            or (
                (self.finding_id is not None or self.finding_kind is not None)
                and self.operation != "finding"
            )
            or (self.group_by is not None and self.operation != "aggregate")
            or (
                self.operation not in ("evidence", "aggregate", "entity")
                and (self.where is not None or self.family is not None)
            )
            or (
                self.evidence_id is not None
                and self.operation not in ("evidence", "aggregate", "intelligence")
            )
            or (self.operation != "graph" and (self.direction != "both" or self.graph_depth != 1))
            or (self.operation != "evidence" and self.order != "asc")
        ):
            raise ValueError("unsupported_option")
        if self.finding_id is not None and not re.fullmatch(
            r"[a-z][a-z0-9_]{0,31}_[0-9a-f]{32,64}",
            self.finding_id,
        ):
            raise ValueError("invalid_finding_reference")
        return self


class Budget(Contract):
    max_complexity: int = Field(default=48, ge=1, le=128)
    max_depth: int = Field(default=6, ge=1, le=12)
    max_days: int = Field(default=31, ge=1, le=366)
    max_scanned: int = Field(default=4096, ge=1, le=100000)
    max_returned: int = Field(default=128, ge=1, le=256)
    max_groups: int = Field(default=32, ge=1, le=256)
    max_join: int = Field(default=64, ge=1, le=256)
    max_graph_depth: int = Field(default=3, ge=1, le=8)
    max_nodes: int = Field(default=128, ge=1, le=512)
    max_edges: int = Field(default=256, ge=1, le=1024)
    milliseconds: int = Field(default=500, ge=1, le=5000)
    max_concurrent: int = Field(default=2, ge=1, le=8)
    max_result_bytes: int = Field(default=65536, ge=4096, le=1048576)


@dataclass(frozen=True)
class Capability:
    source: str
    available: bool
    operations: tuple[str, ...]
    boundary: str
    limitations: tuple[str, ...]


@dataclass(frozen=True)
class Plan:
    query_id: str
    sources: tuple[str, ...]
    strategy: str
    complexity: int
    budget: Budget
    limitations: tuple[str, ...]
    plan_version: int = PLAN_VERSION


@dataclass(frozen=True)
class Observation:
    evidence_id: str
    family: str
    event_code: int
    observation_time: str
    time_basis: str
    mapping_version: int | None
    fields: tuple[tuple[str, Scalar], ...]
    availability: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Link:
    source: str
    target: str
    relation: str
    evidence_id: str | None
    inference: str
    stage: int
    derivation_version: int
    time_quality: str | None
    mapping_version: int | None
    observation_time: str | None
    family: str | None
    identity_quality: str | None
    clock_uncertain: bool | None


@dataclass(frozen=True)
class IntelligenceReference:
    enrichment_id: str
    evidence_id: str
    source_id: str
    object_id: str
    revision: str
    state: str
    conflict: bool


@dataclass(frozen=True)
class Result:
    query_id: str
    tenant: str
    evaluation_time: str
    completion: Completion
    coverage: tuple[Capability, ...]
    snapshots: tuple[tuple[str, str], ...] = ()
    observations: tuple[Observation, ...] = ()
    links: tuple[Link, ...] = ()
    finding_ids: tuple[str, ...] = ()
    intelligence: tuple[IntelligenceReference, ...] = ()
    groups: tuple[tuple[Scalar, int], ...] = ()
    limitations: tuple[str, ...] = ()
    cursor: str | None = None
    scanned: int = 0
    unknown: int = 0
    storage_reads: int = 0
    elapsed_us: int = 0
    first_result_us: int | None = None
    schema_version: int = 1
    plan_version: int = PLAN_VERSION


def serialize(result: Result, *, logical: bool = False) -> str:
    data = asdict(result)
    if logical:
        for key in ("elapsed_us", "first_result_us", "storage_reads", "cursor"):
            del data[key]
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def utc(value: datetime) -> str:
    if value.utcoffset() is None:
        raise QueryError("timezone_required")
    try:
        return value.astimezone(UTC).isoformat(timespec="microseconds")
    except (ValueError, OverflowError):
        raise QueryError("invalid_timestamp") from None


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise QueryError("duplicate_query_key")
    return data


def load_query(payload: bytes) -> Query:
    if not 0 < len(payload) <= MAX_QUERY_BYTES:
        raise QueryError("query_size")
    try:
        raw = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique)
        if isinstance(raw, dict) and type(raw.get("schema_version", 1)) is not int:
            raise QueryError("invalid_query_version")
        stack = [(raw, 0)]
        while stack:
            value, depth = stack.pop()
            if depth > _MAX_JSON_DEPTH:
                raise QueryError("expression_depth")
            if isinstance(value, dict):
                stack.extend((item, depth + 1) for item in value.values())
            elif isinstance(value, list):
                stack.extend((item, depth + 1) for item in value)
        return Query.model_validate_json(payload)
    except (ValidationError, ValueError, RecursionError, OverflowError):
        raise QueryError("invalid_query") from None
