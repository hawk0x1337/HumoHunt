"""Versioned hunt-plan, authorization and budget contracts."""

import hashlib
import json
from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError, model_validator

from humohunt.context.entities import Authority
from humohunt.hunting.model import Budget, Query
from humohunt.hypothesis.model import Profile

MAX_PLAN_BYTES = 65536
MAX_STEPS = 12
MAX_OBJECTIVES = 12
Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9_.:-]{1,96}$")]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
EvidenceID = Annotated[str, Field(pattern=r"^ev_[0-9a-f]{40}$")]
HypothesisID = Annotated[str, Field(pattern=r"^hyp_[0-9a-f]{64}$")]
PlanID = Annotated[str, Field(pattern=r"^plan_[0-9a-f]{64}$")]
StepID = Annotated[str, Field(pattern=r"^step_[0-9a-f]{64}$")]
Code = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
SourceName = Literal["spool", "graph", "intelligence"]
Kind = Literal[
    "process_execution",
    "network_activity",
    "authentication",
    "process_access",
    "file_creation",
    "audit_log_clearing",
    "dns_activity",
    "qualified_field_context",
    "timely_evidence",
    "qualified_observation",
    "intelligence_freshness",
    "retained_evidence_freshness",
]


class PlannerError(RuntimeError):
    """Fixed codes for safe diagnostics."""


class Status(StrEnum):
    VALIDATED = "validated"
    READY = "ready_for_execution"
    PARTIAL = "partial"
    DEFERRED = "deferred"
    INVALIDATED = "invalidated"
    EXPIRED = "expired"


class Coverage(StrEnum):
    AVAILABLE = "available"
    PLANNED = "planned"
    MISSING = "missing"
    PRIVACY = "privacy_restricted"
    EXPIRED = "expired_evidence"
    INCOMPLETE = "incomplete_coverage"
    SOURCE = "source_unavailable"
    UNSUPPORTED = "unsupported_telemetry"
    RETENTION = "retention_gap"
    BUDGET = "budget_exhausted"
    IDENTITY = "identity_unresolved"


class Contract(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)


class Retained(Contract):
    """An independently verified evidence binding within the grant's asset scope."""

    id: EvidenceID
    kind: Kind
    observed: AwareDatetime


class Authorization(Contract):
    """Constructed by the trusted authorization boundary, never by a hypothesis."""

    id: Identifier
    revision: int = Field(ge=1, le=2**31 - 1)
    authority: Authority
    hypothesis_id: HypothesisID
    profile: Profile
    since: AwareDatetime
    until: AwareDatetime
    valid_from: AwareDatetime
    expires: AwareDatetime
    requirements: tuple[Kind, ...] = Field(max_length=MAX_OBJECTIVES)
    retained: tuple[Retained, ...] = Field(default=(), max_length=64)
    intelligence_anchor: EvidenceID | None = None
    evidence_anchor: EvidenceID | None = None
    active: bool = True

    @model_validator(mode="after")
    def intervals(self) -> Self:
        if self.since >= self.until or self.valid_from >= self.expires:
            raise ValueError("invalid_authorized_interval")
        if len(set(self.requirements)) != len(self.requirements):
            raise ValueError("duplicate_authorized_requirement")
        if len({item.id for item in self.retained}) != len(self.retained):
            raise ValueError("duplicate_retained_binding")
        if any(not self.since <= item.observed < self.until for item in self.retained):
            raise ValueError("retained_binding_outside_scope")
        retained = {item.id for item in self.retained}
        if any(
            anchor is not None and anchor not in retained
            for anchor in (
                self.intelligence_anchor,
                self.evidence_anchor,
            )
        ):
            raise ValueError("unbound_evidence_anchor")
        if (
            self.intelligence_anchor is not None
            and self.intelligence_anchor == self.evidence_anchor
        ):
            raise ValueError("duplicate_anchor_check")
        return self


class SourceView(Contract):
    """Optional trusted source metadata supplementing Query v1 capabilities."""

    source: SourceName
    revision: Identifier | None = None
    evaluated: AwareDatetime | None = None
    retained_since: AwareDatetime | None = None
    retained_until: AwareDatetime | None = None
    graph_lag_known: bool = False

    @model_validator(mode="after")
    def intervals(self) -> Self:
        if (
            self.retained_since is not None
            and self.retained_until is not None
            and self.retained_since >= self.retained_until
        ):
            raise ValueError("invalid_retention_interval")
        return self


class Policy(Contract):
    version: int = Field(default=1, ge=1, le=2**31 - 1)
    max_steps: int = Field(default=6, ge=1, le=MAX_STEPS)
    max_candidates: int = Field(default=10, ge=1, le=24)
    max_scanned: int = Field(default=256, ge=1, le=100000)
    max_returned: int = Field(default=96, ge=1, le=1024)
    max_intermediate: int = Field(default=2048, ge=1, le=16384)
    max_graph_depth: int = Field(default=1, ge=0, le=3)
    max_nodes: int = Field(default=384, ge=0, le=3072)
    max_edges: int = Field(default=512, ge=0, le=6144)
    max_execution_ms: int = Field(default=1200, ge=1, le=30000)
    max_complexity: int = Field(default=64, ge=1, le=1024)
    max_serialized_bytes: int = Field(default=32768, ge=4096, le=MAX_PLAN_BYTES)
    planning_ms: int = Field(default=200, ge=1, le=2000)
    max_concurrent: int = Field(default=2, ge=1, le=8)
    ttl_seconds: int = Field(default=300, ge=1, le=3600)
    intelligence_age_seconds: int = Field(default=300, ge=1, le=3600)


class Resources(Contract):
    scanned: int = Field(default=0, ge=0)
    returned: int = Field(default=0, ge=0)
    intermediate: int = Field(default=0, ge=0)
    graph_depth: int = Field(default=0, ge=0)
    nodes: int = Field(default=0, ge=0)
    edges: int = Field(default=0, ge=0)
    execution_ms: int = Field(default=0, ge=0)
    complexity: int = Field(default=0, ge=0)


class Objective(Contract):
    kind: Kind
    coverage: Coverage
    evidence: tuple[EvidenceID, ...] = Field(default=(), max_length=16)
    reason: Code


class Snapshot(Contract):
    source: SourceName
    mode: Literal["fresh_single_transaction", "pinned_intelligence"]
    binding: Digest | None = None
    evaluated: AwareDatetime | None = None


class Condition(Contract):
    type: Literal["previous_complete_evidence", "budget_remaining", "identity_still_authorized"]
    step: StepID | None = None
    evidence: EvidenceID | None = None


class Step(Contract):
    id: StepID
    objective: Kind
    purpose: Literal[
        "collect_context",
        "collect_retained_context",
        "verify_retained_anchor",
        "review_intelligence",
    ]
    query: Query
    budget: Budget
    resources: Resources
    dependencies: tuple[StepID, ...] = Field(default=(), max_length=MAX_STEPS)
    preconditions: tuple[Condition, ...] = Field(max_length=4)
    sources: tuple[SourceName, ...] = Field(min_length=1, max_length=3)
    expected: Literal["qualified_observations", "verified_evidence_id", "shareable_assertions"]
    incomplete: Literal["record_gap_and_skip_dependents"] = "record_gap_and_skip_dependents"
    failure: Literal["stop_step_and_skip_dependents"] = "stop_step_and_skip_dependents"
    score: int = Field(ge=0, le=100)
    rationale: tuple[Code, ...] = Field(max_length=8)


class HuntPlan(Contract):
    schema_version: Literal[1] = 1
    query_schema_version: Literal[1] = 1
    id: PlanID
    hypothesis_id: HypothesisID
    hypothesis_revision: int = Field(ge=1, le=2**31 - 1)
    hypothesis_schema_version: Literal[1] = 1
    policy_version: int = Field(ge=1, le=2**31 - 1)
    tenant: Identifier
    entity: Digest
    authorization: Digest
    profile: Profile
    objective: Annotated[str, Field(max_length=160)]
    evaluated: AwareDatetime
    since: AwareDatetime
    until: AwareDatetime
    expires: AwareDatetime
    contrary_evidence: tuple[EvidenceID, ...] = Field(max_length=16)
    benign_explanations: tuple[Code, ...] = Field(max_length=4)
    objectives: tuple[Objective, ...] = Field(max_length=MAX_OBJECTIVES)
    steps: tuple[Step, ...] = Field(max_length=MAX_STEPS)
    resources: Resources
    snapshots: tuple[Snapshot, ...] = Field(max_length=3)
    limitations: tuple[Code, ...] = Field(max_length=24)
    stop: tuple[Code, ...] = Field(max_length=16)
    status: Status


class Report(Contract):
    status: Status
    plan: HuntPlan | None = None
    reasons: tuple[Code, ...] = Field(default=(), max_length=24)
    candidates: int = Field(default=0, ge=0)
    redundant: int = Field(default=0, ge=0)


def canonical(model: BaseModel) -> str:
    return json.dumps(
        model.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )


def digest(data: object) -> str:
    return hashlib.sha256(
        json.dumps(data, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    ).hexdigest()


def _unique(items: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(items)
    if len(result) != len(items):
        raise PlannerError("duplicate_plan_key")
    return result


def load_plan(payload: bytes) -> HuntPlan:
    if not 0 < len(payload) <= MAX_PLAN_BYTES:
        raise PlannerError("plan_byte_capacity")
    try:
        raw = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique)
        if not isinstance(raw, dict) or type(raw.get("schema_version")) is not int:
            raise PlannerError("unsupported_plan_version")
        stack: list[tuple[object, int]] = [(raw, 0)]
        while stack:
            value, depth = stack.pop()
            if depth > 24:  # noqa: PLR2004 - bounded envelope before typed parsing
                raise PlannerError("plan_structure_capacity")
            if isinstance(value, dict):
                stack.extend((item, depth + 1) for item in value.values())
            elif isinstance(value, list):
                stack.extend((item, depth + 1) for item in value)
        return HuntPlan.model_validate_json(payload)
    except (ValidationError, ValueError, RecursionError, OverflowError):
        raise PlannerError("invalid_plan") from None
