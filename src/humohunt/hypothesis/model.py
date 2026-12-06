"""Versioned hypothesis, policy and lifecycle contracts."""

import json
from dataclasses import asdict, dataclass
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from humohunt.hunting.model import Query


class HypothesisError(RuntimeError):
    """Fixed diagnostics. Input text is excluded."""


class Profile(StrEnum):
    INTERPRETER = "interpreter"
    NETWORK = "network"
    ACCESS = "process_access"
    AUTH = "authentication"
    FILE = "file_creation"
    AUDIT = "audit_log"
    BEHAVIOR = "behavior_with_detection"
    BASELINE = "historical_deviation"
    SEQUENCE = "correlated_sequence"
    INTELLIGENCE = "intelligence_context"


class State(StrEnum):
    PENDING_EVIDENCE = "pending_evidence"
    READY_FOR_PLANNING = "ready_for_planning"
    DEFERRED = "deferred"
    EXPIRED = "expired"
    SUPERSEDED = "superseded"
    INVALIDATED = "invalidated"


class Availability(StrEnum):
    AVAILABLE = "available"
    MISSING = "missing"
    UNSUPPORTED = "unsupported"
    RESTRICTED = "privacy_restricted"
    EXPIRED = "expired"
    UNAVAILABLE = "source_unavailable"
    INCOMPLETE = "incomplete_coverage"
    AMBIGUOUS = "ambiguous_identity"


class Disposition(StrEnum):
    GENERATED = "generated"
    UPDATED = "updated"
    DUPLICATE = "duplicate"
    NO_CANDIDATE = "no_candidate"
    REJECTED = "rejected"
    DEGRADED = "degraded"


class Policy(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    version: int = Field(default=1, ge=1, le=2**31 - 1)
    max_active: int = Field(default=2048, ge=1, le=16384)
    max_per_tenant: int = Field(default=2048, ge=1, le=16384)
    max_per_entity: int = Field(default=64, ge=1, le=512)
    max_candidates: int = Field(default=12, ge=1, le=32)
    max_support: int = Field(default=16, ge=2, le=64)
    max_requirements: int = Field(default=4, ge=1, le=8)
    max_pending_requirements: int = Field(default=4096, ge=1, le=65536)
    max_history: int = Field(default=128, ge=1, le=1024)
    max_input_events: int = Field(default=32, ge=1, le=64)
    max_input_findings: int = Field(default=16, ge=1, le=64)
    lifetime_seconds: int = Field(default=3600, ge=60, le=86400)
    bucket_seconds: int = Field(default=900, ge=60, le=3600)
    max_age_seconds: int = Field(default=86400, ge=60, le=604800)
    diversity_bonus: int = Field(default=2, ge=0, le=8)
    contradiction_penalty: int = Field(default=2, ge=0, le=8)
    allow_objectives: bool = False


@dataclass(frozen=True)
class Requirement:
    kind: str
    availability: Availability
    query: Query | None = None
    evidence_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class Contradiction:
    reason: str
    evidence_ids: tuple[str, ...]


@dataclass(frozen=True)
class Hypothesis:
    identifier: str
    profile: Profile
    template_id: str
    template_version: int
    policy_version: int
    tenant: str
    entity_id: str
    start: str
    end: str
    proposition: str
    support: tuple[str, ...]
    findings: tuple[str, ...]
    contradictions: tuple[Contradiction, ...]
    requirements: tuple[Requirement, ...]
    limitations: tuple[str, ...]
    attack: tuple[str, ...]
    priority: int
    rationale: tuple[str, ...]
    state: State
    created: str
    evaluated: str
    expires: str
    related_entities: tuple[str, ...] = ()
    revision: int = 1
    schema_version: int = 1


@dataclass(frozen=True)
class Result:
    disposition: Disposition
    hypotheses: tuple[Hypothesis, ...] = ()
    reasons: tuple[str, ...] = ()


def serialize(hypothesis: Hypothesis) -> str:
    data = asdict(hypothesis)
    for requirement in data["requirements"]:
        query = requirement["query"]
        if query is not None:
            requirement["query"] = query.model_dump(mode="json")
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
