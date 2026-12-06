"""Counter-Hypothesis v1 reports and independently reviewed observations."""

import json
from enum import StrEnum
from typing import Literal

from pydantic import AwareDatetime, Field

from humohunt.evidence_qualification.model import Qualification
from humohunt.hunt_planner.model import Contract, EvidenceID, Kind, Resources, canonical
from humohunt.hypothesis.model import Profile


class Category(StrEnum):
    ORIGINAL = "original"
    ADMINISTRATION = "administration"
    AUTOMATION = "automation"
    APPLICATION = "expected_application"
    WORKLOAD = "historical_change"
    TELEMETRY = "telemetry_limitation"
    ATTRIBUTION = "ambiguous_attribution"
    INTELLIGENCE = "intelligence_limitation"
    COINCIDENCE = "coincidental_sequence"
    MALICIOUS = "potentially_malicious"


class Status(StrEnum):
    SUPPORTED = "supported"
    CONTRADICTED = "contradicted"
    MIXED_EVIDENCE = "mixed_evidence"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    UNRESOLVED = "unresolved"
    DEGRADED_CONTEXT = "degraded_context"


class Policy(Contract):
    version: Literal[1] = 1
    concurrent: int = Field(default=4, ge=1, le=8)
    max_evidence: int = Field(default=64, ge=1, le=128)
    max_follow_up_steps: int = Field(default=2, ge=1, le=4)
    max_total_attempts: int = Field(default=12, ge=1, le=24)
    duration_ms: int = Field(default=1500, ge=1, le=5000)
    report_bytes: int = Field(default=32768, ge=4096, le=65536)


class Review(Contract):
    """An independent scoped appraisal supplied through the trusted review boundary."""

    hypothesis_id: str
    hypothesis_revision: int
    category: Category
    evidence_id: EvidenceID
    requirement: Kind
    query_id: str
    snapshots: tuple[tuple[str, str], ...] = Field(min_length=1, max_length=3)
    direction: Literal["supports", "contradicts"]


class Reference(Contract):
    evidence_id: EvidenceID
    observation_time: AwareDatetime | None
    investigation_id: str
    query_id: str
    snapshots: tuple[tuple[str, str], ...]


class Proposition(Contract):
    id: str
    category: Category
    proposition: str
    assessment: Status
    supporting: tuple[EvidenceID, ...]
    contradicting: tuple[EvidenceID, ...]
    nondiscriminating: tuple[EvidenceID, ...]
    required_observations: tuple[Kind, ...]
    rationale: tuple[str, ...]


class Report(Contract):
    schema_version: Literal[1] = 1
    reasoning_policy_version: Literal[1] = 1
    id: str
    hypothesis_id: str
    hypothesis_revision: int
    tenant: str
    entity: str
    since: AwareDatetime
    until: AwareDatetime
    profile: Profile
    propositions: tuple[Proposition, ...]
    evidence: tuple[Reference, ...]
    qualified_reviews: tuple[Review, ...]
    shared_dependencies: tuple[EvidenceID, ...]
    possible_opposition: tuple[EvidenceID, ...]
    objectives: tuple[Kind, ...]
    visibility: tuple[str, ...]
    original_reservation: Resources
    original_attempts: int
    records_scanned: int
    records_returned: int
    follow_up_reservation: Resources = Resources()
    follow_up_attempts: int = 0
    follow_up_reason: str = "not_requested"
    qualifications: tuple[Qualification, ...] = ()

    def export(self) -> str:
        if self.qualifications:
            return canonical(self)
        return json.dumps(
            self.model_dump(mode="json", exclude={"qualifications"}),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
