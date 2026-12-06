"""Investigation v1 lifecycle and sanitized report."""

from enum import StrEnum
from typing import Annotated, Literal

from pydantic import AwareDatetime, Field

from humohunt.hunt_planner.model import (
    Contract,
    Kind,
    Objective,
    Resources,
    canonical,
)
from humohunt.hunting.model import Completion
from humohunt.hypothesis.model import Profile


class State(StrEnum):
    CREATED = "created"
    VALIDATED = "validated"
    RUNNING = "running"
    WAITING_FOR_SOURCE = "waiting_for_source"
    PARTIAL = "partial"
    COMPLETED = "completed"
    BUDGET_EXHAUSTED = "budget_exhausted"
    CANCELLED = "cancelled"
    FAILED = "failed"
    INVALIDATED = "invalidated"
    EXPIRED = "expired"


TRANSITIONS = {
    State.CREATED: frozenset(
        {
            State.VALIDATED,
            State.WAITING_FOR_SOURCE,
            State.INVALIDATED,
            State.EXPIRED,
            State.FAILED,
            State.CANCELLED,
            State.BUDGET_EXHAUSTED,
        }
    ),
    State.VALIDATED: frozenset({State.RUNNING}),
    State.RUNNING: frozenset(
        {
            State.WAITING_FOR_SOURCE,
            State.PARTIAL,
            State.COMPLETED,
            State.BUDGET_EXHAUSTED,
            State.CANCELLED,
            State.FAILED,
            State.INVALIDATED,
            State.EXPIRED,
        }
    ),
}
TERMINAL = frozenset(State) - TRANSITIONS.keys()


class Policy(Contract):
    version: Literal[1] = 1
    concurrent: int = Field(default=4, ge=2, le=8)
    per_tenant: int = Field(default=1, ge=1, le=4)
    query_attempts: int = Field(default=12, ge=1, le=24)
    pages_per_step: int = Field(default=3, ge=1, le=8)
    evidence_ids: int = Field(default=96, ge=1, le=256)
    duration_ms: int = Field(default=2000, ge=1, le=30000)
    report_bytes: int = Field(default=65536, ge=4096, le=131072)


class Evidence(Contract):
    evidence_id: str
    observation_time: str | None
    origins: tuple["Origin", ...]


class Origin(Contract):
    step_id: str
    query_id: str
    snapshots: tuple[tuple[str, str], ...]
    availability: tuple[tuple[str, str], ...] = ()
    mapping_version: int | None = None
    time_basis: str | None = None
    role: Literal["observation", "opposing_context", "intelligence_context"] = "observation"


class StepRecord(Contract):
    step_id: str
    expected: str
    outcome: str
    completion: Completion | None = None
    attempts: int = 0
    scanned: int = 0
    returned: int = 0
    snapshots: tuple[tuple[str, str], ...] = ()
    limitations: tuple[str, ...] = ()
    reason: str | None = None
    execution_plan_id: str | None = None
    evaluation_time: AwareDatetime | None = None


class Report(Contract):
    schema_version: Literal[1] = 1
    execution_policy_version: Literal[1] = 1
    investigation_id: str
    plan_id: str
    plan_version: Literal[1] = 1
    hypothesis_id: str
    hypothesis_revision: int
    planning_policy_version: int
    profile: Profile
    tenant: str
    entity: str
    since: AwareDatetime
    until: AwareDatetime
    authorization_binding: str
    objective: Annotated[str, Field(max_length=160)]
    expected: tuple[Objective, ...]
    input_findings: tuple[str, ...]
    steps: tuple[StepRecord, ...]
    evidence: tuple[Evidence, ...]
    unresolved: tuple[Kind, ...]
    limitations: tuple[str, ...]
    reserved: Resources
    query_attempts: int
    records_scanned: int
    records_returned: int
    adaptation_rounds: int = 0
    cursor_restarts: int = 0
    charged: Resources = Resources()
    state: State
    reason: str
    assessment: Literal["unresolved"] = "unresolved"
    regeneration_requested: bool = False

    def export(self) -> str:
        return canonical(self)
