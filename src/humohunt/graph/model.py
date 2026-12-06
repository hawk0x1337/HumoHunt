"""Evidence graph version 1 public value types."""

import hashlib
import json
from dataclasses import dataclass
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class NodeKind(StrEnum):
    TENANT = "tenant"
    ASSET = "asset"
    BOOT = "boot"
    ACCOUNT = "account"
    PROCESS = "process"
    FILE = "file_observation"
    DESTINATION = "network_destination"
    DNS = "dns_observation"
    EVIDENCE = "evidence"
    DETECTION = "detection"
    BEHAVIOR = "behavior"
    BASELINE = "baseline_assessment"
    CORRELATION = "correlation"


class Relation(StrEnum):
    OBSERVED_ON = "observed_on"
    ASSOCIATED_WITH = "associated_with"
    PARENT_OF = "parent_of"
    ACCESSED_PROCESS = "accessed_process"
    CREATED_FILE = "created_file"
    CONNECTED_TO = "connected_to"
    QUERIED_DOMAIN = "queried_domain"
    SUPPORTS_FINDING = "supports_finding"
    PART_OF_SEQUENCE = "part_of_sequence"


class GraphError(RuntimeError):
    """Fixed reason code. No input-derived text."""


class Limits(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")

    nodes: int = Field(default=500_000, ge=1, le=2_000_000)
    edges: int = Field(default=900_000, ge=1, le=4_000_000)
    degree: int = Field(default=200_000, ge=1, le=500_000)
    database_pages: int = Field(default=131072, ge=32, le=524288)


class QueryLimits(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")

    depth: int = Field(default=2, ge=0, le=8)
    nodes: int = Field(default=128, ge=1, le=4096)
    edges: int = Field(default=256, ge=1, le=8192)
    results: int = Field(default=128, ge=1, le=4096)
    milliseconds: int = Field(default=100, ge=1, le=5000)


@dataclass(frozen=True)
class Node:
    id: str
    kind: NodeKind
    reference: str | None = None


@dataclass(frozen=True)
class Provenance:
    evidence_id: str
    family: str
    event_code: int
    mapping_version: int | None
    event_time: str
    time_quality: str
    clock_uncertain: bool
    identity_quality: str
    limitations: tuple[str, ...]


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    relation: Relation
    evidence_id: str
    derivation_version: int = 1
    inference: str = "scoped_derivation"
    stage: int = 0


@dataclass(frozen=True)
class Traversal:
    nodes: tuple[Node, ...]
    edges: tuple[Edge, ...]
    incomplete: bool
    reason: str | None
    path: tuple[str, ...] = ()
    schema_version: int = 1


def canonical(value: object) -> str:
    return json.dumps(
        value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
    )


def digest(value: object) -> str:
    return hashlib.sha256(canonical(value).encode("ascii")).hexdigest()
