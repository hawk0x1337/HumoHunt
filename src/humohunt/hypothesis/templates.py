"""Finite declarative catalog. Text and requirements are code-owned."""

import json
from dataclasses import dataclass
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from humohunt.hunting.templates import EventTemplate
from humohunt.hypothesis.model import HypothesisError, Profile

MAX_BYTES = 8192


class Template(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    id: Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,47}$")]
    profile: Profile
    version: Literal[1] = 1
    impact: int = Field(default=3, ge=1, le=5)


class Catalog(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    schema_version: Literal[1] = 1
    templates: tuple[Template, ...] = Field(min_length=1, max_length=16)

    @model_validator(mode="after")
    def unique_profiles(self) -> "Catalog":
        if len({item.id for item in self.templates}) != len(self.templates) or len(
            {item.profile for item in self.templates}
        ) != len(self.templates):
            raise ValueError("duplicate_template")
        return self


@dataclass(frozen=True)
class Content:
    proposition: str
    requirements: tuple[EventTemplate, ...]


CONTENT = {
    Profile.INTERPRETER: Content(
        "Did interpreter execution serve an authorized task on this asset?", ("process_execution",)
    ),
    Profile.NETWORK: Content(
        "Was network activity associated with an expected workload on this asset?",
        ("network_activity",),
    ),
    Profile.ACCESS: Content(
        "Was the observed process access consistent with an authorized tool on this asset?",
        ("process_access", "process_execution"),
    ),
    Profile.AUTH: Content(
        "Were the observed authentication failures explained by expected account activity?",
        ("authentication",),
    ),
    Profile.FILE: Content(
        "Was the observed script file creation part of authorized deployment or user activity?",
        ("file_creation", "process_execution"),
    ),
    Profile.AUDIT: Content(
        "Was log clearing consistent with authorized maintenance on this asset?",
        ("audit_log_clearing", "authentication"),
    ),
    Profile.BEHAVIOR: Content(
        "Does the detected observation and its associated activity window warrant investigation?",
        ("process_execution", "network_activity"),
    ),
    Profile.BASELINE: Content(
        "Can an expected workload change explain the reviewed historical deviation?",
        ("process_execution", "authentication"),
    ),
    Profile.SEQUENCE: Content(
        "Can authorized activity account for the observed correlated sequence on this asset?",
        ("process_execution", "network_activity"),
    ),
    Profile.INTELLIGENCE: Content(
        "Does local context explain the reviewed intelligence overlap on this asset?",
        ("network_activity",),
    ),
}

DEFAULT = Catalog(
    templates=tuple(
        Template(
            id=profile.value.replace("_", "-"),
            profile=profile,
            impact=4 if profile in (Profile.ACCESS, Profile.AUDIT, Profile.SEQUENCE) else 3,
        )
        for profile in Profile
    )
)


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise HypothesisError("duplicate_template_key")
    return data


def load_catalog(payload: bytes) -> Catalog:
    if not 0 < len(payload) <= MAX_BYTES:
        raise HypothesisError("template_size")
    try:
        raw = json.loads(payload, object_pairs_hook=_unique)
        if not isinstance(raw, dict) or type(raw.get("schema_version", 1)) is not int:
            raise HypothesisError("unsupported_template_version")
        return Catalog.model_validate_json(payload)
    except (ValidationError, ValueError, RecursionError):
        raise HypothesisError("invalid_template") from None
