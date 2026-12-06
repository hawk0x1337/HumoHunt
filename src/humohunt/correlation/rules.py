"""Bounded declarative sequence compiler."""

from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from humohunt.behavior.features import FeatureKind
from humohunt.detection.rules import FAMILIES, Family

Join = Literal["asset", "process", "account"]
Identifier = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_.-]{0,63}$")]
Text = Annotated[str, Field(min_length=1, max_length=256)]
MAX_DOCUMENT = 128 * 1024
MAX_WINDOW = 600
MAX_REFERENCES = 16


class RuleError(ValueError):
    """Fixed configuration diagnostic."""


class Stage(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    family: Family
    count: int = Field(default=1, ge=1, le=8)
    interpreter: bool = False
    detection: Identifier | None = None
    behavior: FeatureKind | None = None


class Rule(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    id: Identifier
    version: int = Field(ge=1, le=2**31 - 1)
    join: Join
    stages: tuple[Stage, ...] = Field(min_length=2, max_length=6)
    window_seconds: int = Field(ge=1, le=MAX_WINDOW)
    gap_seconds: int = Field(ge=1, le=MAX_WINDOW)
    severity: Literal["informational", "low", "medium", "high"]
    rationale: Text
    enabled: bool = True


class RuleSet(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    schema_version: Literal[1]
    rules: tuple[Rule, ...] = Field(min_length=1, max_length=32)


def load_rules(path: Path) -> RuleSet:
    with path.open("rb") as stream:
        data = stream.read(MAX_DOCUMENT + 1)
    if len(data) > MAX_DOCUMENT:
        raise RuleError("rule_document_limit")
    try:
        return RuleSet.model_validate_json(data)
    except ValidationError:
        raise RuleError("invalid_rule_document") from None


def compile_rules(rules: RuleSet) -> dict[Family, tuple[Rule, ...]]:
    indexed: dict[Family, list[Rule]] = {}
    ids: set[str] = set()
    for rule in sorted(rules.rules, key=lambda item: item.id):
        if rule.id in ids:
            raise RuleError("duplicate_rule")
        ids.add(rule.id)
        if (
            rule.gap_seconds > rule.window_seconds
            or sum(stage.count for stage in rule.stages) > MAX_REFERENCES
        ):
            raise RuleError("sequence_limit")
        for stage in rule.stages:
            family = stage.family
            if family not in FAMILIES:
                raise RuleError("unsupported_family")
            if rule.join == "process" and family[0] != "windows.sysmon":
                raise RuleError("process_join_requires_guid")
            if rule.join == "account" and family not in (
                ("windows.security", 4624),
                ("windows.security", 4625),
            ):
                raise RuleError("account_join_requires_target_sid")
            if stage.interpreter and family not in (
                ("windows.sysmon", 1),
                ("windows.security", 4688),
            ):
                raise RuleError("invalid_interpreter_stage")
        if rule.enabled:
            for family in dict.fromkeys(stage.family for stage in rule.stages):
                indexed.setdefault(family, []).append(rule)
    return {family: tuple(items) for family, items in indexed.items()}
