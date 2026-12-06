"""Versioned declarative rule input with bounded postfix expressions."""

import math
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

MAX_RULE_BYTES = 256 * 1024
MAX_TEXT = 4096
FIELDS = {
    "process_name": ("process", "name"),
    "command_line": ("process", "cmd_line"),
    "access_mask": ("actual_permissions",),
    "destination_port": ("dst_endpoint", "port"),
    "file_name": ("file", "name"),
    "status": ("status_id",),
    "query_name": ("query", "hostname"),
    "log_name": ("log_name",),
}
Family = tuple[Literal["windows.security", "windows.sysmon"], int]
FAMILIES = frozenset(
    [("windows.security", code) for code in (1102, 4624, 4625, 4688, 4689)]
    + [("windows.sysmon", code) for code in (1, 3, 5, 10, 11, 22)]
)
Scalar = str | int | float | bool
Boolean = Literal["and", "or", "not"]
Text = Annotated[str, Field(min_length=1, max_length=256)]
Identifier = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_.-]{0,63}$")]


class RuleError(ValueError):
    """A fixed diagnostic code that never embeds untrusted input."""


class Condition(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    field: str
    op: Literal[
        "eq", "ne", "exists", "contains", "prefix", "suffix", "glob", "lt", "le", "gt", "ge", "in"
    ]
    value: Scalar | tuple[Scalar, ...] | None = None

    @model_validator(mode="after")
    def _check(self) -> "Condition":
        if self.field not in FIELDS:
            raise ValueError("unknown_field")
        value = self.value
        if self.op == "exists":
            if value is not None:
                raise ValueError("exists_has_operand")
            return self
        if self.op == "in":
            if not isinstance(value, tuple) or not 1 <= len(value) <= 16:  # noqa: PLR2004
                raise ValueError("invalid_members")
        elif value is None or isinstance(value, tuple):
            raise ValueError("scalar_required")
        for item in value if isinstance(value, tuple) else (value,):
            if isinstance(item, str) and not 1 <= len(item) <= 256:  # noqa: PLR2004
                raise ValueError("invalid_literal_length")
            if type(item) in (int, float) and (abs(item) > 2**53 or not math.isfinite(item)):  # type: ignore[arg-type]
                raise ValueError("invalid_numeric_literal")
        if self.op in ("contains", "prefix", "suffix", "glob") and not isinstance(value, str):
            raise ValueError("text_required")
        if self.op == "glob" and isinstance(value, str) and (value.count("*") != 1 or value == "*"):
            raise ValueError("one_anchored_wildcard_required")
        if self.op in ("lt", "le", "gt", "ge") and type(value) not in (int, float):
            raise ValueError("number_required")
        return self


class Rule(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    id: Identifier
    version: Annotated[int, Field(ge=1, le=2**31 - 1)]
    name: Text
    description: Text
    severity: Literal["informational", "low", "medium", "high", "critical"]
    families: tuple[Family, ...] = Field(min_length=1, max_length=11)
    required: tuple[str, ...] = Field(default=(), max_length=8)
    expression: tuple[Condition | Boolean, ...] = Field(min_length=1, max_length=32)
    attack: tuple[Annotated[str, Field(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")], ...] = Field(
        default=(), max_length=8
    )
    provenance: Text
    enabled: bool = True


class RuleSet(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    schema_version: Literal[1]
    rules: tuple[Rule, ...] = Field(min_length=1, max_length=64)


@dataclass(frozen=True)
class CompiledRule:
    definition: Rule
    required: tuple[str, ...]


def load_rules(path: Path) -> RuleSet:
    with path.open("rb") as stream:
        data = stream.read(MAX_RULE_BYTES + 1)
    if len(data) > MAX_RULE_BYTES:
        raise RuleError("rule_file_limit")
    try:
        return RuleSet.model_validate_json(data)
    except ValidationError:
        raise RuleError("invalid_rule_document") from None


def compile_rules(rules: RuleSet) -> dict[Family, tuple[CompiledRule, ...]]:  # noqa: PLR0912
    indexed: dict[Family, list[CompiledRule]] = {}
    ids: set[str] = set()
    for rule in sorted(rules.rules, key=lambda item: item.id):
        if rule.id in ids:
            raise RuleError("duplicate_rule_id")
        ids.add(rule.id)
        if set(rule.families) - FAMILIES or len(set(rule.families)) != len(rule.families):
            raise RuleError("invalid_event_family")
        if set(rule.required) - FIELDS.keys():
            raise RuleError("unknown_required_field")
        depth = 0
        for instruction in rule.expression:
            if isinstance(instruction, Condition):
                depth += 1
            elif instruction == "not":
                if depth < 1:
                    raise RuleError("invalid_expression")
            else:
                if depth < 2:  # noqa: PLR2004 - binary operator
                    raise RuleError("invalid_expression")
                depth -= 1
        if depth != 1:
            raise RuleError("invalid_expression")
        if rule.enabled:
            compiled = CompiledRule(rule, tuple(sorted(set(rule.required))))
            for family in rule.families:
                indexed.setdefault(family, []).append(compiled)
    return {family: tuple(items) for family, items in indexed.items()}
