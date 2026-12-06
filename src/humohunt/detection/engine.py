"""Offline evaluation and stable evidence-linked findings."""

import hashlib
import json
import operator
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import cast

from humohunt.data.model import FieldAvailability, MappingStatus, NormalizedEvent
from humohunt.detection.rules import (
    FIELDS,
    MAX_TEXT,
    CompiledRule,
    Condition,
    Family,
    RuleError,
    RuleSet,
    Scalar,
    compile_rules,
)
from humohunt.privacy import MASK

CONTRACT_VERSION = 1
_SOURCE_FIELDS = {
    "command_line": "CommandLine",
    "access_mask": "GrantedAccess",
    "destination_port": "DestinationPort",
    "file_name": "TargetFilename",
    "query_name": "QueryName",
}
_BLOCKED = {
    FieldAvailability.REMOVED,
    FieldAvailability.REDACTED,
    FieldAvailability.INVALID,
    FieldAvailability.UNSUPPORTED,
    FieldAvailability.UNKNOWN,
    FieldAvailability.MISSING,
}
_INTEGER_FIELDS = {"access_mask", "destination_port", "status"}
_NUMERIC = {"lt": operator.lt, "le": operator.le, "gt": operator.gt, "ge": operator.ge}


class Outcome(StrEnum):
    MATCH = "match"
    NO_MATCH = "no_match"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Finding:
    schema_version: int
    finding_id: str
    rule_id: str
    rule_version: int
    evidence_id: str
    tenant_id: str
    event_time: datetime
    outcome: Outcome
    matched_conditions: tuple[int, ...]
    limitations: tuple[str, ...]
    severity: str
    rationale: str
    attack: tuple[str, ...]


@dataclass(frozen=True)
class Evaluation:
    rule_id: str
    rule_version: int
    outcome: Outcome
    limitations: tuple[str, ...]
    finding: Finding | None = None


def _field(event: NormalizedEvent, field: str) -> tuple[Scalar | None, str | None]:  # noqa: PLR0911
    source_field = _SOURCE_FIELDS.get(field)
    if field == "process_name":
        source_field = "NewProcessName" if event.source_type == "windows.security" else "Image"
    if event.quality is not None and source_field is not None:
        state = event.quality.field_availability.get(source_field)
        if state in _BLOCKED:
            return None, f"{field}:{state}"
        action = event.quality.field_actions.get(source_field)
        if action in ("invalid", "removed", "redacted"):
            return None, f"{field}:{action}"
    value: object = event.ocsf
    for key in FIELDS[field]:
        value = value.get(key) if isinstance(value, dict) else None
    if value == MASK:
        return None, f"{field}:redacted"
    if value is None:
        return None, f"{field}:missing"
    if isinstance(value, str) and len(value) > MAX_TEXT:
        return None, f"{field}:value_limit"
    if type(value) is not (int if field in _INTEGER_FIELDS else str):
        return None, f"{field}:invalid"
    return cast("Scalar", value), None


def _equal(a: Scalar, b: Scalar) -> bool:
    return type(a) is type(b) and a == b


def _condition(condition: Condition, value: Scalar) -> bool | None:  # noqa: PLR0911
    op, target = condition.op, condition.value
    if op == "exists":
        return True
    if op == "in" and isinstance(target, tuple):
        return any(_equal(value, item) for item in target)
    if op in ("eq", "ne") and target is not None and not isinstance(target, tuple):
        return (
            (value == target if op == "eq" else value != target)
            if type(value) is type(target)
            else None
        )
    if op in _NUMERIC and type(value) in (int, float) and type(target) in (int, float):
        return bool(_NUMERIC[op](cast("int | float", value), cast("int | float", target)))
    if isinstance(value, str) and isinstance(target, str):
        if op == "contains":
            return target in value
        if op == "prefix":
            return value.startswith(target)
        if op == "suffix":
            return value.endswith(target)
        if op == "glob":
            prefix, suffix = target.split("*", 1)
            return (
                len(value) >= len(prefix) + len(suffix)
                and value.startswith(prefix)
                and value.endswith(suffix)
            )
    return None


def _combine(left: bool | None, right: bool | None, *, conjunction: bool) -> bool | None:
    decisive = not conjunction
    if left is decisive or right is decisive:
        return decisive
    return conjunction if left is not None and right is not None else None


def _evaluate(event: NormalizedEvent, compiled: CompiledRule) -> Evaluation:
    rule = compiled.definition
    quality = event.quality
    if (
        event.mapping != MappingStatus.MAPPED
        or event.ocsf is None
        or (quality is not None and "unsupported_source_version" in quality.flags)
    ):
        unavailable = (
            "unsupported_source_version"
            if quality and "unsupported_source_version" in quality.flags
            else "unmapped_event"
        )
        return Evaluation(rule.id, rule.version, Outcome.UNKNOWN, (unavailable,))
    if quality is None or not quality.schema_validated or quality.mapping_version != 3:  # noqa: PLR2004
        return Evaluation(rule.id, rule.version, Outcome.UNKNOWN, ("unqualified_projection",))
    limits = set(quality.flags) & {
        "source_version_unverified",
        "source_version_unknown",
        "source_times_disagree",
        "event_after_collection",
    }
    if quality.clock_uncertain:
        limits.add("clock_uncertain")
    fields = {field: _field(event, field) for field in compiled.required}
    required_limits = {reason for _, reason in fields.values() if reason is not None}
    if required_limits:
        return Evaluation(
            rule.id, rule.version, Outcome.UNKNOWN, tuple(sorted(limits | required_limits))
        )
    stack: list[bool | None] = []
    matched: list[int] = []
    for index, instruction in enumerate(rule.expression):
        if isinstance(instruction, Condition):
            if instruction.field not in fields:
                fields[instruction.field] = _field(event, instruction.field)
            value, reason = fields[instruction.field]
            result = _condition(instruction, value) if value is not None else None
            if result is None:
                limits.add(reason or f"{instruction.field}:type_mismatch")
            elif result:
                matched.append(index)
            stack.append(result)
        elif instruction == "not":
            value_on_stack = stack.pop()
            stack.append(None if value_on_stack is None else not value_on_stack)
        else:
            right, left = stack.pop(), stack.pop()
            stack.append(_combine(left, right, conjunction=instruction == "and"))
    limitations = tuple(sorted(limits))
    result = stack[0]
    if result is not True:
        return Evaluation(
            rule.id,
            rule.version,
            Outcome.UNKNOWN if result is None else Outcome.NO_MATCH,
            limitations,
        )
    identity = json.dumps(
        [CONTRACT_VERSION, event.tenant_id, event.event_id, rule.id, rule.version],
        ensure_ascii=True,
        separators=(",", ":"),
    )
    finding = Finding(
        CONTRACT_VERSION,
        "finding_" + hashlib.sha256(identity.encode("ascii")).hexdigest(),
        rule.id,
        rule.version,
        event.event_id,
        event.tenant_id,
        event.event_time,
        Outcome.MATCH,
        tuple(matched),
        limitations,
        rule.severity,
        rule.description,
        rule.attack,
    )
    return Evaluation(rule.id, rule.version, Outcome.MATCH, limitations, finding)


class Detector:
    """A compiled snapshot. Construct a replacement before swapping at the caller boundary."""

    def __init__(self, rules: RuleSet) -> None:
        self._index = compile_rules(rules)
        self._rules = {rule.id: rule for rule in rules.rules}

    def replacement(self, rules: RuleSet) -> "Detector":
        candidate = Detector(rules)
        for rule_id, rule in candidate._rules.items():
            previous = self._rules.get(rule_id)
            if (
                previous is not None
                and previous.version == rule.version
                and (
                    previous.model_dump(exclude={"enabled"}) != rule.model_dump(exclude={"enabled"})
                )
            ):
                raise RuleError("rule_version_conflict")
        return candidate

    def evaluate(self, event: NormalizedEvent) -> tuple[Evaluation, ...]:
        family = cast("Family", (event.source_type, event.event_code))
        return tuple(_evaluate(event, rule) for rule in self._index.get(family, ()))

    def stream(
        self, events: Iterable[NormalizedEvent]
    ) -> Iterator[tuple[NormalizedEvent, tuple[Evaluation, ...]]]:
        for event in events:
            yield event, self.evaluate(event)
