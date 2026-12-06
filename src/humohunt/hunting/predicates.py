"""Qualified field projection and strong Kleene logic."""

from enum import StrEnum
from typing import Final, cast

from humohunt.data.model import FieldAvailability, MappingStatus, NormalizedEvent
from humohunt.hunting.model import FieldName, Observation, Predicate, Scalar, utc

_FIELDS: Final[tuple[FieldName, ...]] = (
    "family",
    "code",
    "class_uid",
    "activity_id",
    "dst_port",
    "logon_type",
)
_FAMILIES = frozenset(("windows.sysmon", "windows.security"))
_RESTRICTED = frozenset(("redacted", "removed"))
_PORT_RANGE = 65535


class Truth(StrEnum):
    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"


def fields(event: NormalizedEvent) -> dict[FieldName, tuple[str, Scalar | None]]:
    family = event.source_type if event.source_type in _FAMILIES else "unsupported"
    output: dict[FieldName, tuple[str, Scalar | None]] = {
        "family": ("present", family) if family != "unsupported" else ("unsupported", None),
        "code": ("present", event.event_code) if family != "unsupported" else ("unsupported", None),
    }
    quality, data = event.quality, event.ocsf
    mapped = (
        quality is not None
        and quality.schema_validated
        and quality.mapping_version == 3  # noqa: PLR2004
        and event.mapping is MappingStatus.MAPPED
        and data is not None
    )
    for key in ("class_uid", "activity_id"):
        raw = data.get(key) if mapped and data is not None else None
        output[key] = ("present", raw) if type(raw) is int else ("unsupported", None)
    for name, supported, source_key, section, key in (
        (
            "dst_port",
            (family, event.event_code) == ("windows.sysmon", 3),
            "DestinationPort",
            "dst_endpoint",
            "port",
        ),
        (
            "logon_type",
            family == "windows.security" and event.event_code in (4624, 4625),
            "LogonType",
            "",
            "logon_type_id",
        ),
    ):
        field_name = cast("FieldName", name)
        if not supported:
            output[field_name] = ("unsupported", None)
            continue
        if quality is None or not mapped or data is None:
            output[field_name] = ("unknown", None)
            continue
        status = quality.field_availability.get(source_key, FieldAvailability.UNKNOWN)
        action = quality.field_actions.get(source_key)
        if action is not None:
            output[field_name] = (action if action in _RESTRICTED else "unknown", None)
        elif status is not FieldAvailability.PRESENT:
            output[field_name] = (status.value, None)
        else:
            container = data.get(section) if section else data
            value = container.get(key) if isinstance(container, dict) else None
            output[field_name] = (
                ("present", value)
                if type(value) is int and 0 <= value <= _PORT_RANGE
                else ("invalid", None)
            )
    return output


def evaluate(  # noqa: PLR0911
    expression: Predicate | None,
    available: dict[FieldName, tuple[str, Scalar | None]],
) -> Truth:
    if expression is None:
        return Truth.TRUE
    if expression.op in ("and", "or", "not"):
        child = tuple(evaluate(arg, available) for arg in expression.args)
        if expression.op == "not":
            return {Truth.TRUE: Truth.FALSE, Truth.FALSE: Truth.TRUE, Truth.UNKNOWN: Truth.UNKNOWN}[
                child[0]
            ]
        decided = Truth.FALSE if expression.op == "and" else Truth.TRUE
        if decided in child:
            return decided
        if Truth.UNKNOWN in child:
            return Truth.UNKNOWN
        return Truth.TRUE if expression.op == "and" else Truth.FALSE
    if expression.field is None:
        return Truth.UNKNOWN
    state, actual = available[expression.field]
    if expression.op == "exists" and state == "missing":
        return Truth.FALSE
    if state != "present" or actual is None:
        return Truth.UNKNOWN
    return Truth.TRUE if _compare(expression, actual) else Truth.FALSE


def _compare(expression: Predicate, actual: Scalar) -> bool:  # noqa: PLR0911
    value = expression.value
    match expression.op:
        case "exists":
            return True
        case "eq":
            return actual == value
        case "ne":
            return actual != value
        case "in":
            return actual in expression.values
    if not isinstance(actual, int) or not isinstance(value, int):
        return False
    match expression.op:
        case "lt":
            return actual < value
        case "le":
            return actual <= value
        case "gt":
            return actual > value
        case "ge":
            return actual >= value
    return False


def observation(
    event: NormalizedEvent,
    available: dict[FieldName, tuple[str, Scalar | None]],
) -> Observation:
    family = available["family"][1]
    return Observation(
        event.event_id,
        str(family) if family is not None else "unsupported",
        event.event_code,
        utc(event.event_time),
        event.time_basis.value,
        event.quality.mapping_version if event.quality else None,
        tuple((name, value) for name in _FIELDS if (value := available[name][1]) is not None),
        tuple((name, available[name][0]) for name in _FIELDS),
    )
