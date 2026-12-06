"""Privacy-aware categorical and count observations from normalized evidence."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

from humohunt.data.model import FieldAvailability, MappingStatus, NormalizedEvent
from humohunt.privacy import MASK


class FeatureKind(StrEnum):
    EXECUTION = "execution"
    INTERPRETER = "interpreter"
    PROCESS_ACCESS = "process_access"
    NETWORK = "network"
    DNS = "dns"
    FILE_CREATE = "file_create"
    AUTH_FAILURE = "auth_failure"


@dataclass(frozen=True)
class Feature:
    kind: FeatureKind
    category: int | None = None


@dataclass(frozen=True)
class Observations:
    features: tuple[Feature, ...] = ()
    limitations: tuple[str, ...] = ()


_FAMILIES = {
    ("windows.sysmon", 1): FeatureKind.EXECUTION,
    ("windows.security", 4688): FeatureKind.EXECUTION,
    ("windows.sysmon", 10): FeatureKind.PROCESS_ACCESS,
    ("windows.sysmon", 3): FeatureKind.NETWORK,
    ("windows.sysmon", 22): FeatureKind.DNS,
    ("windows.sysmon", 11): FeatureKind.FILE_CREATE,
    ("windows.security", 4625): FeatureKind.AUTH_FAILURE,
}
_INTERPRETERS = frozenset({"powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "cmd.exe"})
_FIELD_STATES = frozenset(
    {
        FieldAvailability.MISSING,
        FieldAvailability.INVALID,
        FieldAvailability.REDACTED,
        FieldAvailability.REMOVED,
        FieldAvailability.UNSUPPORTED,
        FieldAvailability.UNKNOWN,
    }
)


def _field(event: NormalizedEvent, source_field: str, *path: str) -> tuple[object, str | None]:
    quality = event.quality
    if quality:
        status = quality.field_availability.get(source_field)
        if status in _FIELD_STATES:
            return None, f"{source_field}:{status}"
        action = quality.field_actions.get(source_field)
        if action in ("invalid", "removed", "redacted"):
            return None, f"{source_field}:{action}"
    value: object = event.ocsf
    for name in path:
        value = value.get(name) if isinstance(value, dict) else None
    if value == MASK:
        return None, f"{source_field}:redacted"
    if value is None:
        return None, f"{source_field}:unknown"
    return value, None


def _categorical(
    event: NormalizedEvent,
    kind: Literal[FeatureKind.NETWORK, FeatureKind.DNS],
) -> Observations:
    if kind is FeatureKind.NETWORK:
        source_field = "DestinationPort"
        value, reason = _field(event, source_field, "dst_endpoint", "port")
        if type(value) is int and 0 <= value <= 65535:  # noqa: PLR2004 - transport port
            return Observations((Feature(kind, value),))
    else:
        source_field = "QueryName"
        value, reason = _field(event, source_field, "query", "hostname")
        if isinstance(value, str) and 1 <= len(value) <= 253:  # noqa: PLR2004 - DNS text ceiling
            # Retain a length bucket, never the DNS query text.
            return Observations((Feature(kind, (len(value) - 1) // 32),))
    # The qualified event still supports a count. Its unavailable category is explicit.
    return Observations((Feature(kind),), (reason or f"{source_field}:invalid",))


def extract(event: NormalizedEvent) -> Observations:  # noqa: PLR0911
    quality = event.quality
    if quality and "unsupported_source_version" in quality.flags:
        return Observations(limitations=("unsupported_source_version",))
    if event.mapping is not MappingStatus.MAPPED or event.ocsf is None:
        return Observations(limitations=("unmapped_event",))
    if quality is None or not quality.schema_validated or quality.mapping_version != 3:  # noqa: PLR2004
        return Observations(limitations=("unqualified_projection",))
    kind = _FAMILIES.get((event.source_type, event.event_code))
    if kind is None:
        return Observations(limitations=("unsupported_family",))
    if kind in (FeatureKind.NETWORK, FeatureKind.DNS):
        return _categorical(event, kind)
    if kind is FeatureKind.EXECUTION:
        field = "Image" if event.source_type == "windows.sysmon" else "NewProcessName"
        value, reason = _field(event, field, "process", "name")
        if isinstance(value, str) and len(value) <= 256:  # noqa: PLR2004 - bounded basename
            if value.casefold() in _INTERPRETERS:
                return Observations((Feature(kind), Feature(FeatureKind.INTERPRETER)))
            return Observations((Feature(kind),))
        return Observations((Feature(kind),), (reason or f"{field}:invalid",))
    return Observations((Feature(kind),))
