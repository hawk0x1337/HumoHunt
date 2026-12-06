"""Scoped identity primitives for already sanitized observations."""

import re
from dataclasses import dataclass
from typing import Literal

from humohunt.data.windows.values import guid

EntityKind = Literal["host", "process", "user", "session", "file", "endpoint", "dns"]
_SID = re.compile(r"S-1-[0-9]{1,15}(?:-[0-9]{1,10}){1,15}", re.IGNORECASE)
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")


@dataclass(frozen=True)
class EntityIdentity:
    status: Literal["observed", "ambiguous", "unresolved"]
    key: tuple[str, ...] | None = None


def identify(
    kind: EntityKind,
    value: str | None,
    *,
    scope: str | None = None,
    epoch: str | None = None,
) -> EntityIdentity:
    """Scope is an externally established identifier, never an inferred host name."""
    if not value:
        return EntityIdentity("unresolved")
    if kind == "process" and scope and (identifier := guid(value)):
        return EntityIdentity("observed", (kind, scope, identifier))
    if kind == "user" and scope and _SID.fullmatch(value):
        return EntityIdentity("observed", (kind, scope, value.upper()))
    if kind == "session" and scope and epoch and re.fullmatch(r"0x[0-9a-f]{1,16}", value):
        return EntityIdentity("observed", (kind, scope, epoch, value))
    if kind == "file" and _SHA256.fullmatch(value):
        return EntityIdentity("observed", ("file_content", value.lower()))
    return EntityIdentity("ambiguous")
