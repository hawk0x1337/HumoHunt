"""
Value normalization for Windows event fields, driven by what real collectors emit (OTRF datasets):

- placeholders meaning "no value": ``-``, empty, ``<unknown process>``, the all-zero GUID;
- the same identifier in different radix: Security ``NewProcessId="0x1a74"`` vs Sysmon
  ``ProcessId="6772"`` (both 6772) — normalized to int so processes correlate across sources;
- numbers arriving as strings; ``EventID`` as int in some collectors and str in others;
- ``DOMAIN\\user`` composite user fields; Sysmon ``Hashes="SHA1=..,MD5=..,SHA256=..,IMPHASH=.."``.
"""

from __future__ import annotations

import ntpath
import re
from functools import cache
from typing import Any

from huntagent.data.ocsf import object_schema

PLACEHOLDERS = frozenset(
    {"", "-", "<unknown process>", "{00000000-0000-0000-0000-000000000000}", "0x0"}
)
# "0x0" is a placeholder for IDs (logon/process ids of "none"); to_int() still parses it when
# the caller explicitly wants a numeric zero via allow_zero=True.

_HEX = re.compile(r"0[xX][0-9a-fA-F]{1,16}")
_DEC = re.compile(r"-?[0-9]{1,20}")
_GUID = re.compile(
    r"\{?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\}?"
)


def clean(value: Any) -> str | None:
    """String value with collector placeholders mapped to None."""
    if value is None:
        return None
    text = str(value).strip()
    return None if text in PLACEHOLDERS else text


def to_int(value: Any, *, allow_zero: bool = False) -> int | None:
    """Parses decimal or 0x-hex integers (ints pass through). Placeholders -> None."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if value is None or isinstance(value, bool):
        return None
    text = str(value).strip()
    if allow_zero and text in {"0", "0x0"}:
        return 0
    result: int | None = None
    if text not in PLACEHOLDERS:
        if _HEX.fullmatch(text):
            result = int(text, 16)
        elif _DEC.fullmatch(text):
            result = int(text)
    return result


def logon_id(value: Any) -> str | None:
    """Canonical logon/session id: lowercase hex string, e.g. '0xc61d9'."""
    number = to_int(value)
    return None if number is None else hex(number)


def guid(value: Any) -> str | None:
    text = clean(value)
    if text is None:
        return None
    match = _GUID.fullmatch(text)
    if match is None:
        return None
    normalized = match.group(1).lower()
    return None if normalized == "00000000-0000-0000-0000-000000000000" else normalized


def split_user(value: Any) -> tuple[str | None, str | None]:
    """'DOMAIN\\name' -> (domain, name); 'name' -> (None, name)."""
    text = clean(value)
    if text is None:
        return None, None
    if "\\" in text:
        domain, _, name = text.partition("\\")
        return clean(domain), clean(name)
    return None, text


def basename(path: str | None) -> str | None:
    if path is None:
        return None
    name = ntpath.basename(path)
    return name or None


@cache
def _fingerprint_algorithms() -> dict[str, int]:
    """OCSF fingerprint algorithm captions -> ids, from the vendored schema."""
    schema = object_schema("fingerprint")
    if schema is None:
        raise RuntimeError("vendored OCSF fingerprint schema missing (packaging error)")
    enum = schema["attributes"]["algorithm_id"]["enum"]
    return {v["caption"].upper(): int(k) for k, v in enum.items()}


_SYSMON_HASH_NAMES = {"MD5": "MD5", "SHA1": "SHA-1", "SHA256": "SHA-256", "IMPHASH": "IMPHASH"}


def parse_hashes(value: Any) -> list[dict[str, Any]]:
    """Sysmon 'ALG=hex,ALG=hex' -> OCSF fingerprint objects. Unknown algorithms are skipped."""
    text = clean(value)
    if text is None:
        return []
    algorithms = _fingerprint_algorithms()
    out: list[dict[str, Any]] = []
    for part in text.split(","):
        name, sep, digest = part.partition("=")
        caption = _SYSMON_HASH_NAMES.get(name.strip().upper())
        digest = digest.strip()
        if not sep or caption is None or not re.fullmatch(r"[0-9a-fA-F]{16,128}", digest):
            continue
        algorithm_id = algorithms.get(caption)
        if algorithm_id is None:
            continue
        out.append({"algorithm_id": algorithm_id, "value": digest.lower()})
    return out
