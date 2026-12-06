"""Bounded qualification of flattened Windows observations before OCSF projection."""

import re
from collections.abc import Mapping
from ipaddress import ip_address
from typing import Any

from humohunt.data.model import FieldAvailability
from humohunt.data.windows.times import parse_timestamp
from humohunt.data.windows.values import clean, guid, to_int
from humohunt.privacy import MASK

_BASE = (
    "Channel",
    "EventID",
    "Version",
    "SourceName",
    "Hostname",
    "TimeCreated",
    "UtcTime",
    "EventTime",
    "@timestamp",
)
_PROC = ("ProcessId", "ProcessGuid", "Image", "User")
_SUBJECT = ("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId")
_AUTH = (
    "TargetUserSid",
    "TargetUserName",
    "TargetDomainName",
    "LogonType",
    "AuthenticationPackageName",
    "LogonProcessName",
    "IpAddress",
    "IpPort",
    "WorkstationName",
)
_FIELDS = {
    ("windows.sysmon", 1): (
        *_PROC,
        "ParentProcessId",
        "ParentProcessGuid",
        "ParentImage",
        "CommandLine",
        "ParentCommandLine",
        "LogonId",
        "LogonGuid",
        "Hashes",
        "IntegrityLevel",
        "CurrentDirectory",
    ),
    ("windows.sysmon", 3): (
        *_PROC,
        "Initiated",
        "Protocol",
        "SourceIp",
        "SourcePort",
        "SourceHostname",
        "DestinationIp",
        "DestinationPort",
        "DestinationHostname",
    ),
    ("windows.sysmon", 5): _PROC,
    ("windows.sysmon", 10): (
        "SourceProcessId",
        "SourceProcessGUID",
        "SourceImage",
        "SourceThreadId",
        "TargetProcessId",
        "TargetProcessGUID",
        "TargetImage",
        "GrantedAccess",
        "CallTrace",
    ),
    ("windows.sysmon", 11): (*_PROC, "TargetFilename"),
    ("windows.sysmon", 22): (*_PROC, "QueryName", "QueryStatus", "QueryResults"),
    ("windows.security", 1102): _SUBJECT,
    ("windows.security", 4624): (*_AUTH, "TargetLogonId", "LogonGuid"),
    ("windows.security", 4625): (*_AUTH, "Status", "SubStatus", "FailureReason"),
    ("windows.security", 4688): (
        *_SUBJECT,
        "NewProcessId",
        "NewProcessName",
        "ProcessId",
        "ParentProcessName",
        "CommandLine",
        "TargetLogonId",
    ),
    ("windows.security", 4689): (*_SUBJECT, "ProcessId", "ProcessName", "Status"),
}
_SID = re.compile(r"S-1-[0-9]{1,15}(?:-[0-9]{1,10}){1,15}", re.IGNORECASE)
_TIMES = frozenset(("TimeCreated", "UtcTime", "EventTime", "@timestamp"))
_NUMERIC = frozenset(("QueryStatus", "GrantedAccess", "LogonType", "Version", "EventID"))
_PROVIDERS = {
    "microsoft-windows-sysmon": "windows.sysmon",
    "microsoft-windows-security-auditing": "windows.security",
    "microsoft-windows-eventlog": "windows.eventlog",
}


def provider_conflict(source: str, code: int, value: Any) -> bool:
    """Only canonical Windows provider names are conclusive in flattened data."""
    provider = _PROVIDERS.get(str(value).casefold())
    expected = "windows.eventlog" if (source, code) == ("windows.security", 1102) else source
    return provider is not None and provider != expected


def _valid(field: str, value: Any) -> bool:  # noqa: PLR0911
    key = field.casefold()
    if field in _TIMES:
        stamp = parse_timestamp(value)
        return stamp is not None and (field != "@timestamp" or stamp.tzinfo is not None)
    if key.endswith("guid"):
        return guid(value) is not None
    if field in ("SubjectUserSid", "TargetUserSid"):
        return isinstance(value, str) and _SID.fullmatch(value) is not None
    if key.endswith("port"):
        port = to_int(value, allow_zero=True)
        return port is not None and 0 <= port <= 65535  # noqa: PLR2004
    if key.endswith("ip"):
        try:
            return isinstance(value, str) and "%" not in value and bool(ip_address(value))
        except (AttributeError, ValueError):
            return False
    if field == "Initiated":
        return str(value).casefold() in ("true", "false")
    if field == "Protocol":
        return isinstance(value, str) and value.casefold() in ("tcp", "udp")
    if key.endswith(("processid", "threadid", "logonid")) or field in _NUMERIC:
        number = to_int(value, allow_zero=True)
        maximum = 255 if field == "Version" else (1 << (64 if key.endswith("logonid") else 32)) - 1
        return number is not None and 0 <= number <= maximum
    return isinstance(value, str)


def qualify(
    record: Mapping[str, Any], actions: Mapping[str, str], source: str, code: int
) -> dict[str, FieldAvailability]:
    """Only fixed field names and dispositions leave this function."""
    output: dict[str, FieldAvailability] = {}
    for field in (*_BASE, *_FIELDS.get((source, code), ())):
        action = actions.get(field)
        value = record.get(field)
        if action in ("invalid", "removed", "redacted"):
            output[field] = FieldAvailability(action)
        elif value == MASK:
            output[field] = FieldAvailability.REDACTED
        elif field not in record:
            output[field] = FieldAvailability.MISSING
        elif clean(value) is None:
            output[field] = FieldAvailability.UNKNOWN
        else:
            output[field] = (
                FieldAvailability.PRESENT if _valid(field, value) else FieldAvailability.INVALID
            )
    if (source, code) in (
        ("windows.security", 1102),
        ("windows.security", 4688),
        ("windows.security", 4689),
    ):
        output["SubjectLogonId"] = FieldAvailability.UNSUPPORTED
    if source == "windows.security" and code == 4625:  # noqa: PLR2004
        output["TargetLogonId"] = FieldAvailability.UNSUPPORTED
        output["LogonGuid"] = FieldAvailability.UNSUPPORTED
    return output
