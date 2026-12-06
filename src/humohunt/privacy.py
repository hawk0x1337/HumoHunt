"""Policy for the flattened Windows collector contract, before projection or time extraction."""

import os
import re
import unicodedata
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from dotenv import dotenv_values

POLICY_VERSION = 1
MASK = "[REDACTED]"
MAX_SCAN = 8192
_MARKER = re.compile(
    r"password|passwd|passphrase|authorization|bearer\s|"
    r"(?:api|private|access)[_-]?key|(?:access|refresh|session|auth)[_-]?token|"
    r"session[_-]?id|cookie\s*[:=]|private key-----|connectionstring|"
    r"(?:pwd|secret|token)(?:\b|[_:=])|://[^/\s]{1,512}@",
)
_STRICT_NUMBERS = frozenset(
    {
        "EventID",
        "Version",
        "ProcessId",
        "ParentProcessId",
        "NewProcessId",
        "SourceProcessId",
        "TargetProcessId",
        "DestinationPort",
        "SourcePort",
        "LogonType",
        "GrantedAccess",
    }
)
_NUMBER = re.compile(r"(?:[0-9]{1,20}|0x[0-9a-fA-F]{1,16})")
_TIMES = frozenset({"TimeCreated", "UtcTime", "@timestamp", "EventTime"})
_TIME = re.compile(r"[0-9TZ:+. \-]{10,40}")


class PrivacyMode(StrEnum):
    STANDARD = "standard"
    STRICT = "strict"


def resolve_mode(mode: PrivacyMode | None = None) -> PrivacyMode:
    configured = os.getenv("HUMOHUNT_PRIVACY_MODE", os.getenv("HUNTAGENT_PRIVACY_MODE"))
    if mode is None and configured is None and Path(".env").is_file():
        values = dotenv_values(".env")
        configured = values.get(
            "HUMOHUNT_PRIVACY_MODE", values.get("HUNTAGENT_PRIVACY_MODE", "standard")
        )
    try:
        return PrivacyMode(
            mode if mode is not None else configured if configured is not None else "standard"
        )
    except ValueError:
        raise ValueError("invalid privacy policy") from None


def sensitive_text(text: str) -> bool:
    if len(text) > MAX_SCAN:
        return True
    normalized = (text if text.isascii() else unicodedata.normalize("NFKC", text)).lower()
    return bool(_MARKER.search(normalized)) or ("://" in normalized and "@" in normalized)


FieldDisposition = Literal["removed", "redacted", "invalid"]
_QUALIFICATION_FIELDS = frozenset(
    [
        "Version",
        "SourceName",
        "ProcessId",
        "User",
        "ParentProcessId",
        "TargetProcessId",
        "SourceProcessId",
        "SourceProcessGUID",
        "TargetProcessGUID",
        "SourceThreadId",
        "SourceImage",
        "TargetImage",
        "GrantedAccess",
        "CallTrace",
        "NewProcessId",
        "ParentProcessName",
        "ProcessName",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectLogonId",
        "TargetDomainName",
        "TargetLogonId",
        "LogonId",
        "LogonGuid",
        "LogonType",
        "AuthenticationPackageName",
        "LogonProcessName",
        "IpPort",
        "WorkstationName",
        "Status",
        "SubStatus",
        "FailureReason",
        "IntegrityLevel",
        "CurrentDirectory",
        "Hashes",
        "Initiated",
        "Protocol",
        "SourcePort",
        "DestinationPort",
        "SourceHostname",
        "DestinationHostname",
        "QueryStatus",
        "QueryResults",
    ]
)
_TRACKED_FIELDS = (
    frozenset(
        {
            "Channel",
            "CommandLine",
            "ParentCommandLine",
            "Hostname",
            "Image",
            "ParentImage",
            "NewProcessName",
            "ProcessGuid",
            "ParentProcessGuid",
            "SubjectUserSid",
            "TargetUserSid",
            "TargetUserName",
            "TargetFilename",
            "QueryName",
            "SourceIp",
            "DestinationIp",
            "IpAddress",
        }
    )
    | _TIMES
)


@dataclass
class PrivacyStats:
    fields_redacted: int = 0
    fields_removed: int = 0
    policy_version: int = POLICY_VERSION
    field_actions: dict[str, FieldDisposition] = field(default_factory=dict)

    def mark(self, key: str, action: FieldDisposition) -> None:
        if key in _TRACKED_FIELDS or key in _QUALIFICATION_FIELDS:
            self.field_actions[key] = action


# Only compile-time schema keys enter this fast path. Never cache input strings.
_SAFE_KEYS = frozenset(
    k
    for k in _STRICT_NUMBERS
    | _TIMES
    | {
        "Channel",
        "Image",
        "ParentImage",
        "CommandLine",
        "ParentCommandLine",
        "Hostname",
    }
    if not sensitive_text(k)
)


def sanitize_record(
    record: dict[str, Any], mode: PrivacyMode, stats: PrivacyStats
) -> dict[str, Any]:
    """Nested values fall outside the flattened collector contract and are discarded whole."""
    stats.field_actions = {}
    safe: dict[str, Any] = {}
    for key, value in record.items():
        if key in _TIMES and (not isinstance(value, str) or not _TIME.fullmatch(value)):
            stats.mark(key, "invalid")
            stats.fields_removed += 1
            continue
        if mode is PrivacyMode.STRICT:
            if key == "SourceName" and value in (
                "Microsoft-Windows-Sysmon",
                "Microsoft-Windows-Security-Auditing",
                "Microsoft-Windows-Eventlog",
            ):
                safe[key] = value
                continue
            if key == "Channel" and isinstance(value, str) and value.strip() not in ("", "-"):
                safe[key] = (
                    value if value in ("Security", "Microsoft-Windows-Sysmon/Operational") else MASK
                )
                if safe[key] == MASK:
                    stats.mark(key, "redacted")
                    stats.fields_redacted += 1
                continue
            if key in {"TargetFilename", "TargetUserName", "QueryName"}:
                safe[key] = MASK
                stats.mark(key, "redacted")
                stats.fields_redacted += 1
                continue
            allowed = (
                (key == "Channel" and value in ("Security", "Microsoft-Windows-Sysmon/Operational"))
                or (
                    key in _STRICT_NUMBERS
                    and isinstance(value, (str, int))
                    and not isinstance(value, bool)
                    and _NUMBER.fullmatch(str(value))
                )
                or (key in _TIMES and isinstance(value, str) and _TIME.fullmatch(value))
            )
            if not allowed:
                stats.mark(key, "removed")
                stats.fields_removed += 1
                continue
        if isinstance(value, (dict, list)):
            stats.mark(key, "invalid")
            stats.fields_removed += 1
            continue
        if (key not in _SAFE_KEYS and sensitive_text(key)) or (
            isinstance(value, str) and sensitive_text(value)
        ):
            safe[key] = MASK
            stats.mark(key, "redacted")
            stats.fields_redacted += 1
        else:
            safe[key] = value
    return safe
