"""
Windows record -> OCSF 1.10.0 mapping (without ``time``; time is resolved per host afterwards).

Mapped event codes:

| Source   | Code       | OCSF class (activity)                        |
|----------|------------|----------------------------------------------|
| Sysmon   | 1          | Process Activity (Launch)                    |
| Sysmon   | 5          | Process Activity (Terminate)                 |
| Sysmon   | 10         | Process Activity (Open) — process access     |
| Sysmon   | 3          | Network Activity (Open)                      |
| Sysmon   | 22         | DNS Activity (Query)                         |
| Sysmon   | 11         | File System Activity (Create)                |
| Security | 4688       | Process Activity (Launch)                    |
| Security | 4689       | Process Activity (Terminate)                 |
| Security | 4624/4625  | Authentication (Logon), status Success/Fail  |
| Security | 1102       | Event Log Activity (Clear)                   |

Everything else is kept as ``UNMAPPED_EVENT_TYPE`` (counted, raw preserved) — never dropped.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from ipaddress import ip_address
from typing import Any

from humohunt.data.model import FieldAvailability
from humohunt.data.ocsf import OCSF_VERSION, class_schema, enum_values, type_uid
from humohunt.data.windows.qualification import provider_conflict, qualify
from humohunt.data.windows.values import (
    basename,
    clean,
    guid,
    logon_id,
    parse_hashes,
    split_user,
    to_int,
)
from humohunt.privacy import MASK, sensitive_text

EVENT_LOGON_SUCCESS = 4624
EVENT_LOGON_FAILURE = 4625
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
SECURITY_CHANNEL = "Security"
SEVERITY_INFORMATIONAL = 1
MAX_UNMAPPED_VALUE = 1024


def _command_line(value: object) -> str | None:
    line = clean(value)
    return MASK if line and sensitive_text(line) else line


# OCSF logon_type_id differs from Windows LogonType numbering for System:
# Windows 0 = System, OCSF 0 = Unknown and 1 = System. Others share numbers (checked against
# the vendored enum at import time below).
_WINDOWS_TO_OCSF_LOGON_TYPE = {0: 1}

_AUTH_PROTOCOLS = {"KERBEROS": "Kerberos", "NTLM": "NTLM"}


@dataclass
class Draft:
    """A mapped record before time resolution."""

    source_type: str
    event_code: int
    host: str | None
    ocsf: dict[str, Any] | None
    source_version: int | None = None
    privacy_mode: str | None = None
    field_availability: dict[str, FieldAvailability] = field(default_factory=dict)
    field_actions: dict[str, str] = field(default_factory=dict)
    flags: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _prune(value: Any) -> Any:
    """Removes None / empty containers recursively (OCSF omits absent attributes)."""
    if isinstance(value, dict):
        pruned = {k: _prune(v) for k, v in value.items()}
        return {k: v for k, v in pruned.items() if v not in (None, {}, [])}
    if isinstance(value, list):
        return [x for x in (_prune(v) for v in value) if x not in (None, {}, [])]
    return value


def _bounded(value: Any) -> Any:
    if isinstance(value, str) and len(value) > MAX_UNMAPPED_VALUE:
        return value[:MAX_UNMAPPED_VALUE] + "...[truncated]"
    return value


# These classes carry device (and actor) only through the OCSF "host" profile.
_HOST_PROFILE_CLASSES = frozenset({"network_activity", "dns_activity", "authentication"})
_CLASSES_REQUIRING_ACTOR = frozenset({"process_activity", "file_activity"})
DEVICE_TYPE_UNKNOWN = 0  # the device type is not derivable from these logs; never guessed


def _base(
    class_name: str, activity_id: int, rec: dict[str, Any], product: str, code: int
) -> dict[str, Any]:
    schema = class_schema(class_name)
    profiles = ["host"] if class_name in _HOST_PROFILE_CLASSES else None
    return {
        "class_uid": schema["uid"],
        "category_uid": schema["category_uid"],
        "activity_id": activity_id,
        "type_uid": type_uid(schema["uid"], activity_id),
        "severity_id": SEVERITY_INFORMATIONAL,
        "metadata": {
            "version": OCSF_VERSION,
            "product": {"name": product, "vendor_name": "Microsoft"},
            "event_code": str(code),
            "log_name": clean(rec.get("Channel")),
            "log_provider": clean(rec.get("SourceName")),
            "uid": clean(rec.get("RecordNumber")) or clean(rec.get("EventRecordID")),
            "profiles": profiles,
        },
        "device": {"hostname": clean(rec.get("Hostname")), "type_id": DEVICE_TYPE_UNKNOWN},
    }


def _file(path: str | None, hashes: list[dict[str, Any]] | None = None) -> dict[str, Any] | None:
    if path is None:
        return None
    name = basename(path)
    return {"path": path, "name": name, "type_id": 1, "hashes": hashes or None}


def _sysmon_process(rec: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    """Sysmon process fields: '' -> Image/ProcessId/ProcessGuid, 'Parent' -> Parent*."""
    path = clean(rec.get(f"{prefix}Image"))
    domain, name = split_user(rec.get("User")) if not prefix else (None, None)
    return {
        "pid": to_int(rec.get(f"{prefix}ProcessId")),
        "uid": guid(rec.get(f"{prefix}ProcessGuid")),
        "name": basename(path),
        "path": path,
        "cmd_line": _command_line(rec.get(f"{prefix}CommandLine")),
        "file": _file(path),
        "user": {"name": name, "domain": domain} if name else None,
    }


def _sysmon_1(rec: dict[str, Any], d: Draft) -> dict[str, Any]:
    ev = _base("process_activity", 1, rec, "Sysmon", d.event_code)
    proc = _sysmon_process(rec)
    proc["file"] = _file(proc["path"], parse_hashes(rec.get("Hashes")))
    proc["integrity"] = clean(rec.get("IntegrityLevel"))
    proc["working_directory"] = clean(rec.get("CurrentDirectory"))
    proc["session"] = {"uid": logon_id(rec.get("LogonId")), "uuid": guid(rec.get("LogonGuid"))}
    parent = _sysmon_process(rec, "Parent")
    proc["parent_process"] = parent
    ev["process"] = proc
    ev["actor"] = {"process": parent, "user": proc.get("user")}
    return ev


def _sysmon_5(rec: dict[str, Any], d: Draft) -> dict[str, Any]:
    ev = _base("process_activity", 2, rec, "Sysmon", d.event_code)
    ev["process"] = _sysmon_process(rec)
    ev["actor"] = {"user": ev["process"].get("user")}
    return ev


def _sysmon_10(rec: dict[str, Any], d: Draft) -> dict[str, Any]:
    ev = _base("process_activity", 3, rec, "Sysmon", d.event_code)
    src_path, dst_path = clean(rec.get("SourceImage")), clean(rec.get("TargetImage"))
    ev["actor"] = {
        "process": {
            "pid": to_int(rec.get("SourceProcessId")),
            "uid": guid(rec.get("SourceProcessGUID")),
            "tid": to_int(rec.get("SourceThreadId")),
            "path": src_path, "name": basename(src_path), "file": _file(src_path),
        }
    }  # fmt: skip
    ev["process"] = {
        "pid": to_int(rec.get("TargetProcessId")),
        "uid": guid(rec.get("TargetProcessGUID")),
        "path": dst_path, "name": basename(dst_path), "file": _file(dst_path),
    }  # fmt: skip
    ev["actual_permissions"] = to_int(rec.get("GrantedAccess"))
    call_trace = clean(rec.get("CallTrace"))
    if call_trace:
        ev["unmapped"] = {"call_trace": _bounded(call_trace)}
    return ev


def _network_ip(value: Any, draft: Draft) -> str | None:
    address = clean(value)
    if address is None:
        return None
    try:
        if "%" in address:
            raise ValueError("scoped_address")  # noqa: TRY301
        return str(ip_address(address))
    except ValueError:
        draft.flags.append("invalid_ip")
        return None


def _network_port(value: Any, draft: Draft) -> int | None:
    port = to_int(value, allow_zero=True)
    if port is not None and 0 <= port <= 65535:  # noqa: PLR2004
        return port
    if clean(value) is not None:
        draft.flags.append("invalid_port")
    return None


def _endpoint(rec: dict[str, Any], side: str, draft: Draft) -> dict[str, Any]:
    return {
        "ip": _network_ip(rec.get(f"{side}Ip"), draft),
        "port": _network_port(rec.get(f"{side}Port"), draft),
        "hostname": clean(rec.get(f"{side}Hostname")),
    }


def _sysmon_3(rec: dict[str, Any], d: Draft) -> dict[str, Any]:
    ev = _base("network_activity", 1, rec, "Sysmon", d.event_code)
    proc = _sysmon_process(rec)
    ev["src_endpoint"] = _endpoint(rec, "Source", d)
    ev["dst_endpoint"] = _endpoint(rec, "Destination", d)
    initiated = str(rec.get("Initiated")).casefold()
    if initiated not in ("true", "false"):
        d.flags.append("direction_unknown")
    ev["connection_info"] = {
        "protocol_name": (clean(rec.get("Protocol")) or "").lower() or None,
        "direction_id": {"true": 2, "false": 1}.get(initiated),
    }
    ev["actor"] = {"process": proc, "user": proc.get("user")}
    return ev


def _sysmon_22(rec: dict[str, Any], d: Draft) -> dict[str, Any]:
    ev = _base("dns_activity", 1, rec, "Sysmon", d.event_code)
    proc = _sysmon_process(rec)
    ev["query"] = {"hostname": clean(rec.get("QueryName"))}
    results = clean(rec.get("QueryResults"))
    if results:
        ev["answers"] = [{"rdata": r.strip()} for r in results.split(";") if r.strip()][:64]
    ev["rcode_id"] = to_int(rec.get("QueryStatus"), allow_zero=True)
    ev["actor"] = {"process": proc, "user": proc.get("user")}
    return ev


def _sysmon_11(rec: dict[str, Any], d: Draft) -> dict[str, Any]:
    ev = _base("file_activity", 1, rec, "Sysmon", d.event_code)
    proc = _sysmon_process(rec)
    ev["file"] = _file(clean(rec.get("TargetFilename")))
    ev["actor"] = {"process": proc, "user": proc.get("user")}
    return ev


def _subject(rec: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": clean(rec.get("SubjectUserName")),
        "domain": clean(rec.get("SubjectDomainName")),
        "uid": clean(rec.get("SubjectUserSid")),
    }


def _sec_4688(rec: dict[str, Any], d: Draft) -> dict[str, Any]:
    ev = _base("process_activity", 1, rec, "Microsoft Windows Security Auditing", d.event_code)
    path, parent_path = clean(rec.get("NewProcessName")), clean(rec.get("ParentProcessName"))
    parent = {
        "pid": to_int(rec.get("ProcessId")),
        "path": parent_path, "name": basename(parent_path), "file": _file(parent_path),
    }  # fmt: skip
    ev["process"] = {
        "pid": to_int(rec.get("NewProcessId")),
        "path": path, "name": basename(path), "file": _file(path),
        "cmd_line": _command_line(rec.get("CommandLine")),
        "parent_process": parent,
        "session": {"uid": logon_id(rec.get("TargetLogonId"))},
    }  # fmt: skip
    ev["actor"] = {"process": parent, "user": _subject(rec)}
    if path and to_int(rec.get("NewProcessId")) is not None:
        d.notes.append("pid parsed from hex NewProcessId")
    return ev


def _sec_4689(rec: dict[str, Any], d: Draft) -> dict[str, Any]:
    ev = _base("process_activity", 2, rec, "Microsoft Windows Security Auditing", d.event_code)
    path = clean(rec.get("ProcessName"))
    ev["process"] = {
        "pid": to_int(rec.get("ProcessId")),
        "path": path, "name": basename(path), "file": _file(path),
    }  # fmt: skip
    ev["actor"] = {"user": _subject(rec)}
    ev["exit_code"] = to_int(rec.get("Status"), allow_zero=True)
    return ev


def _logon_type_id(raw: Any) -> int | None:
    windows = to_int(raw, allow_zero=True)
    if windows is None:
        return None
    ocsf = _WINDOWS_TO_OCSF_LOGON_TYPE.get(windows, windows)
    return ocsf if ocsf in enum_values("authentication", "logon_type_id") else 99


def _sec_logon(rec: dict[str, Any], d: Draft) -> dict[str, Any]:
    ev = _base("authentication", 1, rec, "Microsoft Windows Security Auditing", d.event_code)
    ev["status_id"] = 1 if d.event_code == EVENT_LOGON_SUCCESS else 2
    ev["user"] = {
        "name": clean(rec.get("TargetUserName")),
        "domain": clean(rec.get("TargetDomainName")),
        "uid": clean(rec.get("TargetUserSid")),
    }
    ev["logon_type_id"] = _logon_type_id(rec.get("LogonType"))
    ev["session"] = {"uid": logon_id(rec.get("TargetLogonId")), "uuid": guid(rec.get("LogonGuid"))}
    ev["src_endpoint"] = {
        "ip": _network_ip(rec.get("IpAddress"), d),
        "port": _network_port(rec.get("IpPort"), d),
        "hostname": clean(rec.get("WorkstationName")),
    }
    package = (clean(rec.get("AuthenticationPackageName")) or "").upper()
    protocol = _AUTH_PROTOCOLS.get(package)
    if protocol is not None:
        ids = {v: k for k, v in enum_values("authentication", "auth_protocol_id").items()}
        ev["auth_protocol_id"] = ids[protocol]
    elif package:
        ev["auth_protocol_id"] = 99
        ev["auth_protocol"] = clean(rec.get("AuthenticationPackageName"))
    ev["logon_process"] = {"name": clean(rec.get("LogonProcessName"))}
    if d.event_code == EVENT_LOGON_FAILURE:
        ev["status_code"] = clean(rec.get("Status"))
        ev["status_detail"] = clean(rec.get("SubStatus")) or clean(rec.get("FailureReason"))
    return ev


def _sec_1102(rec: dict[str, Any], d: Draft) -> dict[str, Any]:
    ev = _base("event_log_activity", 1, rec, "Microsoft Windows Eventlog", d.event_code)
    ev["actor"] = {"user": _subject(rec)}
    ev["log_name"] = SECURITY_CHANNEL
    return ev


_MAPPERS: dict[tuple[str, int], Callable[[dict[str, Any], Draft], dict[str, Any]]] = {
    (SYSMON_CHANNEL, 1): _sysmon_1,
    (SYSMON_CHANNEL, 3): _sysmon_3,
    (SYSMON_CHANNEL, 5): _sysmon_5,
    (SYSMON_CHANNEL, 10): _sysmon_10,
    (SYSMON_CHANNEL, 11): _sysmon_11,
    (SYSMON_CHANNEL, 22): _sysmon_22,
    (SECURITY_CHANNEL, 4688): _sec_4688,
    (SECURITY_CHANNEL, 4689): _sec_4689,
    (SECURITY_CHANNEL, EVENT_LOGON_SUCCESS): _sec_logon,
    (SECURITY_CHANNEL, EVENT_LOGON_FAILURE): _sec_logon,
    (SECURITY_CHANNEL, 1102): _sec_1102,
}

_SECURITY_VERSIONS = {1102: {0}, 4624: {0, 1, 2}, 4625: {0}, 4688: {0, 1, 2}, 4689: {0}}

_SOURCE_TYPES = {SYSMON_CHANNEL: "windows.sysmon", SECURITY_CHANNEL: "windows.security"}


class MappingError(ValueError):
    """The record lacks fields every Windows event must have (EventID, Channel)."""


def map_record(rec: dict[str, Any], actions: dict[str, str] | None = None) -> Draft:
    code = to_int(rec.get("EventID"), allow_zero=True)
    channel = clean(rec.get("Channel"))
    if code is None or not 0 <= code <= 65535 or channel is None:  # noqa: PLR2004
        raise MappingError("record has no parseable EventID/Channel")
    draft = Draft(
        source_type=_SOURCE_TYPES.get(channel, "windows.other"),
        event_code=code,
        host=clean(rec.get("Hostname")),
        ocsf=None,
    )
    draft.field_actions = actions or {}
    draft.field_availability = qualify(rec, draft.field_actions, draft.source_type, code)
    mapper = _MAPPERS.get((channel, code))
    if mapper is not None and provider_conflict(draft.source_type, code, rec.get("SourceName")):
        draft.flags.append("provider_event_mismatch")
        draft.field_availability["SourceName"] = FieldAvailability.INVALID
        mapper = None
    version = to_int(rec.get("Version"), allow_zero=True)
    if version is not None and 0 <= version <= 255:  # noqa: PLR2004
        draft.source_version = version
    if draft.source_version is None:
        draft.flags.append("source_version_unknown")
    elif channel == SECURITY_CHANNEL and code in _SECURITY_VERSIONS:
        if version not in _SECURITY_VERSIONS[code]:
            draft.flags.append("unsupported_source_version")
            mapper = None
    else:
        draft.flags.append("source_version_unverified")
    if mapper is not None:
        invalid = {
            name
            for name, state in draft.field_availability.items()
            if state in (FieldAvailability.INVALID, FieldAvailability.UNSUPPORTED)
            and name
            not in (
                "SourceIp",
                "DestinationIp",
                "IpAddress",
                "SourcePort",
                "DestinationPort",
                "IpPort",
            )
        }
        if invalid:
            rec = {key: value for key, value in rec.items() if key not in invalid}
        ocsf = _prune(mapper(rec, draft))
        class_name = next(
            (n for n in _CLASSES_REQUIRING_ACTOR if class_schema(n)["uid"] == ocsf["class_uid"]),
            None,
        )
        if class_name is not None and "actor" not in ocsf:
            # Required by OCSF; the source does not say who acted. Present but empty, not invented.
            ocsf["actor"] = {}
            draft.notes.append("actor unknown in source")
        draft.ocsf = ocsf
    return draft
