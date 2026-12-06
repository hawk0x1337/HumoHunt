"""
OCSF 1.10.0 schema access and validation, backed by the vendored, unmodified schema files in
``schema_1_10_0/`` (see NOTICE.md). Nothing about OCSF is hardcoded from memory here: class UIDs,
enums, requirements and attribute types are read from those files.
"""

from __future__ import annotations

import json
from functools import cache
from importlib import resources
from typing import Any

OCSF_VERSION = "1.10.0"
_SCHEMA_DIR = "schema_1_10_0"

# class name as used by the OCSF API -> vendored file stem
CLASS_FILES = {
    "process_activity": "process_activity",
    "file_activity": "file_activity",
    "event_log_activity": "event_log_actvity",  # OCSF's own spelling of the class name
    "authentication": "authentication",
    "network_activity": "network_activity",
    "dns_activity": "dns_activity",
}
OBJECT_FILES = (
    "metadata", "process", "file", "fingerprint", "user", "device", "actor", "network_endpoint",
)  # fmt: skip

_PRIMITIVES: dict[str, tuple[type, ...]] = {
    "integer_t": (int,),
    "long_t": (int,),
    "timestamp_t": (int,),
    "port_t": (int,),
    "float_t": (int, float),
    "boolean_t": (bool,),
    "string_t": (str,),
    "ip_t": (str,),
    "hostname_t": (str,),
    "file_path_t": (str,),
    "file_name_t": (str,),
    "process_name_t": (str,),
    "username_t": (str,),
    "uuid_t": (str,),
    "datetime_t": (str,),
    "url_t": (str,),
    "email_t": (str,),
    "mac_t": (str,),
    "json_t": (str, int, float, bool, dict, list),
}


def _load(stem: str) -> dict[str, Any]:
    text = (
        resources.files(__name__).joinpath(_SCHEMA_DIR, f"{stem}.json").read_text(encoding="utf-8")
    )
    data: dict[str, Any] = json.loads(text)
    return data


# Classes vendored additionally with OCSF profiles applied (file stem suffix "__<profile>").
PROFILE_VARIANTS = {
    ("network_activity", "host"),
    ("dns_activity", "host"),
    ("authentication", "host"),
}


@cache
def class_schema(name: str, profile: str | None = None) -> dict[str, Any]:
    """Class definition, optionally with one vendored profile applied (e.g. 'host')."""
    if profile is None:
        return _load(CLASS_FILES[name])
    if (name, profile) not in PROFILE_VARIANTS:
        raise KeyError(f"OCSF class {name} with profile {profile!r} is not vendored")
    return _load(f"{CLASS_FILES[name]}__{profile}")


@cache
def object_schema(name: str) -> dict[str, Any] | None:
    return _load(f"object_{name}") if name in OBJECT_FILES else None


@cache
def class_by_uid(class_uid: int) -> dict[str, Any]:
    for name in CLASS_FILES:
        schema = class_schema(name)
        if schema["uid"] == class_uid:
            return schema
    raise KeyError(f"OCSF class_uid {class_uid} is not vendored")


def class_uid(name: str) -> int:
    uid: int = class_schema(name)["uid"]
    return uid


def enum_values(name: str, attribute: str) -> dict[int, str]:
    """Enum of an attribute of a class, as {id: caption}."""
    attr = class_schema(name)["attributes"][attribute]
    return {int(k): v.get("caption", "") for k, v in attr.get("enum", {}).items()}


def type_uid(class_uid_value: int, activity_id: int) -> int:
    """OCSF rule (confirmed against the type_uid enums of the vendored classes)."""
    return class_uid_value * 100 + activity_id


def _check_value(path: str, value: Any, spec: dict[str, Any], problems: list[str]) -> None:
    t = spec.get("type", "")
    if spec.get("is_array"):
        if not isinstance(value, list):
            problems.append(f"{path}: expected array")
            return
        for i, item in enumerate(value):
            _check_value(f"{path}[{i}]", item, {**spec, "is_array": False}, problems)
        return
    if t == "object_t":
        if not isinstance(value, dict):
            problems.append(f"{path}: expected object")
            return
        obj = object_schema(spec.get("object_type", ""))
        if obj is not None:
            _check_attributes(path, value, obj["attributes"], problems)
        return
    allowed = _PRIMITIVES.get(t)
    if allowed is not None:
        if isinstance(value, bool) and bool not in allowed:
            problems.append(f"{path}: bool is not {t}")
        elif not isinstance(value, allowed):
            problems.append(f"{path}: expected {t}, got {type(value).__name__}")
    enum = spec.get("enum")
    if enum and isinstance(value, int) and not isinstance(value, bool) and str(value) not in enum:
        problems.append(f"{path}: {value} not in enum")


def _check_attributes(
    path: str, event: dict[str, Any], attributes: dict[str, Any], problems: list[str]
) -> None:
    for name, spec in attributes.items():
        if spec.get("requirement") == "required" and name not in event:
            problems.append(f"{path}.{name}: required attribute missing")
    for name, value in event.items():
        spec = attributes.get(name)
        if spec is None:
            problems.append(f"{path}.{name}: not an attribute of this OCSF type")
            continue
        _check_value(f"{path}.{name}", value, spec, problems)


def validate_event(event: dict[str, Any]) -> list[str]:
    """
    Validates an OCSF event against the vendored schema. Returns a list of problems (empty = valid).
    Checks: known class, required attributes, attribute names, primitive types, enum membership,
    nested vendored objects, and class/category/type_uid consistency.
    """
    problems: list[str] = []
    try:
        schema = class_by_uid(event.get("class_uid", -1))
        profiles = event.get("metadata", {}).get("profiles") or []
        if len(profiles) > 1:
            return [f"multiple profiles {profiles} not supported by the vendored schema"]
        if profiles:
            schema = class_schema(schema["name"], profiles[0])
    except KeyError as exc:
        return [str(exc)]
    _check_attributes(schema["name"], event, schema["attributes"], problems)
    if event.get("category_uid") != schema["category_uid"]:
        problems.append("category_uid does not match class")
    if event.get("type_uid") != type_uid(schema["uid"], event.get("activity_id", -1)):
        problems.append("type_uid != class_uid * 100 + activity_id")
    return problems
