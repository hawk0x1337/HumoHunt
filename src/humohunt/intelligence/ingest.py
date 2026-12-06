"""Bounded passive JSON and STIX ingestion."""

import json
import re
from ipaddress import ip_address, ip_network
from typing import Literal
from urllib.parse import urlsplit

from pydantic import ValidationError

from humohunt.intelligence.model import MAX_BYTES, MAX_OBJECTS, Indicator, IntelError, Kind

_DEPTH = 12
_MAX_VALUE = 2048
_ASCII_SPACE = 32
_ASCII_DELETE = 127
_IPV4 = 4
_DOMAIN_LIMIT = 253
_QUOTE, _ESCAPE = ord('"'), ord("\\")
_MAX_REFERENCES = 16
_PATTERN_MAX = 2200
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_HASHES = {Kind.MD5: 32, Kind.SHA1: 40, Kind.SHA256: 64}
_PATTERN = re.compile(r"\[([a-z0-9:-]+(?:\.'SHA-256'|\.'SHA-1'|\.'MD5')?)\s*=\s*'([^'\\\r\n]+)'\]")
_PATHS = {
    "ipv4-addr:value": Kind.IP,
    "ipv6-addr:value": Kind.IP,
    "domain-name:value": Kind.DOMAIN,
    "url:value": Kind.URL,
    "file:hashes.'SHA-256'": Kind.SHA256,
    "file:hashes.'SHA-1'": Kind.SHA1,
    "file:hashes.'MD5'": Kind.MD5,
}
_TARGETS = frozenset(("threat-actor", "campaign", "malware", "attack-pattern"))
_STIX_ID = re.compile(r"[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def normalize(kind: Kind, value: str) -> str:
    if not 1 <= len(value) <= _MAX_VALUE or any(
        ord(char) <= _ASCII_SPACE or ord(char) == _ASCII_DELETE for char in value
    ):
        raise IntelError("invalid_indicator")
    try:
        if kind is Kind.IP and "%" not in value:
            return str(ip_address(value))
        if (
            kind is Kind.CIDR
            and value.rpartition("/")[2].isascii()
            and value.rpartition("/")[2].isdigit()
            and "/" in value
            and "%" not in value
        ):
            net = ip_network(value, strict=True)
            if net.prefixlen >= (8 if net.version == _IPV4 else 16):
                return str(net)
        if kind in (Kind.DOMAIN, Kind.SUBDOMAIN) and value.isascii():
            domain = value.removesuffix(".").lower()
            if (
                domain.isascii()
                and len(domain) <= _DOMAIN_LIMIT
                and "." in domain
                and all(_LABEL.fullmatch(label) for label in domain.split("."))
                and not domain.rsplit(".", 1)[-1].isdigit()
            ):
                return domain
        if kind in _HASHES and len(value) == _HASHES[kind] and re.fullmatch(r"[0-9a-fA-F]+", value):
            return value.lower()
        if kind is Kind.URL and value.isascii() and "\\" not in value:
            parts = urlsplit(value)
            if (
                value.startswith(("http://", "https://"))
                and parts.hostname
                and "@" not in parts.netloc
                and "#" not in value
                and "%" not in parts.netloc
                and not re.search(r"%(?![a-fA-F0-9]{2})", value)
                and (parts.port is None or parts.port > 0)
            ):
                return value
    except ValueError:
        pass
    raise IntelError("invalid_indicator")


def index_key(kind: Kind, value: str) -> str:
    return f"{kind}:{value}"


def _guard(payload: bytes) -> None:
    if not 0 < len(payload) <= MAX_BYTES:
        raise IntelError("import_size")
    levels = 0
    quoted = False
    escaping = False
    for byte in payload:
        if quoted:
            if escaping:
                escaping = False
            elif byte == _ESCAPE:
                escaping = True
            elif byte == _QUOTE:
                quoted = False
        elif byte == _QUOTE:
            quoted = True
        elif byte in (91, 123):
            levels += 1
            if levels > _DEPTH:
                raise IntelError("import_depth")
        elif byte in (93, 125):
            levels -= 1
            if levels < 0:
                raise IntelError("invalid_import")


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise IntelError("duplicate_json_key")
    return result


def _invalid_constant(value: str) -> object:
    raise IntelError("invalid_import")


def indicator(raw: object) -> Indicator:
    try:
        parsed = Indicator.model_validate(raw)
        return parsed.model_copy(update={"value": normalize(parsed.kind, parsed.value)})
    except (ValidationError, ValueError, OverflowError):
        raise IntelError("invalid_indicator") from None


def parse(payload: bytes, input_format: Literal["json", "stix"]) -> tuple[Indicator, ...]:
    _guard(payload)
    try:
        doc = json.loads(
            payload.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant
        )
    except (ValueError, RecursionError):
        raise IntelError("invalid_import") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("objects"), list):
        raise IntelError("invalid_import")
    objects = doc["objects"]
    if not 0 < len(objects) <= MAX_OBJECTS:
        raise IntelError("object_capacity")
    if (
        input_format == "json"
        and set(doc) == {"schema_version", "objects"}
        and type(doc["schema_version"]) is int
        and doc["schema_version"] == 1
    ):
        return tuple(indicator(raw) for raw in objects)
    if (
        input_format == "stix"
        and doc.get("type") == "bundle"
        and set(doc) <= {"type", "id", "objects"}
    ):
        if not _valid_id(doc.get("id"), "bundle"):
            raise IntelError("invalid_stix_id")
        return _stix(objects)
    raise IntelError("unsupported_import_format")


def _valid_id(value: object, kind: str) -> bool:
    return (
        isinstance(value, str)
        and value.startswith(kind + "--")
        and _STIX_ID.fullmatch(value) is not None
    )


def _stix(objects: list[object]) -> tuple[Indicator, ...]:  # noqa: PLR0912
    indicators: dict[str, dict[str, object]] = {}
    targets: dict[str, dict[str, object]] = {}
    relationships: list[dict[str, object]] = []
    seen: set[str] = set()
    for item in objects:
        if not isinstance(item, dict) or item.get("spec_version") != "2.1":
            raise IntelError("unsupported_stix_version")
        kind, uid = item.get("type"), item.get("id")
        if (
            not isinstance(kind, str)
            or not isinstance(uid, str)
            or not _valid_id(uid, kind)
            or uid in seen
        ):
            raise IntelError("invalid_stix_id")
        seen.add(uid)
        if any(
            key in item
            for key in ("object_marking_refs", "granular_markings", "extensions", "defanged")
        ):
            raise IntelError("unsupported_stix_marking_or_extension")
        if kind == "indicator":
            indicators[uid] = _stix_indicator(item, uid)
        elif kind in _TARGETS:
            if item.get("revoked", False) is not False:
                raise IntelError("unsupported_revoked_stix_reference")
            targets[uid] = item
        elif (
            kind == "relationship"
            and item.get("relationship_type") == "indicates"
            and item.get("revoked", False) is False
        ):
            relationships.append(item)
        else:
            raise IntelError("unsupported_stix_object")
    for rel in relationships:
        left, right = rel.get("source_ref"), rel.get("target_ref")
        if (
            not isinstance(left, str)
            or not isinstance(right, str)
            or left not in indicators
            or right not in targets
        ):
            raise IntelError("unsupported_stix_relationship")
        target = targets[right]
        refs = indicators[left]["references"]
        if not isinstance(refs, list) or len(refs) >= _MAX_REFERENCES:
            raise IntelError("relationship_capacity")
        if "start_time" in rel or "stop_time" in rel:
            raise IntelError("unsupported_stix_relationship_window")
        refs.append(
            {
                "kind": target["type"],
                "id": right,
                "technique": _technique(target),
                "relationship_id": rel["id"],
            }
        )
    if not indicators:
        raise IntelError("no_indicators")
    return tuple(indicator(value) for value in indicators.values())


def _technique(target: dict[str, object]) -> str | None:
    if target["type"] != "attack-pattern":
        return None
    refs = target.get("external_references", [])
    if not isinstance(refs, list) or len(refs) > _MAX_REFERENCES:
        raise IntelError("relationship_capacity")
    ids = {
        ref["external_id"]
        for ref in refs
        if isinstance(ref, dict)
        and ref.get("source_name") == "mitre-attack"
        and isinstance(ref.get("external_id"), str)
    }
    if len(ids) > 1:
        raise IntelError("ambiguous_technique_reference")
    return next(iter(ids), None)


def _stix_indicator(obj: dict[str, object], uid: str) -> dict[str, object]:
    pattern = obj.get("pattern")
    if obj.get("pattern_type") != "stix" or obj.get("pattern_version", "2.1") != "2.1":
        raise IntelError("unsupported_stix_pattern")
    match = (
        _PATTERN.fullmatch(pattern)
        if isinstance(pattern, str) and len(pattern) <= _PATTERN_MAX
        else None
    )
    if match is None or (kind := _PATHS.get(match[1])) is None:
        raise IntelError("unsupported_stix_pattern")
    value = normalize(kind, match[2])
    if kind is Kind.IP and ip_address(value).version != (4 if match[1].startswith("ipv4") else 6):
        raise IntelError("invalid_indicator")
    if not all(isinstance(obj.get(key), str) for key in ("created", "modified", "valid_from")):
        raise IntelError("invalid_stix_timestamp")
    return {
        "id": uid,
        "kind": kind,
        "value": value,
        "modified": obj["modified"],
        "published": obj["created"],
        "valid_from": obj["valid_from"],
        "valid_until": obj.get("valid_until"),
        "revoked": obj.get("revoked", False),
        "confidence": obj.get("confidence"),
        "references": [],
    }
