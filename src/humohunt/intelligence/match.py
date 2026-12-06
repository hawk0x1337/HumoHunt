"""Privacy-gated evidence extraction, lifecycle, fusion and sanitized export."""

import hashlib
import json
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime
from ipaddress import IPv4Address, IPv4Network, IPv6Network, ip_address

from humohunt.data.model import FieldAvailability, MappingStatus, NormalizedEvent, TimeBasis
from humohunt.intelligence.ingest import index_key, normalize
from humohunt.intelligence.model import (
    TOKEN,
    Attribution,
    Enrichment,
    Indicator,
    IntelError,
    Kind,
    Outcome,
    Result,
    Snapshot,
    Source,
    State,
    stamp,
)
from humohunt.intelligence.store import Store

_MAX_HASHES = 16
_MAPPING_VERSION = 3
_FIELDS = {
    ("windows.sysmon", 3): (
        ("SourceIp", Kind.IP, ("src_endpoint", "ip")),
        ("DestinationIp", Kind.IP, ("dst_endpoint", "ip")),
    ),
    ("windows.security", 4624): (("IpAddress", Kind.IP, ("src_endpoint", "ip")),),
    ("windows.security", 4625): (("IpAddress", Kind.IP, ("src_endpoint", "ip")),),
    ("windows.sysmon", 22): (("QueryName", Kind.DOMAIN, ("query", "hostname")),),
    ("windows.sysmon", 1): (("Hashes", None, ("process", "file", "hashes")),),
}
_HASHES = {1: Kind.MD5, 2: Kind.SHA1, 3: Kind.SHA256}


def _field(event: NormalizedEvent, path: tuple[str, ...]) -> object:
    value: object = event.ocsf
    for key in path:
        value = value.get(key) if isinstance(value, dict) else None
    return value


def _hash_values(value: object) -> tuple[tuple[Kind, str], ...]:
    if not isinstance(value, list) or not 1 <= len(value) <= _MAX_HASHES:
        raise IntelError("invalid_observable")
    results = []
    for item in value:
        if not isinstance(item, dict):
            raise IntelError("invalid_observable")
        algorithm, digest = item.get("algorithm_id"), item.get("value")
        if type(algorithm) is int and algorithm in _HASHES and isinstance(digest, str):
            kind = _HASHES[algorithm]
            results.append((kind, normalize(kind, digest)))
    if not results:
        raise IntelError("unsupported_hash")
    return tuple(results)


def observations(event: NormalizedEvent) -> tuple[set[tuple[Kind, str, str]], set[str]]:
    family = (event.source_type, event.event_code)
    quality = event.quality
    if (
        family not in _FIELDS
        or event.mapping != MappingStatus.MAPPED
        or quality is None
        or not quality.schema_validated
        or quality.mapping_version != _MAPPING_VERSION
    ):
        return set(), {"unsupported_evidence"}
    values: set[tuple[Kind, str, str]] = set()
    limitations: set[str] = set()
    for field, kind, path in _FIELDS[family]:
        availability = quality.field_availability.get(field, FieldAvailability.UNKNOWN)
        if field in quality.field_actions or availability is not FieldAvailability.PRESENT:
            limitations.add(
                f"{field}:{availability}"
                if field not in quality.field_actions
                else f"{field}:restricted"
            )
            continue
        raw = _field(event, path)
        try:
            if kind is None:
                values.update((algorithm, value, field) for algorithm, value in _hash_values(raw))
            elif isinstance(raw, str):
                values.add((kind, normalize(kind, raw), field))
            else:
                limitations.add(f"{field}:unknown")
        except IntelError:
            limitations.add(f"{field}:invalid")
    return values, limitations


def _keys(kind: Kind, value: str) -> tuple[str, ...]:
    result = [index_key(kind, value)]
    if kind is Kind.IP:
        address = ip_address(value)
        ipv4 = isinstance(address, IPv4Address)
        network = IPv4Network if ipv4 else IPv6Network
        first = 8 if ipv4 else 16
        # Compute each qualified enclosing prefix exactly once, without parsing netmasks.
        bits = address.max_prefixlen
        number = int(address)
        result.extend(
            index_key(Kind.CIDR, str(network((number >> shift << shift, bits - shift))))
            for shift in range(bits - first + 1)
        )
    elif kind is Kind.DOMAIN:
        labels = value.split(".")
        result.extend(
            index_key(Kind.SUBDOMAIN, ".".join(labels[i:])) for i in range(1, len(labels) - 1)
        )
    return tuple(result)


def lifecycle(item: Indicator, source: Source, instant: datetime) -> State:
    observed = stamp(instant)
    if item.revoked:
        return State.REVOKED
    if item.valid_until is not None and observed >= stamp(item.valid_until):
        return State.EXPIRED
    if observed < stamp(item.valid_from) or source.trust == "unverified":
        return State.UNVERIFIED
    return State.ACTIVE


@dataclass(frozen=True)
class LifecycleProjection:
    source: str
    version: str
    upstream: str
    object_id: str
    revision: str
    valid_from: str
    valid_until: str | None
    observed: State
    evaluated: State
    assertion: str


def shareable_lifecycle(
    store: Store,
    event: NormalizedEvent,
    snapshot: Snapshot,
) -> tuple[LifecycleProjection, ...]:
    """Project only authorized observable matches and shareable assertion metadata."""
    if event.tenant_id != store.tenant:
        raise IntelError("evidence_scope_mismatch")
    if _time(event, snapshot) is None:
        return ()
    values, limitations = observations(event)
    if not values or limitations:
        return ()
    keys = tuple(sorted({key for kind, value, _ in values for key in _keys(kind, value)}))
    matches = store.lookup(keys, snapshot)
    if any(
        "local_only" in (source.handling, item.handling) or source.trust != "reviewed"
        for source, item, _ in matches
    ):
        return ()
    return tuple(
        LifecycleProjection(
            source.id,
            source.version,
            source.upstream,
            item.id,
            stamp(item.modified),
            stamp(item.valid_from),
            stamp(item.valid_until) if item.valid_until else None,
            lifecycle(item, source, event.event_time),
            lifecycle(item, source, snapshot.evaluation_time),
            item.assertion,
        )
        for source, item, _ in matches
    )


def _time(event: NormalizedEvent, snapshot: Snapshot) -> str | None:
    quality = event.quality
    if (
        quality is None
        or quality.clock_uncertain
        or quality.time_fallback
        or event.time_basis not in (TimeBasis.HOST_UTC, TimeBasis.RECORD_UTC)
    ):
        return None
    try:
        observed = stamp(event.event_time)
        return observed if observed <= stamp(snapshot.evaluation_time) else None
    except IntelError:
        return None


def match(store: Store, event: NormalizedEvent, snapshot: Snapshot) -> Result:  # noqa: PLR0912
    if event.tenant_id != store.tenant:
        raise IntelError("evidence_scope_mismatch")
    if not TOKEN.fullmatch(event.event_id):
        raise IntelError("invalid_evidence_reference")
    observed = _time(event, snapshot)
    if observed is None:
        return Result(Outcome.UNKNOWN, limitations=("unreliable_observation_time",))
    values, limitations = observations(event)
    if event.quality is not None and "source_version_unverified" in event.quality.flags:
        limitations.add("source_version_unverified")
    if not values:
        return Result(Outcome.UNKNOWN, limitations=tuple(sorted(limitations)))
    index: dict[str, set[tuple[Kind, str, str]]] = defaultdict(set)
    for kind, value, field in values:
        for key in _keys(kind, value):
            index[key].add((kind, value, field))
    try:
        matched = store.lookup(tuple(sorted(index)), snapshot)
    except IntelError as exc:
        if str(exc) not in (
            "candidate_capacity",
            "lookup_capacity",
            "lookup_deadline",
            "storage_busy",
        ):
            raise
        return Result(Outcome.UNKNOWN, limitations=tuple(sorted(limitations | {str(exc)})))
    groups: dict[tuple[Kind, str, str], list[tuple[Source, Indicator, str]]] = defaultdict(list)
    for source, item, imported in matched:
        current = lifecycle(item, source, event.event_time)
        if current is State.REVOKED:
            limitations.add("revoked_indicator_excluded")
            continue
        if current is State.EXPIRED or observed < stamp(item.valid_from):
            limitations.add("indicator_outside_observation_validity")
            continue
        for observable in index[index_key(item.kind, item.value)]:
            groups[observable].append((source, item, imported))
    found = _fuse(groups, event, snapshot, observed, limitations)
    if not found:
        return Result(
            Outcome.UNKNOWN if any(":" in code for code in limitations) else Outcome.NO_MATCH,
            limitations=tuple(sorted(limitations)),
        )
    outcome = Outcome.CONFLICTED if any(item.conflict for item in found) else Outcome.MATCH
    return Result(outcome, found, tuple(sorted(limitations)))


def _fuse(
    groups: dict[tuple[Kind, str, str], list[tuple[Source, Indicator, str]]],
    event: NormalizedEvent,
    snapshot: Snapshot,
    observed: str,
    limitations: set[str],
) -> tuple[Enrichment, ...]:
    output: dict[str, Enrichment] = {}
    for observable, assertions in sorted(groups.items()):
        positions = {item.assertion for _, item, _ in assertions}
        conflict = {"benign", "suspicious"} <= positions
        for source, item, imported in assertions:
            independent = len(
                {
                    src.upstream
                    for src, other, _ in assertions
                    if src.trust == "reviewed" and item.assertion == other.assertion
                }
            )
            revision = stamp(item.modified)
            identity = json.dumps(
                [
                    1,
                    event.tenant_id,
                    event.event_id,
                    source.id,
                    source.version,
                    item.id,
                    revision,
                    observable[2],
                ],
                separators=(",", ":"),
                ensure_ascii=True,
            )
            identifier = "intel_" + hashlib.sha256(identity.encode("ascii")).hexdigest()
            current = lifecycle(item, source, snapshot.evaluation_time)
            attribution = Attribution(
                source,
                item.id,
                revision,
                stamp(item.published) if item.published else None,
                imported,
                stamp(item.valid_from),
                stamp(item.valid_until) if item.valid_until else None,
                item.confidence,
                "local_only" if "local_only" in (item.handling, source.handling) else "shareable",
                item.references,
                item.assertion,
                State.CONFLICTED if conflict else current,
                current is State.EXPIRED,
            )
            output[identifier] = Enrichment(
                identifier,
                event.tenant_id,
                event.event_id,
                item.kind,
                observable[2],
                observed,
                attribution,
                conflict,
                independent,
                tuple(sorted(limitations)),
            )
    return tuple(output[key] for key in sorted(output))


def export(enrichment: Enrichment) -> str:
    """Stable sanitized serialization. External authorization is owned by the caller."""
    if enrichment.attribution.handling != "shareable":
        raise IntelError("sharing_restricted")
    body = asdict(enrichment)
    attribution = body["attribution"]
    attribution["source"] = enrichment.attribution.source.model_dump(mode="json")
    attribution["references"] = [
        reference.model_dump(mode="json") for reference in enrichment.attribution.references
    ]
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
