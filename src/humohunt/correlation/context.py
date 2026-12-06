"""Qualified entity joins and bounded analytical references."""

import hashlib
import json
import re
from dataclasses import dataclass

from humohunt.behavior.engine import Finding as BehavioralFinding
from humohunt.behavior.features import FeatureKind, extract
from humohunt.context.entities import Authority, resolve
from humohunt.correlation.rules import Join
from humohunt.data.model import FieldAvailability, NormalizedEvent
from humohunt.detection.engine import Finding as DetectionFinding
from humohunt.detection.engine import Outcome
from humohunt.detection.rules import Family
from humohunt.privacy import MASK

LABEL = re.compile(r"[A-Za-z0-9_.:-]{1,96}")


@dataclass(frozen=True)
class Analytics:
    detection: DetectionFinding | None = None
    behavior: BehavioralFinding | None = None


def _identifier(event: NormalizedEvent, field: str, path: tuple[str, ...]) -> str | None:
    quality = event.quality
    if quality is None or quality.field_availability.get(field) is not FieldAvailability.PRESENT:
        return None
    if field in quality.field_actions:
        return None
    value: object = event.ocsf
    for segment in path:
        value = value.get(segment) if isinstance(value, dict) else None
    return value if isinstance(value, str) and value != MASK and LABEL.fullmatch(value) else None


def join_key(event: NormalizedEvent, authority: Authority, join: Join) -> str | None:
    asset = resolve(authority, "asset")
    if asset is None or asset.tenant != event.tenant_id:
        return None
    if join == "process":
        path: tuple[str, ...]
        if event.event_code == 10:  # noqa: PLR2004 - Sysmon process access
            field, path = "TargetProcessGUID", ("process", "uid")
        elif event.event_code in (1, 5):
            field, path = "ProcessGuid", ("process", "uid")
        else:
            field, path = "ProcessGuid", ("actor", "process", "uid")
        entity = resolve(authority, "process", _identifier(event, field, path))
    elif join == "account":
        entity = resolve(authority, "account", _identifier(event, "TargetUserSid", ("user", "uid")))
    else:
        entity = asset
    if entity is None:
        return None
    # Account scope is still asset-local. Persist no raw SID or process GUID in sequence state.
    return hashlib.sha256(json.dumps([asset.key, entity.kind, entity.key]).encode()).hexdigest()


def references(
    event: NormalizedEvent, authority: Authority, analytics: Analytics
) -> tuple[tuple[str, str] | None, tuple[FeatureKind, str] | None]:
    detection, behavior = analytics.detection, analytics.behavior
    detection_ref = None
    behavior_ref = None
    if (
        detection is not None
        and detection.schema_version == 1
        and detection.outcome is Outcome.MATCH
        and detection.tenant_id == event.tenant_id
        and detection.evidence_id == event.event_id
        and detection.event_time == event.event_time
        and LABEL.fullmatch(detection.finding_id)
        and LABEL.fullmatch(detection.rule_id)
    ):
        identity = json.dumps(
            [
                detection.schema_version,
                event.tenant_id,
                event.event_id,
                detection.rule_id,
                detection.rule_version,
            ],
            ensure_ascii=True,
            separators=(",", ":"),
        )
        if (
            detection.finding_id
            == "finding_" + hashlib.sha256(identity.encode("ascii")).hexdigest()
        ):
            detection_ref = (detection.rule_id, detection.finding_id)
    if (
        behavior is not None
        and behavior.schema_version == 1
        and behavior.scope == (authority.tenant, authority.asset, authority.boot)
        and event.event_id in behavior.evidence_ids
        and behavior.window_start <= event.event_time.timestamp() < behavior.window_end
    ):
        # Verify the Phase 08 ID using the current event as the threshold-crossing observation.
        identity = json.dumps(
            [
                behavior.schema_version,
                behavior.analyzer,
                behavior.analyzer_version,
                behavior.configuration_digest,
                behavior.scope,
                behavior.feature,
                behavior.window_start,
                event.event_id,
            ]
        )
        if behavior.finding_id == "behavior_" + hashlib.sha256(identity.encode()).hexdigest():
            behavior_ref = (behavior.feature, behavior.finding_id)
    return detection_ref, behavior_ref


def interpreter(event: NormalizedEvent, family: Family) -> bool | None:
    if family not in (("windows.sysmon", 1), ("windows.security", 4688)):
        return False
    observation = extract(event)
    if observation.limitations and not any(
        feature.kind is FeatureKind.INTERPRETER for feature in observation.features
    ):
        return None
    return any(feature.kind is FeatureKind.INTERPRETER for feature in observation.features)
