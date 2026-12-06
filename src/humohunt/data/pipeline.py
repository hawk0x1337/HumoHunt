"""
Windows NDJSON -> normalized OCSF events, with quarantine and a measurable report.

Batch mode (one stream at a time, in memory). Time offsets need a per-host view, so records are
mapped first and finalized after offsets are estimated. Streaming with incremental per-host state
is Phase 1.5 (SPEC §3.7).
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import IO

from humohunt.core.logging import get_logger
from humohunt.data.model import (
    EvidenceQuality,
    MappingStatus,
    NormalizedEvent,
    QuarantineReason,
    QuarantineRecord,
    RawRecord,
    TimeBasis,
    TimeEvidence,
    make_event_id,
)
from humohunt.data.ndjson import ParsedLine, ReadStats, iter_ndjson
from humohunt.data.ocsf import validate_event
from humohunt.data.timeline import (
    DISAGREEMENT_SECONDS,
    TimeReport,
    detect_skew,
    estimate_offsets,
    resolve,
)
from humohunt.data.windows.mapping import Draft, MappingError, map_record
from humohunt.data.windows.times import extract_time_evidence
from humohunt.privacy import (
    MASK,
    PrivacyMode,
    PrivacyStats,
    resolve_mode,
    sanitize_record,
    sensitive_text,
)

_log = get_logger(__name__)


@dataclass
class NormalizationResult:
    privacy: PrivacyStats = field(default_factory=PrivacyStats)
    events: list[NormalizedEvent] = field(default_factory=list)
    quarantine: list[QuarantineRecord] = field(default_factory=list)
    read: ReadStats = field(default_factory=ReadStats)
    time: TimeReport = field(default_factory=TimeReport)
    mapped_by_code: Counter[str] = field(default_factory=Counter)
    unmapped_by_code: Counter[str] = field(default_factory=Counter)
    # Exact duplicates (byte-identical records => identical evidence ID): first occurrence is the
    # event; later line numbers are recorded here, so nothing disappears silently.
    duplicates: dict[str, list[int]] = field(default_factory=dict)

    @property
    def duplicate_count(self) -> int:
        return sum(len(v) for v in self.duplicates.values())

    # Two different metrics — never report one without the other:
    #   parse_rate        = the record was read and accounted for (event or recognized duplicate);
    #   ocsf_mapping_rate = the event was normalized into an OCSF class (what hunting can query).

    @property
    def records(self) -> int:
        """Non-blank input records."""
        return self.read.lines - self.read.blank

    @property
    def parse_rate(self) -> float:
        """(unique events + recognized exact duplicates) / non-blank input records."""
        return (
            1.0 if self.records == 0 else (len(self.events) + self.duplicate_count) / self.records
        )

    @property
    def ocsf_mapped(self) -> int:
        return sum(1 for e in self.events if e.mapping is MappingStatus.MAPPED)

    @property
    def ocsf_mapping_rate(self) -> float:
        """OCSF-mapped unique events / unique events (duplicates counted once)."""
        return 0.0 if not self.events else self.ocsf_mapped / len(self.events)


def _quarantine(raw: RawRecord, reason: QuarantineReason, detail: str) -> QuarantineRecord:
    return QuarantineRecord(
        source=raw.source, line_no=raw.line_no, reason=reason, detail=detail[:300],
        raw_sha256=raw.raw_sha256, raw_excerpt="",
    )  # fmt: skip


def normalize_windows_ndjson(
    stream: IO[bytes],
    *,
    source: str,
    tenant_id: str,
    ingest_time: datetime | None = None,
    privacy_mode: PrivacyMode | None = None,
) -> NormalizationResult:
    mode = resolve_mode(privacy_mode)
    if mode is PrivacyMode.STRICT or sensitive_text(source):
        source = MASK
    result = NormalizationResult()
    ingest = ingest_time or datetime.now(UTC)
    staged: list[tuple[RawRecord, Draft, TimeEvidence]] = []

    for item in iter_ndjson(stream, source, result.read):
        if not isinstance(item, ParsedLine):
            result.quarantine.append(item)
            continue
        safe = sanitize_record(item.obj, mode, result.privacy)
        try:
            draft = map_record(safe, dict(result.privacy.field_actions))
            draft.privacy_mode = mode.value
        except MappingError as exc:
            result.read.quarantine(QuarantineReason.MISSING_REQUIRED_FIELD)
            result.quarantine.append(
                _quarantine(item.record, QuarantineReason.MISSING_REQUIRED_FIELD, str(exc))
            )
            continue
        staged.append((item.record, draft, extract_time_evidence(safe)))

    result.time.offsets = estimate_offsets((d.host, ev) for _, d, ev in staged)
    resolved_for_skew = []
    first_line: dict[str, int] = {}
    for raw, draft, evidence in staged:
        event_id = make_event_id(tenant_id, draft.source_type, raw.raw_sha256)
        if event_id in first_line:
            result.duplicates.setdefault(event_id, []).append(raw.line_no)
            continue
        first_line[event_id] = raw.line_no
        event_time, basis, offset = resolve(draft.host, evidence, result.time.offsets, ingest)
        resolved_for_skew.append((draft.host, evidence, event_time, basis))
        result.time.basis_counts[basis.value] = result.time.basis_counts.get(basis.value, 0) + 1
        _finish_record(
            result,
            raw,
            draft,
            evidence,
            tenant_id=tenant_id,
            ingest=ingest,
            event_id=event_id,
            event_time=event_time,
            basis=basis,
            offset=offset,
        )
    result.time.skews = detect_skew(resolved_for_skew)
    return result


def _finish_record(
    result: NormalizationResult,
    raw: RawRecord,
    draft: Draft,
    evidence: TimeEvidence,
    *,
    tenant_id: str,
    ingest: datetime,
    event_id: str,
    event_time: datetime,
    basis: TimeBasis,
    offset: float | None,
) -> None:
    ocsf = draft.ocsf
    key = f"{draft.source_type}:{draft.event_code}"
    if ocsf is not None:
        ocsf = {**ocsf, "time": int(event_time.timestamp() * 1000)}
        ocsf["metadata"] = {**ocsf["metadata"], "logged_time": int(ingest.timestamp() * 1000)}
        original = evidence.originals.get("UtcTime") or evidence.originals.get("TimeCreated")
        if original:
            ocsf["metadata"]["original_time"] = original
        problems = validate_event(ocsf)
        if (
            draft.privacy_mode == PrivacyMode.STRICT.value
            and draft.source_type == "windows.security"
            and draft.event_code == 4688  # noqa: PLR2004
            and "process" not in ocsf
            and any(
                draft.field_actions.get(field) == "removed"
                for field in ("CommandLine", "NewProcessName")
            )
            and problems == ["process_activity.process: required attribute missing"]
        ):
            draft.flags.append("projection_unavailable_after_privacy")
            ocsf = None
        elif problems:
            # A schema violation is a mapper bug: keep the record, never emit invalid OCSF.
            _log.error("ocsf_schema_violation", key=key, problem_count=len(problems))
            result.read.quarantine(QuarantineReason.SCHEMA_VIOLATION)
            result.quarantine.append(
                _quarantine(raw, QuarantineReason.SCHEMA_VIOLATION, "ocsf_schema_violation")
            )
            return
    if ocsf is not None:
        result.mapped_by_code[key] += 1
    else:
        result.unmapped_by_code[key] += 1
    disagreement = (
        evidence.host_utc is not None
        and evidence.record_time is not None
        and evidence.record_time.tzinfo is not None
        and abs((evidence.host_utc - evidence.record_time).total_seconds()) >= DISAGREEMENT_SECONDS
    )
    if disagreement:
        draft.flags.append("source_times_disagree")
    future = event_time.replace(tzinfo=event_time.tzinfo or UTC) > ingest.replace(
        tzinfo=ingest.tzinfo or UTC
    )
    if future:
        draft.flags.append("event_after_collection")
    result.events.append(
        NormalizedEvent(
            event_id=event_id,
            tenant_id=tenant_id,
            source_type=draft.source_type,
            event_code=draft.event_code,
            host=draft.host,
            raw_sha256=raw.raw_sha256,
            source=raw.source,
            line_no=raw.line_no,
            ingest_time=ingest,
            event_time=event_time,
            time_basis=basis,
            time_evidence=evidence,
            clock_offset_seconds=offset,
            mapping=MappingStatus.MAPPED if ocsf is not None else MappingStatus.UNMAPPED_EVENT_TYPE,
            ocsf=ocsf,
            quality=EvidenceQuality(
                mapping_version=3,
                field_availability=draft.field_availability,
                source_version=draft.source_version,
                privacy_mode=draft.privacy_mode,
                field_actions=draft.field_actions,
                schema_validated=ocsf is not None,
                time_fallback=basis is TimeBasis.MISSING,
                clock_uncertain=disagreement
                or future
                or basis not in (TimeBasis.HOST_UTC, TimeBasis.RECORD_UTC),
                flags=tuple(dict.fromkeys(draft.flags)),
            ),
            notes=tuple(draft.notes),
        )
    )
