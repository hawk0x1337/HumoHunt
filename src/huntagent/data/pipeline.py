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

from huntagent.core.logging import get_logger
from huntagent.data.model import (
    MappingStatus,
    NormalizedEvent,
    QuarantineReason,
    QuarantineRecord,
    RawRecord,
    TimeEvidence,
    make_event_id,
)
from huntagent.data.ndjson import MAX_EXCERPT, ParsedLine, ReadStats, iter_ndjson
from huntagent.data.ocsf import validate_event
from huntagent.data.timeline import TimeReport, detect_skew, estimate_offsets, resolve
from huntagent.data.windows.mapping import Draft, MappingError, map_record
from huntagent.data.windows.times import extract_time_evidence

_log = get_logger(__name__)


@dataclass
class NormalizationResult:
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
    excerpt = raw.raw if len(raw.raw) <= MAX_EXCERPT else raw.raw[:MAX_EXCERPT] + "...[truncated]"
    return QuarantineRecord(
        source=raw.source, line_no=raw.line_no, reason=reason, detail=detail[:300],
        raw_sha256=raw.raw_sha256, raw_excerpt=excerpt,
    )  # fmt: skip


def normalize_windows_ndjson(
    stream: IO[bytes],
    *,
    source: str,
    tenant_id: str,
    ingest_time: datetime | None = None,
) -> NormalizationResult:
    result = NormalizationResult()
    ingest = ingest_time or datetime.now(UTC)
    staged: list[tuple[RawRecord, Draft, TimeEvidence]] = []

    for item in iter_ndjson(stream, source, result.read):
        if not isinstance(item, ParsedLine):
            result.quarantine.append(item)
            continue
        try:
            draft = map_record(item.obj)
        except MappingError as exc:
            result.read.quarantine(QuarantineReason.MISSING_REQUIRED_FIELD)
            result.quarantine.append(
                _quarantine(item.record, QuarantineReason.MISSING_REQUIRED_FIELD, str(exc))
            )
            continue
        staged.append((item.record, draft, extract_time_evidence(item.obj)))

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
        ocsf = draft.ocsf
        key = f"{draft.source_type}:{draft.event_code}"
        if ocsf is not None:
            ocsf = {**ocsf, "time": int(event_time.timestamp() * 1000)}
            ocsf["metadata"] = {**ocsf["metadata"], "logged_time": int(ingest.timestamp() * 1000)}
            original = evidence.originals.get("UtcTime") or evidence.originals.get("TimeCreated")
            if original:
                ocsf["metadata"]["original_time"] = original
            problems = validate_event(ocsf)
            if problems:
                # A schema violation is a mapper bug: keep the record, never emit invalid OCSF.
                _log.error("ocsf_schema_violation", key=key, problems=problems[:5])
                result.read.quarantine(QuarantineReason.SCHEMA_VIOLATION)
                result.quarantine.append(
                    _quarantine(raw, QuarantineReason.SCHEMA_VIOLATION, "; ".join(problems[:5]))
                )
                continue
            result.mapped_by_code[key] += 1
        else:
            result.unmapped_by_code[key] += 1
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
                mapping=MappingStatus.MAPPED
                if ocsf is not None
                else MappingStatus.UNMAPPED_EVENT_TYPE,
                ocsf=ocsf,
                notes=tuple(draft.notes),
            )
        )
    result.time.skews = detect_skew(resolved_for_skew)
    return result
