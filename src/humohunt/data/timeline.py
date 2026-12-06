"""
Per-host time resolution (SPEC §3.5: event vs ingest time, clock-skew detection and correction).

1. **Local-time offset.** Records carrying both a host UTC stamp (Sysmon ``UtcTime``) and a
   zone-less local field (``TimeCreated``/``EventTime``) reveal how that host/collector renders
   local time. Per (host, field) the robust median of ``host_utc - local`` is the offset; it is
   accepted only with enough samples and low dispersion. Offsets within a few seconds of a
   15-minute multiple are snapped to it (time-zone offsets are such multiples; the residue is
   sub-second rendering noise). Records with only a local time are then corrected with it.
2. **Clock skew vs collector.** Records with an authoritative event time and a shipper timestamp
   give the lag ``collector - event``. A large, stable median lag per host is reported as a clock
   skew finding. Event times are *not* rewritten — the host's clock is the evidence; the skew is
   provided for correlation across sources.
3. **Disagreement.** Where one record carries two zone-aware times that disagree beyond tolerance
   (e.g. Sysmon ``UtcTime`` 5 h away from ``TimeCreated ...Z``), it is reported per host.
"""

from __future__ import annotations

import statistics
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from humohunt.data.model import TimeBasis, TimeEvidence
from humohunt.data.windows.times import naive_local

MIN_SAMPLES = 3
MAX_OFFSET_MAD_SECONDS = 2.0
TZ_SNAP_SECONDS = 5.0
SKEW_THRESHOLD_SECONDS = 300.0
DISAGREEMENT_SECONDS = 300.0


@dataclass(frozen=True)
class OffsetEstimate:
    host: str
    field: str
    offset_seconds: float
    samples: int
    mad_seconds: float
    snapped_to_timezone: bool


@dataclass(frozen=True)
class SkewFinding:
    host: str
    median_lag_seconds: float  # collector_time - event_time; positive = host behind collector
    samples: int
    kind: str  # "clock_skew_vs_collector" | "time_sources_disagree"


@dataclass
class TimeReport:
    offsets: dict[tuple[str, str], OffsetEstimate] = field(default_factory=dict)
    skews: list[SkewFinding] = field(default_factory=list)
    basis_counts: dict[str, int] = field(default_factory=dict)


def _mad(values: list[float], center: float) -> float:
    return statistics.median(abs(v - center) for v in values)


def _snap(seconds: float) -> tuple[float, bool]:
    quarter = 900.0
    nearest = round(seconds / quarter) * quarter
    if abs(seconds - nearest) <= TZ_SNAP_SECONDS:
        return nearest, True
    return seconds, False


def estimate_offsets(
    items: Iterable[tuple[str | None, TimeEvidence]],
) -> dict[tuple[str, str], OffsetEstimate]:
    samples: dict[tuple[str, str], list[float]] = defaultdict(list)
    for host, ev in items:
        local = naive_local(ev)
        if host is None or ev.host_utc is None or local is None:
            continue
        field_name, local_dt = local
        delta = (ev.host_utc - local_dt.replace(tzinfo=UTC)).total_seconds()
        samples[(host, field_name)].append(delta)
    out: dict[tuple[str, str], OffsetEstimate] = {}
    for key, values in samples.items():
        if len(values) < MIN_SAMPLES:
            continue
        median = statistics.median(values)
        mad = _mad(values, median)
        if mad > MAX_OFFSET_MAD_SECONDS:
            continue
        offset, snapped = _snap(median)
        out[key] = OffsetEstimate(key[0], key[1], offset, len(values), mad, snapped)
    return out


def resolve(
    host: str | None,
    ev: TimeEvidence,
    offsets: dict[tuple[str, str], OffsetEstimate],
    ingest_time: datetime,
) -> tuple[datetime, TimeBasis, float | None]:
    """Picks the event time by explicit priority; returns (utc_time, basis, applied_offset)."""
    if ev.host_utc is not None:
        return ev.host_utc.astimezone(UTC), TimeBasis.HOST_UTC, None
    if ev.record_time is not None and ev.record_time.tzinfo is not None:
        return ev.record_time.astimezone(UTC), TimeBasis.RECORD_UTC, None
    local = naive_local(ev)
    if local is not None and host is not None:
        estimate = offsets.get((host, local[0]))
        if estimate is not None:
            corrected = local[1].replace(tzinfo=UTC) + timedelta(seconds=estimate.offset_seconds)
            return corrected, TimeBasis.LOCAL_CORRECTED, estimate.offset_seconds
    if ev.collector_time is not None:
        return ev.collector_time.astimezone(UTC), TimeBasis.COLLECTOR, None
    if local is not None:
        return local[1].replace(tzinfo=UTC), TimeBasis.LOCAL_UNVERIFIED, None
    return ingest_time, TimeBasis.MISSING, None


def detect_skew(
    resolved: Iterable[tuple[str | None, TimeEvidence, datetime, TimeBasis]],
) -> list[SkewFinding]:
    lags: dict[str, list[float]] = defaultdict(list)
    disagreements: dict[str, list[float]] = defaultdict(list)
    trusted = {TimeBasis.HOST_UTC, TimeBasis.RECORD_UTC, TimeBasis.LOCAL_CORRECTED}
    for host, ev, event_time, basis in resolved:
        if host is None:
            continue
        if basis in trusted and ev.collector_time is not None:
            lags[host].append((ev.collector_time - event_time).total_seconds())
        if ev.host_utc is not None and ev.record_time is not None and ev.record_time.tzinfo:
            disagreements[host].append((ev.record_time - ev.host_utc).total_seconds())
    findings: list[SkewFinding] = []
    for host, values in sorted(lags.items()):
        median = statistics.median(values)
        if len(values) >= MIN_SAMPLES and abs(median) >= SKEW_THRESHOLD_SECONDS:
            findings.append(SkewFinding(host, median, len(values), "clock_skew_vs_collector"))
    for host, values in sorted(disagreements.items()):
        median = statistics.median(values)
        if len(values) >= MIN_SAMPLES and abs(median) >= DISAGREEMENT_SECONDS:
            findings.append(SkewFinding(host, median, len(values), "time_sources_disagree"))
    return findings
