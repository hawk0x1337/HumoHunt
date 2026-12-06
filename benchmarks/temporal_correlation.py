"""Synthetic temporal correlation capacity and pacing workloads."""

import argparse
import ctypes
import json
import sys
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path

from humohunt.behavior.engine import Analyzer, Scope
from humohunt.context.entities import Authority
from humohunt.correlation.context import Analytics
from humohunt.correlation.engine import Config, Correlator
from humohunt.correlation.rules import load_rules
from humohunt.data.model import NormalizedEvent
from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.detection.engine import Detector
from humohunt.detection.rules import load_rules as detection_rules
from humohunt.privacy import PrivacyMode

START = datetime(2026, 1, 1, tzinfo=UTC)
SYS = "Microsoft-Windows-Sysmon/Operational"
GUID = "{01234567-89ab-cdef-0123-456789abcdef}"
RULES = Path("src/humohunt/correlation/starter-v1.json")


def normalize(launch: bool, at: datetime) -> NormalizedEvent:
    payload = {
        "Channel": SYS,
        "EventID": 1 if launch else 3,
        "Image": "powershell.exe",
        "ProcessGuid": GUID,
        "ProcessId": 42,
        "TimeCreated": at.isoformat(),
    }
    if not launch:
        payload.update(SourceIp="127.0.0.1", DestinationPort=443)
    return normalize_windows_ndjson(
        BytesIO(json.dumps(payload).encode() + b"\n"),
        source="benchmark",
        tenant_id="lab",
        privacy_mode=PrivacyMode.STANDARD,
        ingest_time=at,
    ).events[0]


def peak() -> int | None:
    buffer = ctypes.create_string_buffer(8 + 8 * ctypes.sizeof(ctypes.c_size_t))
    if ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(-1), buffer, len(buffer)):
        return ctypes.c_size_t.from_buffer(buffer, 8).value
    return None


def run(args: argparse.Namespace) -> dict[str, object]:  # noqa: PLR0915 - benchmark orchestration
    inputs = (normalize(False, START), normalize(True, START))
    config = (
        Config(max_sequences=2048, max_scopes=1024, max_per_rule=1024, max_reorder=1024)
        if args.expanded
        else Config()
    )
    engine = Correlator(load_rules(RULES), config)
    detector = Detector(detection_rules(Path("src/humohunt/detection/starter-v1.json")))
    behavior = Analyzer()
    counts: Counter[str] = Counter()
    buckets = [0] * 10001
    findings = 0
    peak_partial = 0
    peak_reorder = 0
    begin, cpu = time.perf_counter(), time.process_time()
    for index in range(args.size):
        serial = index ^ 1 if args.workload == "reorder" else index
        if args.rate:
            delay = begin + index / args.rate - time.perf_counter()
            if delay > 0:
                time.sleep(delay)
        timestamp = START + timedelta(milliseconds=serial)
        launch = args.workload == "cardinality" or serial % (
            8 if args.workload == "overlap" else 2
        ) != (7 if args.workload == "overlap" else 1)
        if args.mode == "normalize":
            record = normalize(launch, timestamp)
        else:
            record = inputs[int(launch)].model_copy(
                update={"event_time": timestamp, "ingest_time": timestamp}
            )
        record = record.model_copy(update={"event_id": f"e-{serial}"})
        asset = f"a-{serial if args.workload == 'cardinality' else serial // 8 % 16}"
        authority = Authority("lab", asset, "boot")
        analytic = Analytics()
        entered = time.perf_counter_ns()
        if args.mode != "correlation":
            detections = detector.evaluate(record)
            evaluated = behavior.ingest(record, Scope(asset, "boot"))
            first = next((item.finding for item in detections if item.finding), None)
            second = next((item.finding for item in evaluated.features if item.finding), None)
            analytic = Analytics(first, second)
        result = engine.push(record, authority, analytic)
        buckets[min(len(buckets) - 1, (time.perf_counter_ns() - entered) // 1000)] += 1
        counts[result.disposition] += 1
        findings += len(result.findings)
        if index % 128 == 0 or index + 1 == args.size:
            snapshot = engine.diagnostics()
            peak_partial = max(peak_partial, snapshot["partial_matches"])
            peak_reorder = max(peak_reorder, snapshot["reorder_depth"])
    findings += len(engine.finish().findings)
    elapsed = time.perf_counter() - begin
    used_cpu = time.process_time() - cpu
    targets = [0.5, 0.95, 0.99]
    quantiles = []
    seen = 0
    for bucket, n in enumerate(buckets):
        seen += n
        while targets and seen >= args.size * targets[0]:
            targets.pop(0)
            quantiles.append(bucket)
    return {
        "events": args.size,
        "mode": args.mode,
        "workload": args.workload,
        "offered_eps": args.rate or None,
        "expanded": args.expanded,
        "eps": args.size / elapsed,
        "seconds": elapsed,
        "cpu_seconds": used_cpu,
        "evaluation_p50_p95_p99_us": quantiles,
        "peak_working_set_bytes": peak(),
        "partial_peak_sampled": peak_partial,
        "reorder_peak_sampled": peak_reorder,
        "counts": dict(counts),
        "findings": findings,
        "diagnostics": engine.diagnostics(),
        "unaccounted": args.size - sum(counts.values()),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("size", type=int, choices=(1000, 5000, 10000, 100000))
    parser.add_argument("--rate", type=int, choices=(0, 250, 1000), default=0)
    parser.add_argument(
        "--mode", choices=("correlation", "combined", "normalize"), default="correlation"
    )
    parser.add_argument(
        "--workload", choices=("pairs", "cardinality", "overlap", "reorder"), default="pairs"
    )
    parser.add_argument("--expanded", action="store_true")
    sys.stdout.write(json.dumps(run(parser.parse_args())) + "\n")
