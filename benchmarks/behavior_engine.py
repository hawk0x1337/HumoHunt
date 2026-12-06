"""Reproducible synthetic behavioral workload on Windows."""

import argparse
import ctypes
import json
import sys
import time
import tracemalloc
from collections import Counter
from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path

from humohunt.behavior.engine import Analyzer, Config, Scope
from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.detection.engine import Detector
from humohunt.detection.rules import load_rules
from humohunt.privacy import PrivacyMode

BASE = datetime(2026, 1, 1, tzinfo=UTC)
SYSMON = "Microsoft-Windows-Sysmon/Operational"
FIXTURES = (
    ("Security", 4688, {"NewProcessName": "wscript.exe", "NewProcessId": 42}),
    ("Security", 4688, {"NewProcessName": "powershell.exe", "NewProcessId": 43}),
    ("Security", 4625, {"TargetUserName": "fixture"}),
    (SYSMON, 3, {"SourceIp": "127.0.0.1", "DestinationPort": 443}),
    (SYSMON, 10, {"SourceProcessId": 42, "TargetProcessId": 43}),
    (SYSMON, 11, {"TargetFilename": "fixture.txt", "ProcessId": 42}),
    (SYSMON, 22, {"QueryName": "test.example", "ProcessId": 42}),
)


def projection(index, stamp):
    channel, code, fields = FIXTURES[index % len(FIXTURES)]
    data = {"Channel": channel, "EventID": code, "TimeCreated": stamp.isoformat(), **fields}
    return normalize_windows_ndjson(
        BytesIO(json.dumps(data).encode() + b"\n"),
        source="synthetic",
        tenant_id="benchmark",
        ingest_time=stamp,
        privacy_mode=PrivacyMode.STANDARD,
    ).events[0]


def peak():
    counters = ctypes.create_string_buffer(8 + 8 * ctypes.sizeof(ctypes.c_size_t))
    if not ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(-1), counters, len(counters)):
        return None
    return ctypes.c_size_t.from_buffer(counters, 8).value


def run(size, mode, rate, high_cardinality, allocations):
    templates = tuple(projection(index, BASE) for index in range(len(FIXTURES)))
    detector = Detector(load_rules(Path("src/humohunt/detection/starter-v1.json")))
    analyzer = Analyzer(Config(max_scopes=64, max_seen=65536))
    latency = [0] * 10001
    outcomes = Counter()
    findings = 0
    maximum_scopes = 0
    maximum_keys = 0
    if allocations:
        tracemalloc.start()
    start = time.perf_counter()
    cpu = time.process_time()
    for index in range(size):
        if rate:
            remaining = start + index / rate - time.perf_counter()
            if remaining > 0:
                time.sleep(remaining)
        stamp = BASE + timedelta(seconds=index / (rate or 1000))
        if mode == "normalize":
            event = projection(index, stamp).model_copy(update={"event_id": f"synthetic-{index}"})
        else:
            event = templates[index % len(templates)].model_copy(
                update={"event_id": f"synthetic-{index}", "event_time": stamp, "ingest_time": stamp}
            )
        scope = Scope(f"asset-{index if high_cardinality else index % 8}", "boot")
        entered = time.perf_counter_ns()
        if mode != "behavior":
            detector.evaluate(event)
        result = analyzer.ingest(event, scope)
        latency[min((time.perf_counter_ns() - entered) // 1000, len(latency) - 1)] += 1
        outcomes[result.outcome] += 1
        findings += sum(item.finding is not None for item in result.features)
        if index % 256 == 0 or index + 1 == size:
            state = analyzer.diagnostics()
            maximum_scopes = max(maximum_scopes, state.active_scopes)
            maximum_keys = max(maximum_keys, state.duplicate_keys)
    elapsed = time.perf_counter() - start
    cpu = time.process_time() - cpu
    targets = [0.5, 0.95, 0.99]
    percentiles = []
    count = 0
    for bucket, frequency in enumerate(latency):
        count += frequency
        while targets and count >= size * targets[0]:
            targets.pop(0)
            percentiles.append(bucket)
    allocated = tracemalloc.get_traced_memory()[1] if allocations else None
    return {
        "events": size,
        "mode": mode,
        "offered_eps": rate or None,
        "high_cardinality": high_cardinality,
        "eps": size / elapsed,
        "seconds": elapsed,
        "cpu_seconds": cpu,
        "p50_p95_p99_us": percentiles,
        "peak_working_set_bytes": peak(),
        "python_allocation_peak_bytes": allocated,
        "max_sampled_scopes": maximum_scopes,
        "max_sampled_keys": maximum_keys,
        "diagnostics": vars(analyzer.diagnostics()),
        "findings": findings,
        "outcomes": dict(outcomes),
        "unaccounted": size - sum(outcomes.values()),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("size", type=int, choices=(1000, 5000, 10000, 75000, 100000))
    parser.add_argument("--mode", choices=("behavior", "combined", "normalize"), default="behavior")
    parser.add_argument("--rate", type=int, choices=(0, 250, 1000), default=0)
    parser.add_argument("--high-cardinality", action="store_true")
    parser.add_argument("--allocations", action="store_true")
    args = parser.parse_args()
    sys.stdout.write(
        json.dumps(run(args.size, args.mode, args.rate, args.high_cardinality, args.allocations))
        + "\n"
    )
