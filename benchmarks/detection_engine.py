"""Bounded synthetic detection benchmark. Run from the repository root."""

import argparse
import ctypes
import json
from collections import Counter
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from time import perf_counter, perf_counter_ns, process_time

from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.detection.engine import Detector, Outcome
from humohunt.detection.rules import load_rules
from humohunt.privacy import PrivacyMode

BUCKETS = 10_001


def _peak() -> int:
    counters = ctypes.create_string_buffer(8 + 8 * ctypes.sizeof(ctypes.c_size_t))
    if ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(-1), counters, len(counters)):
        return ctypes.c_size_t.from_buffer(counters, 8).value
    return 0


def _quantiles(buckets: list[int], count: int) -> list[int]:
    targets = [0.50, 0.95, 0.99]
    result: list[int] = []
    total = 0
    for microseconds, frequency in enumerate(buckets):
        total += frequency
        while targets and total >= count * targets[0]:
            result.append(microseconds)
            targets.pop(0)
    return result


def benchmark(size: int, *, normalize: bool) -> dict[str, object]:
    path = Path("src/humohunt/detection/starter-v1.json")
    rules = load_rules(path)
    detector = Detector(rules)
    frames = tuple(
        json.dumps({"Channel": "Security", "EventID": 4688, "NewProcessId": 42, **extra}).encode()
        + b"\n"
        for extra in ({"NewProcessName": "wscript.exe"}, {"NewProcessName": "calc.exe"}, {})
    )

    def project(frame: bytes):
        return normalize_windows_ndjson(
            BytesIO(frame),
            source="fixture",
            tenant_id="benchmark",
            privacy_mode=PrivacyMode.STANDARD,
            ingest_time=datetime(2026, 1, 1, tzinfo=UTC),
        ).events[0]

    events = tuple(project(frame) for frame in frames)
    expected = (Outcome.MATCH, Outcome.NO_MATCH, Outcome.UNKNOWN)
    buckets = [0] * BUCKETS
    outcomes: Counter[str] = Counter()
    confused = 0
    start, cpu = perf_counter(), process_time()
    for index in range(size):
        slot = index % len(events)
        event = project(frames[slot]) if normalize else events[slot]
        begin = perf_counter_ns()
        (result,) = detector.evaluate(event)
        measured = (perf_counter_ns() - begin) // 1000
        buckets[min(measured, BUCKETS - 1)] += 1
        outcomes[result.outcome.value] += 1
        confused += result.outcome is not expected[slot]
    elapsed = perf_counter() - start
    return {
        "events": size,
        "rules": len(rules.rules),
        "mode": "normalize-and-detect" if normalize else "detect-only",
        "seconds": elapsed,
        "cpu_seconds": process_time() - cpu,
        "eps": size / elapsed,
        "evaluation_p50_p95_p99_us": _quantiles(buckets, size),
        "peak_working_set_bytes": _peak(),
        "outcomes": dict(outcomes),
        "findings": outcomes["match"],
        "unexpected": confused,
        "unaccounted": size - sum(outcomes.values()),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("size", type=int, choices=(1000, 10000, 100000))
    parser.add_argument("--normalize", action="store_true")
    args = parser.parse_args()
    print(json.dumps(benchmark(args.size, normalize=args.normalize)))  # noqa: T201
