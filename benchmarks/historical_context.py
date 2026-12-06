"""Synthetic closed-window persistence benchmark."""

import argparse
import ctypes
import json
import sys
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from humohunt.behavior.engine import Analyzer, Scope
from humohunt.behavior.features import FeatureKind
from humohunt.context.contract import Config
from humohunt.context.entities import Authority, resolve
from humohunt.context.store import BaselineStore, candidate_token
from humohunt.data.model import NormalizedEvent
from humohunt.detection.engine import Detector
from humohunt.detection.rules import load_rules

START = 1767225600
WINDOW_EVENTS = 20
FEATURE = FeatureKind.EXECUTION


def _peak() -> int | None:
    counters = ctypes.create_string_buffer(8 + 8 * ctypes.sizeof(ctypes.c_size_t))
    if ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(-1), counters, len(counters)):
        return ctypes.c_size_t.from_buffer(counters, 8).value
    return None


def run(  # noqa: PLR0915 - benchmark orchestration
    size: int, rate: int, combined: bool, cardinality: bool, expanded: bool
) -> dict[str, object]:
    fixture = NormalizedEvent.model_validate_json(Path("docs/evidence_v1/mapped.json").read_bytes())
    detector = Detector(load_rules(Path("src/humohunt/detection/starter-v1.json")))
    analyzer = Analyzer()
    config = Config(max_profiles=64 if cardinality else 4096 if expanded else 1024)
    states: Counter[str] = Counter()
    decisions: Counter[str] = Counter()
    buckets = [0] * 10001
    examined = 0

    def batch(window: int, count: int) -> list[NormalizedEvent]:
        stamp = datetime.fromtimestamp(START + window * 60, UTC)
        return [
            fixture.model_copy(
                update={
                    "event_id": f"bench-{window}-{index}",
                    "event_time": stamp,
                    "ingest_time": stamp,
                }
            )
            for index in range(count)
        ]

    with TemporaryDirectory(dir=".") as directory:
        path = Path(directory) / "context.sqlite"
        with BaselineStore(path, config) as store:
            for index in range(4):
                entity = resolve(Authority("lab", f"asset-{index}"), "asset")
                assert entity is not None  # noqa: S101
                for window in range(3):
                    store.observe(
                        entity, FEATURE, START + window * 60, batch(window, WINDOW_EVENTS)
                    )
                store.promote(entity, FEATURE, candidate_token(store.snapshot(entity, FEATURE)))
            begin, cpu = time.perf_counter(), time.process_time()
            for offset in range(0, size, WINDOW_EVENTS):
                window = offset // WINDOW_EVENTS + 3
                count = min(size - offset, WINDOW_EVENTS)
                index = window if cardinality else window % 4
                entity = resolve(Authority("lab", f"asset-{index}"), "asset")
                assert entity is not None  # noqa: S101
                evidence = batch(window, count)
                if rate:
                    delay = begin + (offset + count) / rate - time.perf_counter()
                    if delay > 0:
                        time.sleep(delay)
                if combined:
                    scope = Scope(f"asset-{index}", "boot")
                    for event in evidence:
                        detector.evaluate(event)
                        analyzer.ingest(event, scope)
                entered = time.perf_counter_ns()
                result = store.observe(entity, FEATURE, START + window * 60, evidence)
                buckets[min(len(buckets) - 1, (time.perf_counter_ns() - entered) // 1000)] += 1
                states[result.kind] += count
                decisions[result.decision] += count
                examined += count
            elapsed = time.perf_counter() - begin
            cpu_seconds = time.process_time() - cpu
            persisted = store.diagnostics("lab")
        recovery = time.perf_counter()
        with BaselineStore(path, config) as reopened:
            entity = resolve(Authority("lab", "asset-0"), "asset")
            assert entity is not None  # noqa: S101
            profile = reopened.snapshot(entity, FEATURE)
        recovery_seconds = time.perf_counter() - recovery
    levels = [0.5, 0.95, 0.99]
    quantiles = []
    total = 0
    batches = (size + WINDOW_EVENTS - 1) // WINDOW_EVENTS
    for micros, value in enumerate(buckets):
        total += value
        while levels and total >= levels[0] * batches:
            quantiles.append(micros)
            levels.pop(0)
    return {
        "events": size,
        "combined": combined,
        "high_cardinality": cardinality,
        "expanded": expanded,
        "offered_eps": rate or None,
        "window_events": WINDOW_EVENTS,
        "eps": size / elapsed,
        "seconds": elapsed,
        "cpu_seconds": cpu_seconds,
        "window_commit_p50_p95_p99_us": quantiles,
        "peak_working_set_bytes": _peak(),
        "persisted": persisted,
        "outcomes": dict(states),
        "decisions": dict(decisions),
        "unaccounted": size - examined,
        "restart_read_seconds": recovery_seconds,
        "recovered_reference_windows": len(profile.reference),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("size", type=int, choices=(1000, 5000, 10000, 100000))
    parser.add_argument("--rate", type=int, choices=(0, 250, 1000), default=0)
    parser.add_argument("--combined", action="store_true")
    parser.add_argument("--high-cardinality", action="store_true")
    parser.add_argument("--expanded", action="store_true")
    args = parser.parse_args()
    sys.stdout.write(
        json.dumps(run(args.size, args.rate, args.combined, args.high_cardinality, args.expanded))
        + "\n"
    )
