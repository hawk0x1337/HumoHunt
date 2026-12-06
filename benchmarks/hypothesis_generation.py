"""Bounded synthetic analytical-input workloads."""

import argparse
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timedelta
from io import BytesIO
from pathlib import Path
from time import perf_counter, perf_counter_ns, process_time, sleep

from benchmarks.temporal_correlation import START, SYS, peak

from humohunt.context.entities import Authority
from humohunt.data.model import NormalizedEvent, make_event_id
from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.detection.engine import Detector
from humohunt.detection.rules import load_rules
from humohunt.hunting.model import Capability
from humohunt.hypothesis.engine import Engine
from humohunt.hypothesis.grounding import Inputs
from humohunt.hypothesis.model import Disposition, State

_RULES = Path("src/humohunt/detection/starter-v1.json")
_NOW = START + timedelta(minutes=2)
_CAPABILITIES = (
    Capability("spool", True, ("evidence",), "fixture", ()),
    Capability("graph", True, ("entity",), "fixture", ()),
)
_AUDIT = 1102


def fixtures() -> tuple[NormalizedEvent, ...]:
    frames = (
        {"Channel": "Security", "EventID": 1102},
        {"Channel": SYS, "EventID": 3, "SourceIp": "192.0.2.1", "DestinationPort": 445},
        {"Channel": "Security", "EventID": 4625, "TargetUserName": "fixture"},
        {"Channel": SYS, "EventID": 3, "SourceIp": "192.0.2.1", "DestinationPort": 443},
    )
    return tuple(
        normalize_windows_ndjson(
            BytesIO(json.dumps({**frame, "TimeCreated": START.isoformat()}).encode() + b"\n"),
            source="fixture",
            tenant_id="lab",
            ingest_time=START,
        ).events[0]
        for frame in frames
    )


def record(template: NormalizedEvent, index: int, at: datetime = START) -> NormalizedEvent:
    raw = hashlib.sha256(f"hypothesis-fixture:{index}".encode()).hexdigest()
    return template.model_copy(
        update={
            "raw_sha256": raw,
            "event_id": make_event_id("lab", template.source_type, raw),
            "event_time": at,
            "ingest_time": at,
        }
    )


def _quantiles(values: list[int]) -> list[int]:
    ordered = sorted(values)
    return [ordered[(len(ordered) - 1) * p // 100] for p in (50, 95, 99)]


def _lifecycle(template: NormalizedEvent) -> list[int]:
    engine = Engine("lab")
    samples = []
    for index in range(128):
        scope = Authority("lab", f"life-{index}", "boot")
        result = engine.generate(scope, Inputs((record(template, index),)), _NOW)
        identifier = result.hypotheses[0].identifier
        start = perf_counter_ns()
        engine.transition(identifier, State.INVALIDATED, _NOW)
        samples.append((perf_counter_ns() - start) // 1000)
    return _quantiles(samples)


def run(size: int, workload: str, rate: int, validate_plans: bool) -> dict[str, object]:
    samples = []
    accounting: Counter[str] = Counter()
    templates = fixtures()
    engine = Engine("lab", capabilities=_CAPABILITIES if validate_plans else ())
    detector = Detector(load_rules(_RULES))
    dup = record(templates[0], 0)
    high_refs = peak_outstanding = eval_ns = 0
    cpu, begin = process_time(), perf_counter()
    mixed = workload in ("mixed", "rotating")
    for index in range(size):
        if rate:
            delay = begin + index / rate - perf_counter()
            if delay > 0:
                sleep(delay)
        offset = timedelta(hours=2 * (index // 1024)) if workload == "rotating" else timedelta()
        item = (
            dup
            if workload == "duplicates"
            else record(
                templates[index % len(templates)] if mixed else templates[0],
                index,
                START + offset,
            )
        )
        asset = index if workload == "cardinality" else index % 128 if mixed else 0
        scope = Authority("lab", f"asset-{asset}", "boot")
        detections = ()
        if mixed and item.event_code != _AUDIT:
            detections = tuple(
                result.finding for result in detector.evaluate(item) if result.finding
            )
        start = perf_counter_ns()
        outcome = engine.generate(scope, Inputs((item,), detections), _NOW + offset)
        elapsed = perf_counter_ns() - start
        eval_ns += elapsed
        samples.append(elapsed // 1000)
        accounting[outcome.disposition.value] += 1
        accounting.update("reason_" + reason for reason in outcome.reasons)
        if outcome.hypotheses:
            high_refs = max(high_refs, *(len(value.support) for value in outcome.hypotheses))
        if rate:
            due = min(size, int((perf_counter() - begin) * rate) + 1)
            peak_outstanding = max(peak_outstanding, due - index - 1)
    duration, used_cpu = perf_counter() - begin, process_time() - cpu
    return {
        "inputs": size,
        "workload": workload,
        "offered_ips": rate or None,
        "query_plan_validation": validate_plans,
        "wall_s": duration,
        "cpu_s": used_cpu,
        "achieved_ips": size / duration,
        "engine_call_seconds": eval_ns / 1e9,
        "evaluation_p50_p95_p99_us": _quantiles(samples),
        "peak_working_set_bytes": peak(),
        "lifecycle_transition_p50_p95_p99_us": _lifecycle(templates[0]),
        "max_support_per_candidate": high_refs,
        "sampled_scheduled_deficit": peak_outstanding,
        "diagnostics": engine.diagnostics(),
        "accounting": dict(accounting),
        "unaccounted": size - sum(accounting[status.value] for status in Disposition),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=int, choices=(1000, 5000, 10000, 100000))
    parser.add_argument(
        "--workload", choices=("mixed", "rotating", "duplicates", "cardinality"), default="mixed"
    )
    parser.add_argument("--rate", type=int, choices=(0, 250, 1000), default=0)
    parser.add_argument("--validate-plans", action="store_true")
    args = parser.parse_args()
    stdout = sys.stdout
    stdout.write(json.dumps(run(args.inputs, args.workload, args.rate, args.validate_plans)) + "\n")


if __name__ == "__main__":
    main()
