"""Controlled, bounded planning-only workloads over synthetic hypotheses."""

import argparse
import json
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from time import perf_counter, perf_counter_ns, process_time

from benchmarks.temporal_correlation import START, peak

from humohunt.context.entities import Authority
from humohunt.hunt_planner.engine import Planner
from humohunt.hunt_planner.model import (
    Authorization,
    Kind,
    Policy,
    Report,
    Retained,
    SourceView,
    canonical,
    digest,
)
from humohunt.hunt_planner.validation import validate
from humohunt.hunting.model import Capability
from humohunt.hypothesis.engine import Engine
from humohunt.hypothesis.model import Availability, Hypothesis, Profile, Requirement
from humohunt.hypothesis.model import Policy as HypothesisPolicy

_NOW = START + timedelta(minutes=2)
_AUTH = Authority("lab", "asset-0", "boot")
_CAPS = (
    Capability("spool", True, ("evidence",), "fixture", ()),
    Capability("graph", True, ("entity",), "fixture", ()),
    Capability("intelligence", True, ("intelligence",), "fixture", ()),
)
_VIEWS = (SourceView(source="intelligence", revision="intel-before", evaluated=_NOW),)
_KINDS: tuple[tuple[Profile, tuple[Kind, ...]], ...] = (
    (Profile.INTERPRETER, ("process_execution",)),
    (Profile.NETWORK, ("network_activity",)),
    (Profile.AUTH, ("authentication",)),
    (Profile.ACCESS, ("process_access", "process_execution")),
    (Profile.FILE, ("file_creation",)),
    (Profile.AUDIT, ("audit_log_clearing", "authentication")),
)
_IMAX = 24


def prepare(
    base: Hypothesis, index: int, workload: str
) -> tuple[Hypothesis, Authorization, tuple[Capability, ...]]:
    i = 0 if workload == "repeats" else index
    asset = f"asset-{i if workload == 'cardinality' else i % _IMAX}"
    scope = Authority("lab", asset, "boot")
    profile, kinds = _KINDS[i % len(_KINDS)]
    anchor = f"ev_{i:040x}" if workload == "complex" else None
    if anchor is not None:
        profile, kinds = (
            Profile.INTELLIGENCE,
            (
                "intelligence_freshness",
                "process_execution",
                "network_activity",
                "dns_activity",
            ),
        )
    hypothesis = replace(
        base,
        identifier="hyp_" + digest([i, asset, profile]),
        profile=profile,
        entity_id=digest([1, "lab", [asset], [asset, "boot"]]),
        support=(anchor,) if anchor else (),
        requirements=tuple(
            Requirement(kind, Availability.MISSING)
            for kind in kinds
            if kind != "intelligence_freshness"
        ),
    )
    if workload == "repeats":
        hypothesis = replace(
            hypothesis, requirements=(*hypothesis.requirements, hypothesis.requirements[0])
        )
    grant = Authorization(
        id=f"grant-{i}",
        revision=1,
        authority=scope,
        hypothesis_id=hypothesis.identifier,
        profile=profile,
        since=START,
        until=_NOW,
        valid_from=START,
        expires=_NOW + timedelta(minutes=10),
        requirements=kinds,
        intelligence_anchor=anchor,
        retained=(Retained(id=anchor, kind="dns_activity", observed=START),) if anchor else (),
    )
    return hypothesis, grant, _CAPS[:1] if workload == "missing" else _CAPS


def quantiles(samples: list[int]) -> list[int]:
    values = sorted(samples)
    return [values[(len(values) - 1) * pct // 100] for pct in (50, 95, 99)] if values else []


def _one(
    planner: Planner,
    base: Hypothesis,
    index: int,
    workload: str,
) -> tuple[Report, int]:
    h, grant, caps = prepare(base, index, workload)
    start = perf_counter_ns()
    result = planner.generate(h, grant, _NOW, caps, _VIEWS)
    return result, (perf_counter_ns() - start) // 1000


def run(count: int, workload: str, workers: int) -> dict[str, object]:
    (base,) = (
        Engine("lab", HypothesisPolicy(allow_objectives=True))
        .objective(
            _AUTH,
            Profile.AUTH,
            START,
            START + timedelta(seconds=30),
            _NOW,
        )
        .hypotheses
    )
    policy = Policy()
    planner = Planner(policy)
    accounting: Counter[str] = Counter()
    planning, validation = [], []
    sized, total_bytes, max_bytes = 0, 0, 0
    cpu, wall = process_time(), perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for offset in range(0, count, _IMAX):
            results = (
                pool.map(
                    lambda index: _one(planner, base, index, workload),
                    range(offset, min(offset + _IMAX, count)),
                )
                if workers > 1
                else (
                    _one(planner, base, index, workload)
                    for index in range(offset, min(offset + _IMAX, count))
                )
            )
            for index, (result, elapsed_us) in enumerate(results, offset):
                planning.append(elapsed_us)
                accounting[result.status.value] += 1
                accounting["candidates"] += result.candidates
                accounting["redundant"] += result.redundant
                accounting.update("reason_" + reason for reason in result.reasons)
                if result.plan is not None:
                    size = len(canonical(result.plan))
                    total_bytes += size
                    sized += 1
                    max_bytes = max(max_bytes, size)
                    accounting["steps"] += len(result.plan.steps)
                    accounting["reserved_scan"] += result.plan.resources.scanned
                    accounting["reserved_ms"] += result.plan.resources.execution_ms
                    if index % 32 == 0:
                        measured = perf_counter_ns()
                        validate(result.plan, policy)
                        validation.append((perf_counter_ns() - measured) // 1000)
    elapsed, used_cpu = perf_counter() - wall, process_time() - cpu
    return {
        "hypotheses": count,
        "workload": workload,
        "workers": workers,
        "wall_s": elapsed,
        "cpu_s": used_cpu,
        "inputs_per_sec": count / elapsed,
        "plans_per_sec": sized / elapsed,
        "planning_p50_p95_p99_us": quantiles(planning),
        "validation_p50_p95_p99_us": quantiles(validation),
        "peak_working_set_bytes": peak(),
        "mean_plan_bytes": total_bytes / sized if sized else 0,
        "max_plan_bytes": max_bytes,
        "accounting": dict(accounting),
        "max_scanned_per_plan": policy.max_scanned,
        "max_execution_ms_per_plan": policy.max_execution_ms,
        "unaccounted": count
        - sum(
            accounting[key]
            for key in (
                "validated",
                "ready_for_execution",
                "partial",
                "deferred",
                "invalidated",
                "expired",
            )
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hypotheses", type=int, choices=(1000, 10000, 100000))
    parser.add_argument(
        "--workload",
        choices=("mixed", "cardinality", "repeats", "missing", "complex"),
        default="mixed",
    )
    parser.add_argument("--workers", type=int, choices=(1, 4), default=1)
    args = parser.parse_args()
    sys.stdout.write(json.dumps(run(args.hypotheses, args.workload, args.workers)) + "\n")


if __name__ == "__main__":
    main()
