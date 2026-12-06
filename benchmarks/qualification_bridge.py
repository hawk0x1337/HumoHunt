"""Controlled Phase 17 qualification-bridge comparisons over one fixed receipt."""

import argparse
import cProfile
import json
import pstats
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import local
from time import perf_counter, process_time

from benchmarks.temporal_correlation import peak

from humohunt.counter_hypothesis.engine import Engine, Record
from humohunt.evidence_qualification.bridge import Bridge, Sources
from humohunt.evidence_qualification.model import Claim, Request
from humohunt.hunt_planner.model import Policy
from humohunt.hunting.adapters import SpoolReader
from test_evidence_qualification import (
    AUTH,
    NOW,
    Planner,
    Profile,
    _execute,
    _setup,
    grant_rows,
    launch,
    network,
)


def run(root, stack, count, workers, mode):
    _, _, context = _setup("sequence", Profile.SEQUENCE, "process_execution", stack, root)
    rows = (launch(), network())
    context = grant_rows(context, rows, "process_execution")
    planner = Planner(Policy(max_concurrent=workers))
    _, payload, receipt = _execute(planner, context)
    readers = [SpoolReader(root / "evidence.sqlite", AUTH.tenant) for _ in range(workers)]
    for reader in readers:
        stack.callback(reader.close)
    lane = local()

    def sources(_):
        return Sources(AUTH, readers[lane.index], "controlled-sequence")

    bridge = None if mode == "disabled" else Bridge(sources)
    engine = Engine(
        lambda _: context,
        lambda _: Record(receipt),
        planner=planner,
        bridge=bridge,
        clock=lambda: NOW,
    )
    requests = (Request(claim=Claim.SEQUENCE, evidence=tuple(item.event_id for item in rows)),)
    if mode != "requested":
        requests = ()

    def work(index):
        lane.index = index
        counts, times = Counter(), []
        for _ in range(count // workers):
            start = perf_counter()
            result = engine.assess(payload, qualifications=requests)
            times.append((perf_counter() - start) * 1000)
            counts[result.disposition.value] += 1
            if result.report:
                counts.update(item.status.value for item in result.report.qualifications)
        return counts, times

    start, cpu = perf_counter(), process_time()
    if workers == 1:
        outcomes = (work(0),)
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            outcomes = tuple(pool.map(work, range(workers)))
    elapsed, cpu_seconds = perf_counter() - start, process_time() - cpu
    counts = sum((item[0] for item in outcomes), Counter())
    times = sorted(value for _, samples in outcomes for value in samples)
    return {
        "mode": mode,
        "workers": workers,
        "inputs": len(times),
        "inputs_per_second": len(times) / elapsed,
        "cpu_seconds": cpu_seconds,
        "peak_working_set_bytes": peak(),
        "p50_p95_p99_ms": [
            times[min(len(times) - 1, int(len(times) * q))] for q in (0.5, 0.95, 0.99)
        ],
        "outcomes": counts,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("disabled", "idle", "requested"))
    parser.add_argument("--count", type=int, default=2000)
    parser.add_argument("--workers", type=int, default=4, choices=(1, 4))
    parser.add_argument("--profile", action="store_true")
    args = parser.parse_args()
    if args.count < args.workers or args.count % args.workers:
        parser.error("count must be a positive multiple of workers")
    with TemporaryDirectory(prefix="phase174-", dir=".") as folder, ExitStack() as stack:
        if args.profile:
            profiler = cProfile.Profile()
            result = profiler.runcall(run, Path(folder), stack, args.count, args.workers, args.mode)
            pstats.Stats(profiler).sort_stats("cumulative").print_stats(
                "engine.py|bridge.py|model.py"
            )
        else:
            result = run(Path(folder), stack, args.count, args.workers, args.mode)
        print(json.dumps(result))  # noqa: T201 - benchmark output


if __name__ == "__main__":
    main()
