"""Bounded synthetic evidence graph benchmark. Run as benchmarks.evidence_graph."""

import argparse
import json
import sqlite3
import sys
import tracemalloc
from collections import Counter, deque
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from io import BytesIO
from pathlib import Path
from shutil import disk_usage
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import perf_counter, perf_counter_ns, process_time, sleep
from unittest.mock import patch

from benchmarks import graph_sql_profile
from benchmarks.temporal_correlation import GUID, START, SYS, normalize, peak

from humohunt.context.entities import Authority, resolve
from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.detection.engine import Detector
from humohunt.detection.rules import load_rules
from humohunt.graph.model import GraphError, Limits, QueryLimits
from humohunt.graph.project import entity_node, project
from humohunt.graph.store import Graph

_BATCH = 64
_LARGE = 100000
_HEADER = Path("src/humohunt/detection/starter-v1.json")


def pct(samples: list[int]) -> list[int]:
    ordered = sorted(samples)
    return [ordered[(len(ordered) - 1) * p // 100] for p in (50, 95, 99)]


@contextmanager
def concurrent_queries(
    path: Path,
    limits: Limits,
    enabled: bool,
) -> Iterator[tuple[Counter[str], deque[int]]]:
    counts: Counter[str] = Counter()
    samples: deque[int] = deque(maxlen=4096)
    if not enabled:
        yield counts, samples
        return
    asset = resolve(Authority("lab", "0"), "asset")
    if asset is None:
        raise RuntimeError("fixture_scope")
    stop = Event()
    with Graph(path, "lab", limits) as reader:

        def probe() -> None:
            while not stop.wait(0.01):
                started = perf_counter_ns()
                try:
                    query = reader.traverse(
                        entity_node(asset).id,
                        limits=QueryLimits(edges=64, results=32),
                    )
                except GraphError as exc:
                    counts[str(exc)] += 1
                else:
                    counts[query.reason or "complete"] += 1
                samples.append((perf_counter_ns() - started) // 1000)

        worker = Thread(target=probe, name="benchmark-graph-reader")
        worker.start()
        try:
            yield counts, samples
        finally:
            stop.set()
            worker.join()


def run(args: argparse.Namespace, path: Path) -> dict[str, object]:  # noqa: PLR0912, PLR0915
    samples: list[int] = []
    project_samples: list[int] = []
    query_samples: list[int] = []
    counts: Counter[str] = Counter()
    templates = (
        (normalize(True, START),)
        if args.workload != "cycles"
        else tuple(
            normalize_windows_ndjson(
                BytesIO(
                    (
                        json.dumps(
                            {
                                "Channel": SYS,
                                "EventID": 10,
                                "TimeCreated": START.isoformat(),
                                "SourceProcessGUID": left,
                                "TargetProcessGUID": right,
                            }
                        )
                        + "\n"
                    ).encode()
                ),
                source="benchmark",
                tenant_id="lab",
                ingest_time=START,
            ).events[0]
            for left, right in (
                (GUID, "{11234567-89ab-cdef-0123-456789abcdef}"),
                ("{11234567-89ab-cdef-0123-456789abcdef}", GUID),
            )
        )
    )
    limits = Limits(database_pages=262144) if args.expanded else Limits()
    detector = Detector(load_rules(_HEADER)) if args.combined else None
    peak_outstanding = 0
    begin, cpu = perf_counter(), process_time()
    with (
        Graph(path, "lab", limits) as graph,
        concurrent_queries(path, limits, args.concurrent) as (read_counts, read_samples),
    ):
        for offset in range(0, args.size, _BATCH):
            entries = []
            for i in range(offset, min(offset + _BATCH, args.size)):
                if args.rate:
                    delay = begin + i / args.rate - perf_counter()
                    if delay > 0:
                        sleep(delay)
                asset = str(i if args.workload == "cardinality" else i % args.assets)
                authority = Authority("lab", asset, "boot")
                time = START + timedelta(milliseconds=i)
                evidence = templates[i % len(templates)].model_copy(
                    update={
                        "event_id": f"ev_{i:040x}",
                        "event_time": time,
                        "ingest_time": time,
                    }
                )
                entries.append((evidence, authority))
            start = perf_counter_ns()
            try:
                receipts = graph.ingest_batch(entries)
                counts["inserted"] += sum(receipts)
                counts["duplicate"] += len(receipts) - sum(receipts)
            except GraphError as exc:
                counts[str(exc)] += len(entries)
            else:
                if detector is not None:
                    for evidence, authority in entries:
                        for result in detector.evaluate(evidence):
                            if result.finding is not None:
                                graph.ingest_finding(result.finding, authority)
            samples.append((perf_counter_ns() - start) // 1000)
            if args.rate:
                scheduled = min(args.size, int((perf_counter() - begin) * args.rate) + 1)
                peak_outstanding = max(peak_outstanding, scheduled - offset - len(entries))
        elapsed = perf_counter() - begin
        cpu_elapsed = process_time() - cpu
        usage = graph.diagnostics()
        max_journal = getattr(graph._db, "max_journal", None)
        asset_entity = (
            resolve(Authority("lab", "0", "boot"), "process", GUID)
            if args.workload == "cycles"
            else resolve(Authority("lab", "0"), "asset")
        )
        if asset_entity is None:
            raise RuntimeError("fixture_scope")
        asset_id = entity_node(asset_entity).id
        for _ in range(100):
            started = perf_counter_ns()
            query = graph.traverse(asset_id, limits=QueryLimits(depth=2, edges=64, results=32))
            query_samples.append((perf_counter_ns() - started) // 1000)
            counts["queries_truncated"] += query.incomplete
    started = perf_counter_ns()
    with Graph(path, "lab", limits) as graph:
        graph.diagnostics()
    restart_us = (perf_counter_ns() - started) // 1000
    for _ in range(256):
        started = perf_counter_ns()
        project(templates[0], Authority("lab", "0", "boot"))
        project_samples.append((perf_counter_ns() - started) // 1000)
    return {
        "offered_eps": args.rate or None,
        "peak_scheduled_outstanding_sampled": peak_outstanding if args.rate else None,
        "paced_completion_lag_seconds": (
            max(0.0, elapsed - args.size / args.rate) if args.rate else None
        ),
        "concurrent_queries": dict(read_counts),
        "concurrent_query_p50_p95_p99_us": pct(list(read_samples)) if read_samples else None,
        "workload": args.workload,
        "combined_detection": args.combined,
        "events": args.size,
        "seconds": elapsed,
        "durable_eps": counts["inserted"] / elapsed,
        "cpu_seconds": cpu_elapsed,
        "peak_working_set_bytes": peak(),
        "batch_size": _BATCH,
        "ingest_p50_p95_p99_us": pct(samples),
        "project_p50_p95_p99_us": pct(project_samples),
        "query_p50_p95_p99_us": pct(query_samples),
        "restart_us": restart_us,
        "storage": usage,
        "sampled_peak_journal_bytes": max_journal,
        "counts": dict(counts),
        "unaccounted": args.size
        - sum(value for key, value in counts.items() if key != "queries_truncated"),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("size", type=int, choices=(1000, 5000, 10000, 30000, 100000, 120000))
    parser.add_argument("--assets", type=int, choices=(1, 16), default=16)
    parser.add_argument("--rate", type=int, choices=(0, 250, 1000), default=0)
    parser.add_argument(
        "--workload", choices=("repeated", "cardinality", "cycles"), default="repeated"
    )
    parser.add_argument("--combined", action="store_true")
    parser.add_argument("--expanded", action="store_true")
    parser.add_argument("--profile", action="store_true")
    parser.add_argument("--journal", action="store_true")
    parser.add_argument("--allocations", action="store_true")
    parser.add_argument("--concurrent", action="store_true")
    settings = parser.parse_args()
    if settings.size >= _LARGE and disk_usage(Path.cwd()).free < 2 * 1024**3:
        parser.error("100000-event benchmark requires 2 GiB of free disk headroom")
    with TemporaryDirectory(prefix="humohunt-graph-", dir=Path.cwd()) as directory:
        path = Path(directory) / "graph.sqlite"
        if settings.allocations:
            tracemalloc.start()
        if settings.profile:
            with patch.object(sqlite3, "connect", graph_sql_profile.connect):
                result = run(settings, path)
            result["sqlite_profile"] = dict(graph_sql_profile.STATS)
            result["allocation_by_btree"] = graph_sql_profile.allocation(path)
        elif settings.journal:
            with patch.object(sqlite3, "connect", graph_sql_profile.connect_journal):
                result = run(settings, path)
        else:
            result = run(settings, path)
        if settings.allocations:
            result["python_allocation_peak_bytes"] = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
        sys.stdout.write(json.dumps(result) + "\n")
