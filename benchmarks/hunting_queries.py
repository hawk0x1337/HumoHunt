"""Controlled evidence, graph, overlap and cancellation query workloads."""

import argparse
import json
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from shutil import disk_usage
from tempfile import TemporaryDirectory
from threading import Barrier, Event
from time import perf_counter_ns, process_time

from benchmarks.temporal_correlation import START, normalize, peak

from humohunt.context.entities import Authority, resolve
from humohunt.data.model import NormalizedEvent
from humohunt.graph.project import entity_node
from humohunt.graph.store import Graph
from humohunt.hunting.adapters import GraphReader, SpoolReader
from humohunt.hunting.engine import Engine
from humohunt.hunting.model import Budget, EntitySelector, Predicate, Query, Result, serialize
from humohunt.storage.sqlite_spool import SQLiteSpool

_AUTH = Authority("lab", "asset", "boot")
_BATCH = 64
_LARGE = 100000


def _record(template: NormalizedEvent, i: int) -> NormalizedEvent:
    stamp = START + timedelta(seconds=i)
    return template.model_copy(
        update={
            "event_id": f"ev_{i:040x}",
            "event_time": stamp,
            "ingest_time": stamp,
        }
    )


def _quantiles(items: list[int]) -> list[int]:
    ordered = sorted(items)
    return [ordered[(len(ordered) - 1) * p // 100] for p in (50, 95, 99)] if items else []


def _measure(
    engine: Engine, query: Query, iterations: int, *, cancel: Event | None = None
) -> dict[str, object]:
    executions, plans, first = [], [], []
    counts: Counter[str] = Counter()
    max_bytes = 0
    cpu = process_time()
    for _ in range(iterations):
        start = perf_counter_ns()
        engine.explain(query)
        plans.append((perf_counter_ns() - start) // 1000)
        start = perf_counter_ns()
        result = engine.execute(query, START, cancel=cancel)
        executions.append((perf_counter_ns() - start) // 1000)
        if result.first_result_us is not None:
            first.append(result.first_result_us)
        _count(counts, result)
        max_bytes = max(max_bytes, len(serialize(result)))
    return {
        "query_us": _quantiles(executions),
        "planning_us": _quantiles(plans),
        "first_result_us": _quantiles(first),
        "cpu_s": process_time() - cpu,
        "max_result_bytes": max_bytes,
        "accounting": dict(counts),
    }


def _count(counts: Counter[str], result: Result) -> None:
    counts[str(result.completion)] += 1
    counts["scanned"] += result.scanned
    counts["observations"] += len(result.observations)
    counts["links"] += len(result.links)
    counts["groups"] += len(result.groups)
    counts["storage_read_operations"] += result.storage_reads
    counts["unknown"] += result.unknown
    counts.update("reason_" + reason for reason in result.limitations)


def _overlap(
    spool: SQLiteSpool, template: NormalizedEvent, size: int, engine: Engine
) -> dict[str, object]:
    gate = Barrier(3)

    def writer() -> dict[str, object]:
        gate.wait()
        before = perf_counter_ns()
        inserted = 0
        for offset in range(0, 1024, _BATCH):
            inserted += len(
                spool.append_batch(
                    tuple(_record(template, size + offset + i) for i in range(_BATCH))
                )
            )
        return {"inserted": inserted, "wall_ms": (perf_counter_ns() - before) / 1_000_000}

    def queries() -> dict[str, object]:
        gate.wait()
        return _measure(engine, Query(evidence_id=f"ev_{size // 2:040x}"), 60)

    with ThreadPoolExecutor(max_workers=3) as pool:
        writes = pool.submit(writer)
        left, right = pool.submit(queries), pool.submit(queries)
        return {"writer": writes.result(), "reader_a": left.result(), "reader_b": right.result()}


def run(directory: Path, size: int, *, writer_baseline: bool = False) -> dict[str, object]:
    template = normalize(True, START)
    spool_path, graph_path = directory / "spool.sqlite", directory / "graph.sqlite"
    root = resolve(_AUTH, "asset")
    if root is None:
        raise RuntimeError("fixture_scope")
    with SQLiteSpool(spool_path, capacity=1024**3) as spool:
        for offset in range(0, size, _BATCH):
            spool.append_batch(
                tuple(_record(template, i) for i in range(offset, min(offset + _BATCH, size)))
            )
        with Graph(graph_path, _AUTH.tenant) as graph:
            for offset in range(0, 128, _BATCH):
                graph.ingest_batch(
                    tuple((_record(template, i), _AUTH) for i in range(offset, offset + _BATCH))
                )
        source, graph_view = (
            SpoolReader(spool_path, _AUTH.tenant),
            GraphReader(graph_path, _AUTH.tenant),
        )
        try:
            engine = Engine(
                _AUTH, source, graph=graph_view, budget=Budget(max_scanned=1024, milliseconds=1000)
            )
            small = Engine(_AUTH, source, budget=Budget(max_scanned=8))
            cancel = Event()
            cancel.set()
            result = {
                "indexed": _measure(engine, Query(evidence_id=f"ev_{size // 2:040x}"), 100),
                "time_scan": _measure(
                    engine,
                    Query(
                        since=START + timedelta(seconds=min(512, size // 2)),
                        until=START + timedelta(seconds=min(512, size // 2) + 30),
                        page_size=30,
                    ),
                    10,
                ),
                "aggregate": _measure(
                    engine,
                    Query(
                        operation="aggregate",
                        group_by="family",
                        where=Predicate(op="eq", field="code", value=1),
                    ),
                    10,
                ),
                "graph": _measure(engine, Query(operation="graph", root=entity_node(root).id), 30),
                "entity_join": _measure(
                    engine,
                    Query(operation="entity", entity=EntitySelector(kind="asset"), page_size=24),
                    30,
                ),
                "cancelled": _measure(engine, Query(), 10, cancel=cancel),
                "resource_bound": _measure(small, Query(), 10),
            }
            offset = size
            if writer_baseline:
                started = perf_counter_ns()
                receipts = 0
                for batch_start in range(0, 1024, _BATCH):
                    receipts += len(
                        spool.append_batch(
                            tuple(
                                _record(template, size + batch_start + index)
                                for index in range(_BATCH)
                            )
                        )
                    )
                result["writer_baseline"] = {
                    "inserted": receipts,
                    "wall_ms": (perf_counter_ns() - started) / 1_000_000,
                }
                offset += 1024
            result["overlap"] = _overlap(spool, template, offset, engine)
        finally:
            graph_view.close()
            source.close()
    return {
        "events": size,
        "graph_seed_evidence": 128,
        "peak_working_set_bytes": peak(),
        "profiles": result,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=int, choices=(1000, 10000, 100000))
    parser.add_argument("--writer-baseline", action="store_true")
    options = parser.parse_args()
    if options.events == _LARGE and disk_usage(Path.cwd()).free < 2 * 1024**3:
        parser.error("large profile requires 2 GiB free")
    with TemporaryDirectory(prefix=".hunting-benchmark-", dir=Path.cwd()) as name:
        result = run(Path(name), options.events, writer_baseline=options.writer_baseline)
    sys.stdout.write(json.dumps(result) + "\n")


if __name__ == "__main__":
    main()
