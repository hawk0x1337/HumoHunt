"""Deterministic, bounded local intelligence workload."""

import argparse
import json
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter, perf_counter_ns, process_time, sleep

from benchmarks.temporal_correlation import START, SYS, peak

from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.intelligence.match import match
from humohunt.intelligence.model import IntelError, Outcome, Source
from humohunt.intelligence.store import Store

_SOURCE = Source(id="synthetic", version="1", upstream="fixture", trust="reviewed")
_BATCH = 512


def _name(index: int) -> str:
    return f"node-{index}.example.test"


def page(offset: int, count: int, version: int = 0) -> bytes:
    time = START + timedelta(days=version)
    return json.dumps(
        {
            "schema_version": 1,
            "objects": [
                {
                    "id": f"indicator-{index}",
                    "kind": "domain",
                    "value": _name(index),
                    "modified": time.isoformat(),
                    "valid_from": START.isoformat(),
                }
                for index in range(offset, offset + count)
            ],
        },
        separators=(",", ":"),
    ).encode()


def _quantiles(samples: list[int]) -> list[int]:
    ordered = sorted(samples)
    return [ordered[(len(ordered) - 1) * p // 100] for p in (50, 95, 99)] if ordered else []


def _updates(path: Path) -> dict[str, int]:
    result = Counter[str]()
    with Store(path, "lab", (_SOURCE,)) as writer:
        for version in range(1, 9):
            try:
                receipt = writer.import_bytes("synthetic", page(0, 128, version), "json", START)
                result["inserted"] += receipt.inserted
            except IntelError as exc:
                result[str(exc)] += 128
            sleep(0.015)
    return dict(result)


def run(path: Path, size: int, count: int, rate: int, concurrent: bool) -> dict[str, object]:
    update_future = None
    template = normalize_windows_ndjson(
        BytesIO(
            (
                json.dumps(
                    {
                        "Channel": SYS,
                        "EventID": 22,
                        "TimeCreated": START.isoformat(),
                        "QueryName": "seed.example.test",
                    }
                )
                + "\n"
            ).encode()
        ),
        source="synthetic",
        tenant_id="lab",
        ingest_time=START,
    ).events[0]
    batches = []
    outcomes: Counter[str] = Counter()
    import_cpu, import_time = process_time(), perf_counter()
    with Store(path, "lab", (_SOURCE,)) as store:
        for offset in range(0, size, _BATCH):
            n = min(_BATCH, size - offset)
            data = page(offset, n)
            started = perf_counter_ns()
            receipt = store.import_bytes("synthetic", data, "json", START)
            outcomes["import_inserted"] += receipt.inserted
            batches.append((perf_counter_ns() - started) // 1000)
        imported_seconds, imported_cpu = perf_counter() - import_time, process_time() - import_cpu
        snapshot = store.snapshot(START + timedelta(days=10))
        begin, cpu = perf_counter(), process_time()
        peak_backlog = 0
        latency = []
        index_latency = []
        with ThreadPoolExecutor(max_workers=1) as pool:
            if concurrent:
                update_future = pool.submit(_updates, path)
            for i in range(count):
                if rate and (delay := begin + i / rate - perf_counter()) > 0:
                    sleep(delay)
                index = i % size if i % 2 == 0 else size + i
                value = _name(index)
                record = template.model_copy(
                    update={
                        "event_id": f"ev_{i:040x}",
                        "ocsf": {"query": {"hostname": value}},
                    }
                )
                start = perf_counter_ns()
                result = match(store, record, snapshot)
                latency.append((perf_counter_ns() - start) // 1000)
                outcomes[str(result.outcome)] += 1
                outcomes["enrichments"] += len(result.enrichments)
                if result.outcome is Outcome.UNKNOWN:
                    outcomes.update(result.limitations)
                elif result.outcome is not (Outcome.MATCH if i % 2 == 0 else Outcome.NO_MATCH):
                    outcomes["unexpected"] += 1
                if rate:
                    scheduled = min(count, int((perf_counter() - begin) * rate) + 1)
                    peak_backlog = max(peak_backlog, scheduled - i - 1)
            duration, used_cpu = perf_counter() - begin, process_time() - cpu
            updates = update_future.result() if update_future is not None else {}
        for i in range(1000):
            start = perf_counter_ns()
            store.lookup(("domain:" + _name(i % size),), snapshot)
            index_latency.append((perf_counter_ns() - start) // 1000)
        stats = store.diagnostics()
    return {
        "indicators": size,
        "observations": count,
        "offered_eps": rate or None,
        "import_seconds": imported_seconds,
        "import_cpu_seconds": imported_cpu,
        "import_eps": outcomes["import_inserted"] / imported_seconds,
        "import_transaction_p50_p95_p99_us": _quantiles(batches),
        "match_seconds": duration,
        "match_cpu_seconds": used_cpu,
        "match_eps": count / duration,
        "enrichment_p50_p95_p99_us": _quantiles(latency),
        "indexed_lookup_p50_p95_p99_us": _quantiles(index_latency),
        "peak_working_set_bytes": peak(),
        "sampled_scheduled_backlog": peak_backlog,
        "storage": stats,
        "updates": updates,
        "outcomes": dict(outcomes),
        "unaccounted": count - sum(outcomes[str(result)] for result in Outcome),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("indicators", type=int, choices=(1000, 10000, 100000))
    parser.add_argument("--events", type=int, choices=(1000, 5000, 10000, 100000), default=1000)
    parser.add_argument("--rate", type=int, choices=(0, 250, 1000), default=0)
    parser.add_argument("--concurrent", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory(prefix=".intel-benchmark-", dir=Path.cwd()) as directory:
        result = run(
            Path(directory) / "intel.sqlite",
            args.indicators,
            args.events,
            args.rate,
            args.concurrent,
        )
    sys.stdout.write(json.dumps(result) + "\n")


if __name__ == "__main__":
    main()
