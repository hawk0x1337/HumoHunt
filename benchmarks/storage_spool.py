"""Synthetic, vendor-neutral local durability and delivery benchmark."""

import argparse
import ctypes
import hashlib
import json
import shutil
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import perf_counter, process_time

from humohunt.data.model import NormalizedEvent, make_event_id
from humohunt.storage.contract import StorageError, StoredEvidence
from humohunt.storage.delivery import deliver
from humohunt.storage.sqlite_spool import SQLiteSpool

BATCH = 64
HISTOGRAM_LIMIT = 1000


def _record(histogram: list[int], elapsed: float) -> None:
    histogram[min(HISTOGRAM_LIMIT, int(elapsed * 1000))] += 1


def _percentiles(histogram: list[int]) -> list[int]:
    count = sum(histogram)
    result = []
    for fraction in (0.50, 0.95, 0.99):
        cumulative = 0
        for bucket, frequency in enumerate(histogram):
            cumulative += frequency
            if cumulative >= fraction * count:
                result.append(bucket)
                break
    return result


def _peak_working_set() -> int | None:
    counters = ctypes.create_string_buffer(8 + 8 * ctypes.sizeof(ctypes.c_size_t))
    ok = ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(-1), counters, len(counters))
    return ctypes.c_size_t.from_buffer(counters, 8).value if ok else None


class MeasuredSpool(SQLiteSpool):
    peak_journal = 0
    peak_combined = 0

    def _check_admission(self, db: sqlite3.Connection) -> None:
        super()._check_admission(db)
        journal = self._journal_bytes()
        self.peak_journal = max(self.peak_journal, journal)
        self.peak_combined = max(self.peak_combined, self._path.stat().st_size + journal)


def benchmark(size: int, rate: int) -> dict[str, object]:
    fixture = NormalizedEvent.model_validate_json(Path("docs/evidence_v1/mapped.json").read_bytes())
    commits = [0] * (HISTOGRAM_LIMIT + 1)
    deliveries = [0] * (HISTOGRAM_LIMIT + 1)
    stop = Event()
    retries = 0
    delivered = 0
    if shutil.disk_usage(Path.cwd()).free < 1 << 30:
        raise RuntimeError("benchmark requires 1 GiB free workspace disk")
    with TemporaryDirectory(dir=".") as directory:
        path = Path(directory) / "benchmark.sqlite"
        with MeasuredSpool(path, capacity=512 << 20) as spool:
            spool.register("reference")
            cpu = process_time()
            start = perf_counter()
            for offset in range(0, size, BATCH):
                batch = []
                for number in range(offset, min(size, offset + BATCH)):
                    fingerprint = hashlib.sha256(f"benchmark:{number}".encode()).hexdigest()
                    batch.append(
                        fixture.model_copy(
                            update={
                                "event_id": make_event_id("lab", fixture.source_type, fingerprint),
                                "raw_sha256": fingerprint,
                            }
                        )
                    )
                if rate:
                    stop.wait(max(0, start + (offset + len(batch)) / rate - perf_counter()))
                begin = perf_counter()
                spool.append_batch(batch)
                _record(commits, perf_counter() - begin)
            write_seconds = perf_counter() - start
            write_cpu = process_time() - cpu

            def sink(items: list[StoredEvidence] | tuple[StoredEvidence, ...]) -> list[int]:
                nonlocal retries
                if not retries:
                    retries += 1
                    raise StorageError("synthetic_outage", retryable=True)
                return [item.sequence for item in items]

            start = perf_counter()
            while delivered < size:
                begin = perf_counter()
                result = deliver(
                    spool,
                    "reference",
                    sink,
                    stop,
                    limit=BATCH,
                    initial_delay=0.01,
                    max_delay=0.02,
                )
                if not result.acknowledged:
                    raise RuntimeError("benchmark made no delivery progress")
                delivered += result.acknowledged
                _record(deliveries, perf_counter() - begin)
            delivery_seconds = perf_counter() - start
            start = perf_counter()
            verified = spool.validate()
            validation_seconds = perf_counter() - start
            after = 0
            replayed = 0
            start = perf_counter()
            while batch_records := spool.replay(after=after, limit=BATCH):
                replayed += len(batch_records)
                after = batch_records[-1].sequence
            replay_seconds = perf_counter() - start
            status = spool.status("reference")
        return {
            "records": size,
            "offered_eps": rate or None,
            "write_seconds": write_seconds,
            "write_cpu_seconds": write_cpu,
            "durable_eps": size / write_seconds,
            "commit_batch_p50_p95_p99_ms": _percentiles(commits),
            "delivery_seconds": delivery_seconds,
            "delivery_eps": delivered / delivery_seconds,
            "delivery_batch_p50_p95_p99_ms": _percentiles(deliveries),
            "replay_eps": replayed / replay_seconds,
            "replayed": replayed,
            "validation_seconds": validation_seconds,
            "verified": verified,
            "retries": retries,
            "pending": status["pending"],
            "disk_bytes": path.stat().st_size,
            "observed_ingress_journal_bytes": spool.peak_journal,
            "observed_combined_bytes": max(spool.peak_combined, path.stat().st_size),
            "reserved_capacity": status["reserved_capacity"],
            "bytes_per_evidence": path.stat().st_size / size,
            "peak_working_set": _peak_working_set(),
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("size", type=int, choices=(1000, 10000, 100000))
    parser.add_argument("--rate", type=int, choices=(0, 250, 1000), default=0)
    args = parser.parse_args()
    print(json.dumps(benchmark(args.size, args.rate)))  # noqa: T201
