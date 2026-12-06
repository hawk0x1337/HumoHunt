"""Run one deterministic workload in a fresh process; redirect stdout to capture JSON."""

import argparse
import cProfile
import ctypes
import hashlib
import json
import os
import platform
import random
import tempfile
import time
import tracemalloc
from datetime import UTC, datetime
from pathlib import Path

from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.privacy import PrivacyMode

MAX_EVENTS = 1_000_000


def generate(stream, size: int, workload: str) -> None:
    rng = random.Random(42)  # noqa: S311 - deterministic fixtures
    for i in range(size):
        j = i if i % 5 else 0
        if workload == "unique":
            j = i
        elif workload == "duplicates":
            j = i % 8
        rec = {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 1,
            "ProcessId": j + 1,
            "Image": "fixture.exe",
            "Hostname": "lab",
            "CommandLine": "fixture --password synthetic",
            "UtcTime": f"2020-01-01 00:00:{rng.randrange(60) if j else 0:02d}",
        }
        if j % 7 == 1:
            rec.update(Channel="Security", EventID=4688, NewProcessId=j)
        payload = json.dumps(rec).encode()
        if workload == "malformed" or (workload == "mixed" and not i % 19):
            payload = b"{"
        elif workload == "oversized" and not i % 100:
            payload = b"x" * ((1 << 20) + 1)
        if stream.tell() + len(payload) + 1 > 256 << 20:
            raise ValueError("synthetic input exceeds 256 MiB budget")
        stream.write(payload + b"\n")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("size", type=int, choices=(1000, 10000, 100000, 1000000))
    parser.add_argument("--stream", action="store_true")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--allocations", action="store_true")
    parser.add_argument("--profile", action="store_true")
    parser.add_argument("--max-unique", type=int, default=100_000)
    parser.add_argument(
        "--workload",
        choices=("mixed", "unique", "duplicates", "malformed", "oversized"),
        default="mixed",
    )
    args = parser.parse_args()
    if not 1 <= args.max_unique <= MAX_EVENTS:
        parser.error("max-unique must be between 1 and 1000000")
    if args.size == MAX_EVENTS and not args.stream:
        parser.error("million-record materialization exceeds the workstation benchmark budget")
    mode = PrivacyMode.STRICT if args.strict else PrivacyMode.STANDARD
    counts = {"event": 0, "quarantine": 0, "duplicate": 0}
    digest = hashlib.sha256()
    output_size = 0

    def emit(kind, item):
        nonlocal output_size
        counts[kind] += 1
        if kind == "event":
            payload = item.model_dump_json().encode()
            digest.update(payload)
            output_size += len(payload)

    with tempfile.TemporaryFile(dir=Path.cwd()) as stream:
        generate(stream, args.size, args.workload)
        input_size = stream.tell()
        stream.seek(0)
        opts = {
            "source": "fixture",
            "tenant_id": "test",
            "ingest_time": datetime(2020, 1, 1, tzinfo=UTC),
            "privacy_mode": mode,
        }
        if args.allocations:
            tracemalloc.start()
        profiler = cProfile.Profile()
        if args.profile:
            profiler.enable()
        start, cpu = time.perf_counter(), time.process_time()
        if args.stream:
            from humohunt.data.streaming import stream_windows_ndjson  # noqa: PLC0415 - baseline predates streaming

            stream_windows_ndjson(stream, emit, max_unique=args.max_unique, **opts)
        else:
            result = normalize_windows_ndjson(stream, **opts)
            for event in result.events:
                emit("event", event)
            counts.update(duplicate=result.duplicate_count, quarantine=len(result.quarantine))
        elapsed, cpu = time.perf_counter() - start, time.process_time() - cpu
        profiler.disable()
        if args.profile:
            profiler.print_stats(sort="cumtime")
        # PROCESS_MEMORY_COUNTERS, peak working set follows two DWORDs on Windows.
        counters = ctypes.create_string_buffer(8 + 8 * ctypes.sizeof(ctypes.c_size_t))
        ok = ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(-1), counters, len(counters))
        peak = ctypes.c_size_t.from_buffer(counters, 8).value if ok else None
        print(  # noqa: T201 - benchmark JSON output
            json.dumps(
                {
                    "size": args.size,
                    "workload": args.workload,
                    "max_unique": args.max_unique if args.stream else None,
                    "mode": mode,
                    "stream": args.stream,
                    "seconds": elapsed,
                    "cpu": cpu,
                    "eps": args.size / elapsed,
                    "peak_rss": peak,
                    "python_peak": tracemalloc.get_traced_memory()[1] if args.allocations else None,
                    "input_bytes": input_size,
                    "event_output_bytes": output_size,
                    "counts": counts,
                    "loss": args.size - sum(counts.values()),
                    "event_sha256": digest.hexdigest(),
                    "python": platform.python_version(),
                    "os": platform.platform(),
                    "cores": os.cpu_count(),
                }
            )
        )


if __name__ == "__main__":
    main()
