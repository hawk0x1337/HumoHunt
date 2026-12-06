"""Paced, bounded durable investigation workload with concurrent spool writes."""

import argparse
import ctypes
import json
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier, Event, Lock
from time import monotonic, process_time

from benchmarks.automated_investigation import _NOW, normalize
from benchmarks.temporal_correlation import peak

from humohunt.context.entities import Authority
from humohunt.detection.engine import Detector
from humohunt.detection.rules import load_rules
from humohunt.hunt_planner.engine import Planner
from humohunt.hunt_planner.model import Authorization, Retained, canonical
from humohunt.hunting.adapters import SpoolReader
from humohunt.hunting.engine import Engine as Queries
from humohunt.hypothesis.engine import Engine as Hypotheses
from humohunt.hypothesis.grounding import Inputs
from humohunt.investigation.admission import Context
from humohunt.investigation.engine import Engine
from humohunt.investigation.journal import Journal, JournalError
from humohunt.storage.contract import StorageError
from humohunt.storage.sqlite_spool import SQLiteSpool

_TENANTS = 4
_HISTOGRAM_MS = 2000


class SlowQueries(Queries):
    entered = Event()

    def execute(self, query, evaluation_time, **options):
        cancel = options.get("cancel")
        if cancel is not None:
            self.entered.set()
            cancel.wait(0.045)
        return super().execute(query, evaluation_time, **options)


def fixture(root, stack, *, retained=False):
    contexts, payloads, writers = {}, [], []
    planner = Planner()
    detector = Detector(load_rules(Path("src/humohunt/detection/starter-v1.json")))
    for index in range(_TENANTS):
        authority = Authority(f"tenant-{index}", "asset", "boot")
        path = root / f"events-{index}.sqlite"
        writer = stack.enter_context(SQLiteSpool(path))
        code, kind = (1102, "audit_log_clearing") if index % 2 == 0 else (4625, "authentication")
        event = normalize(code, index + 1, tenant=authority.tenant)
        subset = (
            tuple(normalize(4624, ref, tenant=authority.tenant) for ref in (10, 11, 12))
            if retained and index == 0
            else ()
        )
        writer.append_batch((event, *subset))
        spool = SpoolReader(path, authority.tenant)
        stack.callback(spool.close)
        query = (SlowQueries if index == 0 else Queries)(authority, spool)
        findings = tuple(item.finding for item in detector.evaluate(event) if item.finding)
        (hypothesis,) = (
            Hypotheses(authority.tenant, capabilities=query.capabilities())
            .generate(authority, Inputs((event,), findings), _NOW)
            .hypotheses
        )
        grant = Authorization(
            id=f"operator-{index}",
            revision=1,
            authority=authority,
            hypothesis_id=hypothesis.identifier,
            profile=hypothesis.profile,
            since=_NOW - timedelta(hours=2),
            until=_NOW + timedelta(hours=2),
            valid_from=_NOW - timedelta(hours=1),
            expires=_NOW + timedelta(hours=1),
            requirements=tuple(
                sorted(
                    {
                        *(item.kind for item in hypothesis.requirements),
                        "retained_evidence_freshness",
                    }
                )
            ),
            retained=(
                Retained(id=event.event_id, kind=kind, observed=event.event_time),
                *(
                    Retained(id=item.event_id, kind="authentication", observed=item.event_time)
                    for item in subset
                ),
            ),
            evidence_anchor=event.event_id,
        )
        plan = planner.generate(hypothesis, grant, _NOW, query.capabilities()).plan
        if plan is None or not plan.steps:
            raise RuntimeError("benchmark_plan_unavailable")
        contexts[plan.tenant] = Context(hypothesis, grant, query)
        payloads.append(canonical(plan).encode())
        writers.append(writer)
    return contexts, payloads, writers, planner


def percentiles(histogram):
    count = sum(histogram.values())
    total, targets, result = 0, iter((0.50, 0.95, 0.99)), []
    target = next(targets)
    for milliseconds, hits in sorted(histogram.items()):
        total += hits
        while target is not None and total >= count * target:
            result.append(milliseconds)
            target = next(targets, None)
    return result


def run_phase(engine, journal, payloads, seconds, rate, lanes):  # noqa: PLR0915, PLR0917
    gate = Barrier(lanes + 1)
    opened = monotonic() + 0.2
    start_cpu = process_time()
    active, lock = [0, 0], Lock()

    def worker(lane):
        counts, latencies, completed = Counter(), Counter(), Counter()
        gate.wait()
        offset = lane
        while offset < seconds * rate:
            delay = opened + offset / rate - monotonic()
            if delay > 0:
                Event().wait(delay)
            tenant = (offset // lanes + lane) % _TENANTS
            if monotonic() >= opened + seconds:
                counts["driver_missed"] += 1
                offset += lanes
                continue
            begin = monotonic()
            with lock:
                active[0] += 1
                active[1] = max(active)
            result = engine.submit(payloads[tenant])
            with lock:
                active[0] -= 1
            elapsed = min(_HISTOGRAM_MS, int((monotonic() - begin) * 1000))
            counts["offered"] += 1
            report = result.report
            if report is None:
                counts[result.disposition.value] += 1
                counts[result.reason] += 1
            else:
                counts["admitted"] += 1
                counts["cached_receipt"] += result.runtime is None
                latencies[elapsed] += 1
                counts[f"state_{report.state.value}"] += 1
                counts["query_attempts"] += report.query_attempts
                counts["adaptation_rounds"] += report.adaptation_rounds
                counts["cursor_restarts"] += report.cursor_restarts
                completed[report.tenant] += 1
                try:
                    journal.forget_terminal(report.tenant, report.investigation_id)
                except JournalError as exc:
                    if str(exc) != "journal_duplicate_active":
                        raise
                    counts["retention_contended"] += 1
            offset += lanes
        return counts, latencies, completed

    with ThreadPoolExecutor(max_workers=lanes) as workers:
        jobs = [workers.submit(worker, lane) for lane in range(lanes)]
        gate.wait()
        outcomes = [job.result() for job in jobs]
    counts, latencies, completed = (
        sum((item[i] for item in outcomes), Counter()) for i in range(3)
    )
    elapsed = monotonic() - opened
    return {
        "seconds": elapsed,
        "target_eps": rate,
        "offered_eps": counts["offered"] / elapsed,
        "terminal_eps": counts["admitted"] / elapsed,
        "completed_eps": counts["state_completed"] / elapsed,
        "latency_ms_p50_p95_p99": percentiles(latencies),
        "cpu_seconds": process_time() - start_cpu,
        "peak_bytes": peak(),
        "counts": counts,
        "per_tenant_terminal": completed,
        "peak_outstanding_calls": active[1],
        "active_after": engine.diagnostics().active,
        "unaccounted": counts["offered"]
        - counts["admitted"]
        - counts["deferred"]
        - counts["rejected"],
    }


def ingest(writers, stop):
    counts = Counter()
    index = 100
    while not stop.wait(0.1):
        for tenant, writer in enumerate(writers):
            row = normalize(4624, index, tenant=f"tenant-{tenant}")
            try:
                writer.append(row)
                counts["inserted"] += 1
            except StorageError as exc:
                counts[exc.code] += 1
        index += 1
    return counts


def cancellation(engine, payload):
    SlowQueries.entered.clear()
    cancel = Event()
    with ThreadPoolExecutor(max_workers=1) as workers:
        job = workers.submit(engine.submit, payload, cancel=cancel)
        if not SlowQueries.entered.wait(2):
            return {"cancellation": "source_not_entered"}
        start = monotonic()
        cancel.set()
        result = job.result(timeout=2)
    return {"cancellation": result.reason, "latency_ms": (monotonic() - start) * 1000}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=300)
    parser.add_argument(
        "--retained", action="store_true", help="exercise generated pages on one tenant"
    )
    args = parser.parse_args()
    with TemporaryDirectory(prefix="phase162-", dir=".") as folder, ExitStack() as stack:
        root = Path(folder)
        contexts, payloads, writers, planner = fixture(root, stack, retained=args.retained)
        path = root / "journal.sqlite"
        journal = stack.enter_context(Journal(path))
        engine = Engine(
            lambda plan: contexts.get(plan.tenant),
            planner=planner,
            journal=journal,
            clock=lambda: _NOW,
        )
        stop = Event()
        with ThreadPoolExecutor(max_workers=1) as thread:
            writer = thread.submit(ingest, writers, stop)
            try:
                for mode, rate, lanes, seconds in (
                    ("below", 8, 4, args.seconds),
                    ("near", 20, 4, args.seconds),
                    ("above", 55, 8, args.seconds),
                    ("recovery", 8, 4, 10),
                ):
                    before = path.stat().st_size
                    result = run_phase(engine, journal, payloads, seconds, rate, lanes)
                    print(  # noqa: T201 - streamed benchmark results
                        json.dumps(
                            {
                                "mode": mode,
                                "journal_bytes": path.stat().st_size,
                                "journal_growth": path.stat().st_size - before,
                                **result,
                            }
                        ),
                        flush=True,
                    )
            finally:
                stop.set()
            buffer = ctypes.create_string_buffer(8 + 8 * ctypes.sizeof(ctypes.c_size_t))
            measured = ctypes.windll.psapi.GetProcessMemoryInfo(
                ctypes.c_void_p(-1), buffer, len(buffer)
            )
            print(  # noqa: T201 - streamed benchmark results
                json.dumps(
                    {
                        "ingestion": writer.result(),
                        **cancellation(engine, payloads[0]),
                        "final_working_set": ctypes.c_size_t.from_buffer(
                            buffer, 8 + ctypes.sizeof(ctypes.c_size_t)
                        ).value
                        if measured
                        else None,
                    }
                ),
                flush=True,
            )


if __name__ == "__main__":
    main()
