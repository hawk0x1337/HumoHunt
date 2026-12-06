"""Measure the indexed investigation path with independent SQLite fixtures."""

import argparse
import json
from collections import Counter
from contextlib import nullcontext
from datetime import timedelta
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter, process_time

from benchmarks.temporal_correlation import START, peak

from humohunt.context.entities import Authority
from humohunt.data.model import NormalizedEvent
from humohunt.data.pipeline import normalize_windows_ndjson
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
from humohunt.investigation.journal import Journal
from humohunt.privacy import PrivacyMode
from humohunt.storage.sqlite_spool import SQLiteSpool

_NOW = START + timedelta(minutes=2)
_AUTH = Authority("lab", "asset", "boot")
_LARGE_FIXTURE_RECORDS = 100000


def normalize(code: int, record: int, *, tenant: str = _AUTH.tenant) -> NormalizedEvent:
    raw = {
        "Channel": "Security",
        "EventID": code,
        "EventRecordID": record,
        "TimeCreated": START.isoformat(),
        "TargetUserName": "benchmark",
    }
    return normalize_windows_ndjson(
        BytesIO(json.dumps(raw).encode() + b"\n"),
        source="benchmark",
        tenant_id=tenant,
        privacy_mode=PrivacyMode.STANDARD,
        ingest_time=START,
    ).events[0]


def prepare(planner: Planner, query: Queries, detector: Detector) -> tuple[Context, bytes]:
    audit, login = normalize(1102, 1), normalize(4624, 2)
    findings = tuple(item.finding for item in detector.evaluate(audit) if item.finding)
    (hypothesis,) = (
        Hypotheses(_AUTH.tenant, capabilities=query.capabilities())
        .generate(
            _AUTH,
            Inputs((audit, login), findings),
            _NOW,
        )
        .hypotheses
    )
    grant = Authorization(
        id="benchmark",
        revision=1,
        authority=_AUTH,
        hypothesis_id=hypothesis.identifier,
        profile=hypothesis.profile,
        since=START - timedelta(hours=2),
        until=START + timedelta(hours=2),
        valid_from=START,
        expires=START + timedelta(hours=1),
        requirements=("audit_log_clearing", "authentication", "retained_evidence_freshness"),
        retained=(
            Retained(id=audit.event_id, kind="audit_log_clearing", observed=audit.event_time),
            Retained(id=login.event_id, kind="authentication", observed=login.event_time),
        ),
        evidence_anchor=audit.event_id,
    )
    plan = planner.generate(hypothesis, grant, _NOW, query.capabilities()).plan
    if plan is None:
        raise RuntimeError("benchmark plan was not generated")
    return Context(hypothesis, grant, query), canonical(plan).encode()


def measure(
    query: Queries, count: int, combined: bool, journal: Journal | None = None
) -> dict[str, object]:
    planner = Planner()
    detector = Detector(load_rules(Path("src/humohunt/detection/starter-v1.json")))
    context, payload = prepare(planner, query, detector)
    engine = Engine(lambda _: context, planner=planner, clock=lambda: _NOW, journal=journal)
    states: Counter[str] = Counter()
    totals: Counter[str] = Counter()
    durations = []
    first_evidence = []
    maintenance = 0.0
    recovery = []
    start, cpu = perf_counter(), process_time()
    for _ in range(count):
        begin = perf_counter()
        if combined:
            context, payload = prepare(planner, query, detector)
        result = engine.submit(payload)
        durations.append((perf_counter() - begin) * 1000)
        report = result.report
        if result.runtime and result.runtime.first_evidence_us is not None:
            first_evidence.append(result.runtime.first_evidence_us)
        states[report.state.value if report else result.disposition.value] += 1
        if report:
            totals.update(
                {
                    "attempts": report.query_attempts,
                    "scanned": sum(item.scanned for item in report.steps),
                    "evidence": len(report.evidence),
                    "report_bytes": len(report.export()),
                    "adaptation_rounds": report.adaptation_rounds,
                }
            )
            if journal is not None:
                sweep = perf_counter()
                restored = engine.recover(payload)
                recovery.append((perf_counter() - sweep) * 1000)
                if restored.report != report or not journal.forget_terminal(
                    report.tenant, report.investigation_id
                ):
                    raise RuntimeError("unexpected benchmark recovery")
                maintenance += perf_counter() - sweep
    elapsed, cpu_seconds = perf_counter() - start - maintenance, process_time() - cpu
    durations.sort()
    first_evidence.sort()
    recovery.sort()
    return {
        "mode": "combined" if combined else "execution",
        "inputs": count,
        "completed_per_second": states["completed"] / elapsed,
        "p50_p95_p99_ms": [durations[min(count - 1, int(count * p))] for p in (0.50, 0.95, 0.99)],
        "cpu_seconds": cpu_seconds,
        "durable": journal is not None,
        "duplicate_recovery_p50_p95_p99_ms": [
            recovery[min(len(recovery) - 1, int(len(recovery) * p))] for p in (0.50, 0.95, 0.99)
        ]
        if recovery
        else [],
        "deferred": engine.diagnostics().deferred,
        "rejected": engine.diagnostics().rejected,
        "first_evidence_p50_us": first_evidence[len(first_evidence) // 2]
        if first_evidence
        else None,
        "peak_working_set_bytes": peak(),
        "states": states,
        "totals": totals,
        "unaccounted": count - sum(states.values()),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("investigations", type=int, choices=(100, 1000, 10000))
    parser.add_argument("records", type=int, choices=(1000, 10000, 100000))
    parser.add_argument("--combined", action="store_true")
    parser.add_argument("--journal", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="phase16-", dir=".") as folder:
        path = Path(folder) / "evidence.sqlite"
        with SQLiteSpool(
            path,
            capacity=(2 * 1024 if args.records == _LARGE_FIXTURE_RECORDS else 512) * 1024 * 1024,
        ) as writer:
            writer.append_batch((normalize(1102, 1), normalize(4624, 2)))
            for offset in range(2, args.records, 64):
                writer.append_batch(
                    tuple(
                        normalize(4624, index + 1)
                        for index in range(offset, min(args.records, offset + 64))
                    )
                )
        spool = SpoolReader(path, _AUTH.tenant)
        try:
            journal = Journal(Path(folder) / "investigation.sqlite") if args.journal else None
            with journal if journal is not None else nullcontext():
                result = measure(Queries(_AUTH, spool), args.investigations, args.combined, journal)
            print(json.dumps({"records": args.records, **result}))  # noqa: T201 - benchmark output
        finally:
            spool.close()


if __name__ == "__main__":
    main()
