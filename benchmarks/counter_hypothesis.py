"""Controlled comparison-only and authorized follow-up workloads."""

import argparse
import json
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter, process_time

from benchmarks.automated_investigation import _AUTH, _NOW, normalize, prepare
from benchmarks.temporal_correlation import peak

from humohunt.context.entities import Authority
from humohunt.counter_hypothesis.engine import Engine, Record, Reservations
from humohunt.counter_hypothesis.model import Category, Review
from humohunt.detection.engine import Detector
from humohunt.detection.rules import load_rules
from humohunt.graph.store import Graph
from humohunt.hunt_planner.engine import Planner
from humohunt.hunt_planner.model import Authorization, canonical, load_plan
from humohunt.hunting.adapters import GraphReader, SpoolReader
from humohunt.hunting.engine import Engine as Queries
from humohunt.hypothesis.engine import Engine as Hypotheses
from humohunt.hypothesis.model import Policy, Profile
from humohunt.investigation.admission import Context
from humohunt.investigation.engine import Engine as Investigation
from humohunt.storage.sqlite_spool import SQLiteSpool

_PROFILES = (
    Profile.INTERPRETER,
    Profile.NETWORK,
    Profile.AUTH,
    Profile.ACCESS,
    Profile.FILE,
    Profile.AUDIT,
)


def objective(planner, authority, profile, query, revision=1):
    start = _NOW - timedelta(minutes=3)
    result = Hypotheses(
        authority.tenant,
        Policy(allow_objectives=True),
    ).objective(authority, profile, start, _NOW, _NOW)
    (hypothesis,) = result.hypotheses
    grant = Authorization(
        id="benchmark",
        revision=revision,
        authority=authority,
        hypothesis_id=hypothesis.identifier,
        profile=profile,
        since=start,
        until=_NOW,
        valid_from=start,
        expires=_NOW + timedelta(minutes=5),
        requirements=tuple(item.kind for item in hypothesis.requirements),
    )
    context = Context(hypothesis, grant, query)
    plan = planner.generate(hypothesis, grant, _NOW, query.capabilities()).plan
    if plan is None:
        raise RuntimeError("benchmark_plan_unavailable")
    payload = canonical(plan).encode()
    report = (
        Investigation(lambda _: context, planner=planner, clock=lambda: _NOW).submit(payload).report
    )
    if report is None:
        raise RuntimeError("benchmark_receipt_unavailable")
    return plan.id, context, payload, Record(report)


def batches(count, mode, planner, spool=None, graph=None):
    if mode == "duplicates":
        detector = Detector(load_rules(Path("src/humohunt/detection/starter-v1.json")))
        context, payload = prepare(planner, Queries(_AUTH, spool), detector)
        plan = load_plan(payload)
        report = (
            Investigation(lambda _: context, planner=planner, clock=lambda: _NOW)
            .submit(payload)
            .report
        )
        if report is None:
            raise RuntimeError("benchmark_receipt_unavailable")
        (item,) = report.evidence
        (origin,) = item.origins
        review = Review(
            hypothesis_id=plan.hypothesis_id,
            hypothesis_revision=plan.hypothesis_revision,
            category=Category.ADMINISTRATION,
            evidence_id=item.evidence_id,
            requirement="audit_log_clearing",
            query_id=origin.query_id,
            snapshots=origin.snapshots,
            direction="supports",
        )
        for start in range(0, count, 64):
            yield tuple(
                (plan.id, context, payload, Record(report, (review,) * 64))
                for _ in range(min(64, count - start))
            )
        return
    for start in range(0, count, 64):
        end = min(count, start + 64)
        if mode == "follow_up":
            records = (
                objective(planner, _AUTH, Profile.AUTH, Queries(_AUTH, spool), index + 1)
                for index in range(start, end)
            )
            improved = Queries(_AUTH, spool, graph=graph)
            yield tuple(
                (identifier, replace(context, query_engine=improved), payload, record)
                for identifier, context, payload, record in records
            )
        else:
            batch = []
            for index in range(start, end):
                scope = Authority("benchmark", f"asset-{index}", "boot")
                batch.append(
                    objective(planner, scope, _PROFILES[index % len(_PROFILES)], Queries(scope))
                )
            yield tuple(batch)


def measure(count, mode, workers, spool=None, graph=None):
    elapsed, cpu = 0.0, 0.0
    samples, totals = [], Counter()
    planner = Planner()
    contexts, records = {}, {}
    at = _NOW + timedelta(seconds=1) if mode == "follow_up" else _NOW
    reservation = Reservations(capacity=count) if mode == "follow_up" else None
    engine = Engine(
        lambda plan: contexts.get(plan.id, contexts.get(plan.authorization)),
        lambda plan: records.get(plan.id),
        planner=planner,
        clock=lambda: at,
        reserve=reservation,
    )

    def one(row):
        begin = perf_counter()
        outcome = engine.assess(row[2], follow_up=mode == "follow_up")
        return (perf_counter() - begin) * 1000, outcome

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for batch in batches(count, mode, planner, spool, graph):
            contexts.clear()
            records.clear()
            for identifier, context, payload, record in batch:
                contexts[identifier] = context
                contexts[load_plan(payload).authorization] = context
                records[identifier] = record
            start, start_cpu = perf_counter(), process_time()
            for duration, outcome in pool.map(one, batch):
                samples.append(duration)
                totals[outcome.disposition.value] += 1
                if report := outcome.report:
                    totals["alternatives"] += len(report.propositions) - 1
                    totals["evidence_references"] += len(report.evidence)
                    totals["follow_up_queries"] += report.follow_up_attempts
                    totals["unresolved_propositions"] += sum(
                        item.assessment.value
                        in ("unresolved", "degraded_context", "insufficient_evidence")
                        for item in report.propositions
                    )
            elapsed += perf_counter() - start
            cpu += process_time() - start_cpu
    samples.sort()
    return {
        "mode": mode,
        "inputs": count,
        "workers": workers,
        "assessments_per_second": totals["accepted"] / elapsed,
        "p50_p95_p99_ms": [
            round(samples[min(len(samples) - 1, int(len(samples) * q))], 3)
            for q in (0.5, 0.95, 0.99)
        ],
        "cpu_seconds": cpu,
        "peak_working_set_bytes": peak(),
        "accounting": totals,
        "unaccounted": count - totals["accepted"] - totals["deferred"] - totals["rejected"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("count", type=int, choices=(100, 1000, 10000))
    parser.add_argument(
        "--mode", choices=("assessment", "duplicates", "follow_up"), default="assessment"
    )
    parser.add_argument("--workers", type=int, choices=(1, 4, 8), default=1)
    args = parser.parse_args()
    if args.mode == "assessment":
        print(json.dumps(measure(args.count, args.mode, args.workers)))  # noqa: T201
        return
    with TemporaryDirectory(prefix="phase17-", dir=".") as folder:
        spool_path = Path(folder) / "events.sqlite"
        graph_path = Path(folder) / "graph.sqlite"
        login = normalize(4624, 2)
        with SQLiteSpool(spool_path) as spool, Graph(graph_path, _AUTH.tenant) as graph:
            spool.append_batch((normalize(1102, 1), login))
            graph.ingest(login, _AUTH)
        spool_view, graph_view = (
            SpoolReader(spool_path, _AUTH.tenant),
            GraphReader(graph_path, _AUTH.tenant),
        )
        try:
            print(  # noqa: T201 - benchmark output
                json.dumps(
                    measure(
                        args.count,
                        args.mode,
                        args.workers,
                        spool_view,
                        graph_view,
                    )
                )
            )
        finally:
            graph_view.close()
            spool_view.close()


if __name__ == "__main__":
    main()
