"""Deterministic planning over explicitly supported read paths."""

import hashlib
from datetime import timedelta

from humohunt.hunting.model import Budget, Plan, Query, QueryError


def plan(query: Query, tenant: str, budget: Budget, *, entity_scope: str | None = None) -> Plan:
    if query.page_size > budget.max_returned:
        raise QueryError("result_budget")
    if query.graph_depth > budget.max_graph_depth:
        raise QueryError("graph_depth_budget")
    if (query.since is None) != (query.until is None):
        raise QueryError("paired_time_bounds_required")
    if (
        query.since is not None
        and query.until is not None
        and query.until - query.since > timedelta(days=budget.max_days)
    ):
        raise QueryError("time_range_budget")
    count = 1
    pending = [(query.where, 1)] if query.where is not None else []
    while pending:
        expr, depth = pending.pop()
        count += 1 + len(expr.values)
        if count > budget.max_complexity or depth > budget.max_depth:
            raise QueryError("expression_budget")
        pending.extend((arg, depth + 1) for arg in expr.args)
    sources, strategy, limitations = {
        "evidence": (("spool",), "sequence_scan", ("family_and_time_postfilter",)),
        "aggregate": (("spool",), "bounded_count", ("family_and_time_postfilter",)),
        "entity": (
            ("graph", "spool"),
            "scoped_adjacency_then_evidence_id",
            ("independent_source_snapshots",),
        ),
        "graph": (("graph",), "indexed_bounded_adjacency", ("graph_coverage_unverified",)),
        "finding": (("graph",), "indexed_finding_reference", ("finding_payload_unavailable",)),
        "intelligence": (
            ("spool", "intelligence"),
            "indexed_evidence_then_intelligence_snapshot",
            ("independent_source_snapshots", "sharing_policy_applied"),
        ),
    }[query.operation]
    if query.evidence_id is not None and query.operation in ("evidence", "aggregate"):
        strategy, limitations = "indexed_evidence_id", ()
    if query.retained_ids:
        strategy, limitations = "bounded_retained_evidence_ids", ("retained_subset_only",)
    identity = hashlib.sha256(
        (tenant + "\x1f" + (entity_scope or "") + "\x1f" + query.model_dump_json()).encode("utf-8")
    ).hexdigest()
    return Plan("hunt_" + identity, sources, strategy, count, budget, limitations)
