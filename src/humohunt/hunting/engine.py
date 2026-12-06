"""Tenant-bound query execution with bounded adapters and explicit coverage."""

from __future__ import annotations

import base64
import hmac
import json
import re
import secrets
from collections.abc import Iterator
from copy import copy
from dataclasses import dataclass, field, replace
from datetime import datetime
from threading import BoundedSemaphore, Event
from time import monotonic, perf_counter_ns

from humohunt.context.entities import Authority, resolve
from humohunt.data.model import TimeBasis
from humohunt.graph.model import NodeKind, QueryLimits, Relation
from humohunt.graph.project import entity_node, reference_node
from humohunt.hunting.adapters import Boundary, GraphReader, SpoolReader
from humohunt.hunting.model import (
    Budget,
    Capability,
    Completion,
    IntelligenceReference,
    Link,
    Observation,
    Plan,
    Query,
    QueryError,
    Result,
    Scalar,
    serialize,
    utc,
)
from humohunt.hunting.planner import plan
from humohunt.hunting.predicates import Truth, evaluate, fields, observation
from humohunt.intelligence.match import match
from humohunt.intelligence.model import IntelError, Outcome, Snapshot
from humohunt.intelligence.store import Store
from humohunt.storage.contract import StoredEvidence

_DEFAULT = Budget()
_REFERENCE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_CURSOR_MAX = 512
_SEQ_TOP = 2**63 - 1
_NO_CAPTURE_CLAIM = "retained_projection_only"
_PARTIAL_GRAPH = "graph_ingestion_coverage_unknown"
_EPHEMERAL = (
    Capability("detection", False, (), "ephemeral_payload", ("graph_reference_only_if_retained",)),
    Capability("behavior", False, (), "ephemeral_payload", ("graph_reference_only_if_retained",)),
    Capability(
        "baseline",
        False,
        (),
        "assessment_payload_unavailable",
        ("persistent_profiles_are_not_assessment_history",),
    ),
    Capability("correlation", False, (), "ephemeral_payload", ("greedy_bounded_sequences",)),
)


@dataclass
class _Run:
    deadline: float
    cancel: Event
    scan_limit: int
    return_limit: int
    clock_started: int = field(default_factory=perf_counter_ns)
    observations: list[Observation] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)
    intelligence: list[IntelligenceReference] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)
    snapshots: list[tuple[str, str]] = field(default_factory=list)
    groups: dict[Scalar, int] = field(default_factory=dict)
    limitations: set[str] = field(default_factory=set)
    completion: Completion = Completion.COMPLETE_FOR_DECLARED_SCOPE
    cursor: str | None = None
    scanned: int = 0
    unknown: int = 0
    reads: int = 0
    first_us: int | None = None

    def stop(self) -> bool:
        if self.cancel.is_set():
            self.completion = Completion.CANCELLED
            self.limitations.add("cancelled")
            return True
        if monotonic() >= self.deadline:
            self.completion = Completion.TRUNCATED
            self.limitations.add("execution_deadline")
            return True
        return False

    def first(self) -> None:
        if self.first_us is None:
            self.first_us = (perf_counter_ns() - self.clock_started) // 1000

    def partial(self, reason: str) -> None:
        self.limitations.add(reason)
        if self.completion is Completion.COMPLETE_FOR_DECLARED_SCOPE:
            self.completion = Completion.PARTIAL

    def truncate(self, reason: str) -> None:
        self.limitations.add(reason)
        self.completion = Completion.TRUNCATED


class Engine:
    """One tenant authority per instance. The caller owns source lifetimes."""

    def __init__(
        self,
        authority: Authority,
        spool: SpoolReader | None = None,
        *,
        graph: GraphReader | None = None,
        intelligence: Store | None = None,
        budget: Budget = _DEFAULT,
    ) -> None:
        if resolve(authority, "tenant") is None or any(
            source is not None and source.tenant != authority.tenant
            for source in (spool, graph, intelligence)
        ):
            raise QueryError("tenant_binding_violation")
        self._authority, self._budget = authority, budget
        self._spool, self._graph, self._intelligence = spool, graph, intelligence
        self._slots = BoundedSemaphore(budget.max_concurrent)
        self._secret = secrets.token_bytes(32)

    def explain(self, query: Query) -> Plan:
        entity_scope = self._entity_root(query)
        selected = plan(query, self._authority.tenant, self._budget, entity_scope=entity_scope)
        if query.entity is not None and entity_scope is None:
            return replace(selected, limitations=(*selected.limitations, "ambiguous_identity"))
        return selected

    def capabilities(self) -> tuple[Capability, ...]:
        return (
            Capability(
                "spool",
                self._spool is not None,
                ("evidence", "aggregate"),
                "sqlite_read_transaction",
                ("retention_and_capture_coverage_unknown",),
            ),
            Capability(
                "graph",
                self._graph is not None,
                ("entity", "graph", "finding"),
                "independent_sqlite_read_transaction",
                (_PARTIAL_GRAPH,),
            ),
            Capability(
                "intelligence",
                self._intelligence is not None,
                ("intelligence",),
                "caller_selected_generation",
                ("external_sharing_policy_enforced",),
            ),
            *_EPHEMERAL,
        )

    def execute(
        self,
        query: Query,
        evaluation_time: datetime,
        *,
        cursor: str | None = None,
        cancel: Event | None = None,
        intelligence_snapshot: Snapshot | None = None,
    ) -> Result:
        return self._execute(query, evaluation_time, cursor, cancel, intelligence_snapshot)

    def authorized_for(self, authority: Authority) -> bool:
        """Check the complete trusted binding, including boot and authorities."""
        return self._authority == authority

    def restricted(self, budget: Budget) -> Engine:
        """Share existing sources and admission slots, with only tighter limits."""
        view = copy(self)
        configured = self._budget.model_dump()
        view._budget = Budget.model_validate(
            {name: min(value, configured[name]) for name, value in budget.model_dump().items()}
        )
        return view

    def _execute(
        self,
        query: Query,
        evaluation_time: datetime,
        cursor: str | None,
        cancel: Event | None,
        intelligence_snapshot: Snapshot | None,
        *,
        deadline: float | None = None,
        scan_limit: int | None = None,
        return_limit: int | None = None,
    ) -> Result:
        evaluated = utc(evaluation_time)
        selected = self.explain(query)
        if cursor is not None and query.operation != "evidence":
            raise QueryError("cursor_unsupported")
        available = self.capabilities()
        coverage = tuple(item for item in available if item.source in selected.sources)
        start = monotonic()
        per_request = start + self._budget.milliseconds / 1000
        state = _Run(
            per_request if deadline is None else min(deadline, per_request),
            cancel or Event(),
            self._budget.max_scanned if scan_limit is None else scan_limit,
            query.page_size if return_limit is None else min(query.page_size, return_limit),
        )
        state.limitations.add(_NO_CAPTURE_CLAIM)
        if not state.stop():
            self._dispatch(
                query, selected, evaluated, cursor, intelligence_snapshot, coverage, state
            )
        if state.unknown and state.completion is Completion.COMPLETE_FOR_DECLARED_SCOPE:
            state.completion = (
                Completion.PARTIAL if state.first_us is not None else Completion.UNKNOWN
            )
        result = self._result(selected, evaluated, coverage, state)
        if len(serialize(result)) > self._budget.max_result_bytes:
            result = replace(
                result,
                observations=(),
                links=(),
                groups=(),
                intelligence=(),
                finding_ids=(),
                cursor=None,
                completion=Completion.TRUNCATED,
                limitations=tuple(sorted(set(result.limitations) | {"serialized_byte_budget"})),
            )
        return result

    def _dispatch(  # noqa: PLR0917
        self,
        query: Query,
        selected: Plan,
        evaluated: str,
        cursor: str | None,
        intel: Snapshot | None,
        coverage: tuple[Capability, ...],
        state: _Run,
    ) -> None:
        if any(not item.available for item in coverage):
            state.completion = Completion.SOURCE_UNAVAILABLE
            state.limitations.add("required_source_unavailable")
            return
        if not self._slots.acquire(blocking=False):
            state.truncate("concurrent_query_capacity")
            return
        try:
            if query.operation in ("entity", "graph", "finding"):
                self._graph_query(query, state)
            else:
                self._spool_query(query, selected.query_id, evaluated, cursor, intel, state)
        except QueryError as exc:
            reason = str(exc)
            if reason in ("invalid_cursor", "stale_cursor"):
                raise
            if not state.stop():
                if reason == "execution_deadline":
                    state.truncate(reason)
                elif reason in ("source_busy", "graph_unavailable"):
                    state.completion = Completion.SOURCE_UNAVAILABLE
                    state.limitations.add(reason)
                else:
                    state.completion = Completion.UNKNOWN
                    state.limitations.add(reason)
                    state.observations.clear()
                    state.groups.clear()
                    state.links.clear()
                    state.intelligence.clear()
                    state.finding_ids.clear()
                    state.first_us = None
                    if reason == "tenant_binding_violation":
                        state.scanned = state.unknown = state.reads = 0
                        state.snapshots.clear()
            state.cursor = None
        finally:
            self._slots.release()

    def _result(
        self,
        selected: Plan,
        evaluated: str,
        coverage: tuple[Capability, ...],
        state: _Run,
    ) -> Result:
        return Result(
            selected.query_id,
            self._authority.tenant,
            evaluated,
            state.completion,
            coverage,
            tuple(state.snapshots),
            tuple(state.observations),
            tuple(state.links),
            tuple(state.finding_ids),
            tuple(state.intelligence),
            tuple(sorted(state.groups.items())),
            tuple(sorted(state.limitations)),
            state.cursor,
            state.scanned,
            state.unknown,
            state.reads,
            (perf_counter_ns() - state.clock_started) // 1000,
            state.first_us,
        )

    def _encode_cursor(self, query_id: str, evaluated: str, version: int, position: int) -> str:
        payload = json.dumps(
            [query_id, evaluated, version, position], separators=(",", ":")
        ).encode()
        return base64.urlsafe_b64encode(
            hmac.digest(self._secret, payload, "sha256") + payload
        ).decode()

    def _decode_cursor(self, token: str, query_id: str, evaluated: str, version: int) -> int:
        if len(token) > _CURSOR_MAX:
            raise QueryError("invalid_cursor")
        try:
            raw = base64.b64decode(token, altchars=b"-_", validate=True)
            signature, payload = raw[:32], raw[32:]
            if not hmac.compare_digest(signature, hmac.digest(self._secret, payload, "sha256")):
                raise QueryError("invalid_cursor")
            key, evaluation, generation, position = json.loads(payload)
            if key != query_id or evaluation != evaluated or type(position) is not int:
                raise QueryError("invalid_cursor")
            if generation != version:
                raise QueryError("stale_cursor")
        except (ValueError, TypeError, OverflowError):
            raise QueryError("invalid_cursor") from None
        return position

    def _spool_query(  # noqa: PLR0917
        self,
        query: Query,
        query_id: str,
        evaluated: str,
        cursor: str | None,
        intel: Snapshot | None,
        state: _Run,
    ) -> None:
        spool = self._spool
        if spool is None:
            raise QueryError("source_unavailable")
        if cursor is not None and query.evidence_id is not None:
            raise QueryError("invalid_cursor")
        selected: StoredEvidence | None = None
        with spool.read(state.deadline, state.cancel) as boundary:
            state.snapshots.append(("spool", str(boundary.version)))
            if query.evidence_id is not None:
                state.reads += 1
                selected = spool.by_id(query.evidence_id)
                if selected is None:
                    state.partial("evidence_unavailable")
                elif query.operation != "intelligence":
                    self._consume(selected, query, state)
            elif query.retained_ids:
                position = (
                    self._decode_cursor(cursor, query_id, evaluated, boundary.version)
                    if cursor
                    else 0
                )
                self._retained_page(spool, query, state, boundary, query_id, evaluated, position)
            else:
                self._scan(spool, query, state, boundary, query_id, evaluated, cursor)
        if selected is not None and query.operation == "intelligence" and not state.stop():
            self._intelligence_query(selected, intel, query, state)

    def _retained_page(  # noqa: PLR0917
        self,
        spool: SpoolReader,
        query: Query,
        state: _Run,
        boundary: Boundary,
        query_id: str,
        evaluated: str,
        position: int,
    ) -> None:
        for index, reference in enumerate(query.retained_ids[position:], start=position):
            if state.stop():
                return
            if state.scanned >= state.scan_limit or len(state.observations) >= state.return_limit:
                state.truncate("page_limit")
                state.cursor = self._encode_cursor(query_id, evaluated, boundary.version, index)
                return
            state.reads += 1
            item = spool.by_id(reference)
            if item is None:
                state.scanned += 1
                state.partial("evidence_unavailable")
            else:
                self._consume(item, query, state)

    def _scan(  # noqa: PLR0917 - explicit execution inputs
        self,
        spool: SpoolReader,
        query: Query,
        state: _Run,
        boundary: Boundary,
        query_id: str,
        evaluated: str,
        cursor: str | None,
    ) -> None:
        asc = query.order == "asc"
        initial = 0 if asc else min(boundary.high + 1, _SEQ_TOP)
        position = (
            self._decode_cursor(cursor, query_id, evaluated, boundary.version)
            if cursor
            else initial
        )
        if boundary.high and (boundary.first is None or boundary.first > 1):
            state.partial("possible_retention_gap")
        state.reads += 1
        for item in spool.scan(position, state.scan_limit, query.order):
            if state.stop():
                return
            if abs(item.sequence - position) > 1:
                state.partial("possible_retention_gap")
            position = item.sequence
            self._consume(item, query, state)
            if state.completion is Completion.TRUNCATED:
                return
            exhausted = state.scanned >= state.scan_limit
            full = len(state.observations) >= state.return_limit
            more = (
                position < boundary.high
                if asc
                else boundary.first is not None and position > boundary.first
            )
            if more and (exhausted or full):
                state.truncate("scan_budget" if exhausted else "page_limit")
                if query.operation == "evidence":
                    state.cursor = self._encode_cursor(
                        query_id, evaluated, boundary.version, position
                    )
                return
        if asc and position < boundary.high:
            state.partial("possible_retention_gap")

    def _consume(  # noqa: PLR0912
        self, item: StoredEvidence, query: Query, state: _Run
    ) -> None:
        state.scanned += 1
        event = item.event
        if not _REFERENCE.fullmatch(event.event_id):
            raise QueryError("invalid_evidence_reference")
        if query.family is not None and event.source_type != query.family:
            if event.source_type not in ("windows.sysmon", "windows.security"):
                state.unknown += 1
                state.limitations.add("unsupported_event_family")
            return
        if event.event_time.utcoffset() is None:
            state.unknown += 1
            state.limitations.add("uncertain_event_time")
            return
        if query.since is not None and query.until is not None:
            if not query.since <= event.event_time < query.until:
                return
            if (
                event.time_basis not in (TimeBasis.HOST_UTC, TimeBasis.RECORD_UTC)
                or event.quality is None
                or event.quality.clock_uncertain
                or event.quality.time_fallback
            ):
                state.unknown += 1
                state.limitations.add("uncertain_event_time")
                return
        available = fields(event)
        outcome = evaluate(query.where, available)
        if outcome is Truth.UNKNOWN:
            state.unknown += 1
            state.limitations.add("predicate_unknown")
        elif outcome is Truth.TRUE:
            if query.group_by is None:
                state.observations.append(observation(event, available))
                state.first()
            else:
                _, key = available[query.group_by]
                if key is None:
                    state.unknown += 1
                    state.limitations.add("group_key_unknown")
                elif key not in state.groups and len(state.groups) >= min(
                    self._budget.max_groups,
                    query.page_size,
                ):
                    state.truncate("aggregation_cardinality")
                else:
                    state.groups[key] = state.groups.get(key, 0) + 1
                    state.first()

    def _entity_root(self, query: Query) -> str | None:
        if query.entity is None:
            return None
        entity = resolve(self._authority, query.entity.kind, query.entity.identifier)
        return entity_node(entity).id if entity is not None else None

    def _graph_query(  # noqa: PLR0912
        self, query: Query, state: _Run
    ) -> None:
        graph = self._graph
        if graph is None:
            raise QueryError("graph_unavailable")
        relation = None
        if query.operation == "entity":
            root = self._entity_root(query)
            relation = (
                Relation.OBSERVED_ON
                if query.entity and query.entity.kind == "asset"
                else Relation.ASSOCIATED_WITH
            )
        elif query.operation == "finding" and query.finding_kind and query.finding_id:
            root = reference_node(
                self._authority.tenant, NodeKind(query.finding_kind), query.finding_id
            ).id
            state.partial("finding_payload_unavailable")
        else:
            root = query.root
            relation = Relation(query.relationship) if query.relationship else None
        if root is None:
            state.completion = Completion.UNKNOWN
            state.limitations.add("ambiguous_identity")
            return
        limits = QueryLimits(
            depth=query.graph_depth if query.operation == "graph" else 1,
            nodes=self._budget.max_nodes,
            edges=self._budget.max_edges,
            results=min(query.page_size, self._budget.max_join)
            if query.operation == "entity"
            else query.page_size,
            milliseconds=self._budget.milliseconds,
        )
        state.reads += 1
        traversal, provenance, version = graph.traverse(
            root,
            query,
            limits,
            relation,
            state.deadline,
            state.cancel,
            incoming=query.operation != "graph",
        )
        state.snapshots.append(("graph", str(version)))
        state.partial(_PARTIAL_GRAPH)
        if state.stop():
            return
        if traversal.incomplete:
            reason = traversal.reason or "graph_incomplete"
            if reason == "root_unavailable":
                state.partial(reason)
            elif reason != "depth_limit" or query.operation == "graph":
                state.truncate(reason)
        if query.operation == "entity":
            ids = sorted(
                {
                    item.reference
                    for item in traversal.nodes
                    if item.kind is NodeKind.EVIDENCE and item.reference
                }
            )
            self._join(ids, query, state)
            return
        if query.finding_id and traversal.nodes:
            state.finding_ids.append(query.finding_id)
        for edge in traversal.edges:
            if state.stop():
                return
            supporting = provenance.get(edge.evidence_id)
            if supporting is None:
                state.partial("edge_provenance_unavailable")
            state.links.append(
                Link(
                    edge.source,
                    edge.target,
                    edge.relation.value,
                    supporting.evidence_id if supporting else None,
                    edge.inference,
                    edge.stage,
                    edge.derivation_version,
                    supporting.time_quality if supporting else None,
                    supporting.mapping_version if supporting else None,
                    supporting.event_time if supporting else None,
                    supporting.family if supporting else None,
                    supporting.identity_quality if supporting else None,
                    supporting.clock_uncertain if supporting else None,
                )
            )
            state.first()

    def _join(self, references: list[str], query: Query, state: _Run) -> None:
        spool = self._spool
        if spool is None:
            raise QueryError("source_unavailable")
        state.partial("independent_source_snapshots")
        with spool.read(state.deadline, state.cancel) as boundary:
            state.snapshots.append(("spool", str(boundary.version)))
            for evidence_id in references:
                if state.stop():
                    return
                if state.reads - 1 >= min(self._budget.max_join, self._budget.max_scanned):
                    state.truncate("join_budget")
                    return
                state.reads += 1
                item = spool.by_id(evidence_id)
                if item is None:
                    state.partial("graph_reference_unavailable_in_spool")
                else:
                    previous_status = state.completion
                    self._consume(item, query, state)
                    if (
                        state.completion is Completion.TRUNCATED
                        and previous_status is not Completion.TRUNCATED
                    ):
                        return

    def _intelligence_query(
        self, item: StoredEvidence, snapshot: Snapshot | None, query: Query, state: _Run
    ) -> None:
        store = self._intelligence
        if store is None or snapshot is None:
            state.completion = Completion.SOURCE_UNAVAILABLE
            state.limitations.add("intelligence_snapshot_required")
            return
        state.scanned += 1
        if query.since is not None and query.until is not None:
            if item.event.event_time.utcoffset() is None:
                state.unknown += 1
                state.limitations.add("uncertain_event_time")
                return
            if not query.since <= item.event.event_time < query.until:
                return
        try:
            result = match(store, item.event, snapshot)
        except IntelError:
            state.completion = Completion.SOURCE_UNAVAILABLE
            state.limitations.add("intelligence_snapshot_unavailable")
            return
        if state.stop():
            return
        state.reads += 1
        state.snapshots.append(
            ("intelligence", f"{snapshot.generation}:{utc(snapshot.evaluation_time)}")
        )
        state.partial("intelligence_export_policy")
        if result.outcome is Outcome.UNKNOWN:
            state.unknown += 1
            state.limitations.add("intelligence_evaluation_unknown")
        for hit in result.enrichments:
            attribution = hit.attribution
            if attribution.handling != "shareable":
                continue
            if len(state.intelligence) >= state.return_limit:
                state.truncate("intelligence_result_budget")
                break
            state.intelligence.append(
                IntelligenceReference(
                    hit.enrichment_id,
                    hit.evidence_id,
                    attribution.source.id,
                    attribution.object_id,
                    attribution.modified,
                    attribution.state.value,
                    hit.conflict,
                )
            )
            state.first()

    def pages(
        self,
        query: Query,
        evaluation_time: datetime,
        cancel: Event | None = None,
    ) -> Iterator[Result]:
        """Stream bounded evidence pages with a cooperative total work budget."""
        cursor = None
        if query.operation != "evidence":
            raise QueryError("stream_operation_unsupported")
        remaining, returned = self._budget.max_scanned, self._budget.max_returned
        deadline = monotonic() + self._budget.milliseconds / 1000
        while remaining > 0 and returned > 0:
            result = self._execute(
                query,
                evaluation_time,
                cursor,
                cancel,
                None,
                deadline=deadline,
                scan_limit=remaining,
                return_limit=returned,
            )
            remaining -= result.scanned
            returned -= len(result.observations)
            if result.cursor and (remaining <= 0 or returned <= 0 or monotonic() >= deadline):
                yield replace(
                    result,
                    cursor=None,
                    limitations=tuple(sorted(set(result.limitations) | {"stream_budget"})),
                )
                return
            yield result
            cursor = result.cursor
            if cursor is None:
                return
