import json
import sqlite3
from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from threading import Event

import pytest

from humohunt.context.entities import resolve
from humohunt.data.model import TimeBasis
from humohunt.detection.engine import Detector
from humohunt.detection.rules import load_rules
from humohunt.graph.project import entity_node
from humohunt.graph.store import Graph
from humohunt.hunting.adapters import GraphReader, SpoolReader
from humohunt.hunting.engine import Engine
from humohunt.hunting.model import (
    Budget,
    Completion,
    EntitySelector,
    Predicate,
    Query,
    QueryError,
    load_query,
    serialize,
)
from humohunt.hunting.templates import event_history, finding_support, intelligence_context
from humohunt.intelligence.model import Source
from humohunt.intelligence.store import Store
from humohunt.privacy import PrivacyMode
from humohunt.storage.sqlite_spool import SQLiteSpool
from test_correlation_engine import AUTH, BASE, DETECTIONS, GUID, OTHER_GUID, event, launch


@contextmanager
def reader(path):
    source = SpoolReader(path, AUTH.tenant)
    try:
        yield source
    finally:
        source.close()


def network(second, port=None, mode=PrivacyMode.STANDARD):
    return event(
        second,
        3,
        {
            "SourceIp": "192.0.2.1",
            **({"DestinationPort": port} if port is not None else {}),
            "ProcessGuid": GUID,
        },
        mode=mode,
    )


def test_index_filter_time_bounds_and_deterministic_projection(tmp_path: Path) -> None:
    path = tmp_path / "spool.sqlite"
    with SQLiteSpool(path) as spool:
        first, second = launch(), launch(2)
        spool.append_batch((first, second))
        with reader(path) as source:
            engine = Engine(AUTH, source)
            query = event_history(
                "process_execution", BASE + timedelta(seconds=1), BASE + timedelta(seconds=2)
            )
            result = engine.execute(query, BASE)
            assert result.completion is Completion.COMPLETE_FOR_DECLARED_SCOPE
            assert [item.evidence_id for item in result.observations] == [first.event_id]
            assert serialize(result, logical=True) == serialize(
                engine.execute(query, BASE), logical=True
            )
            lookup = Query(evidence_id=second.event_id)
            assert engine.explain(lookup).strategy == "indexed_evidence_id"
            assert engine.execute(lookup, BASE).scanned == 1
            assert "powershell" not in serialize(result)
            with pytest.raises(sqlite3.OperationalError, match="readonly"):
                source.db.execute("DELETE FROM evidence")


@pytest.mark.parametrize("mode", [PrivacyMode.STANDARD, PrivacyMode.STRICT])
def test_unknown_negation_and_explicit_missing(tmp_path: Path, mode: PrivacyMode) -> None:
    path = tmp_path / "spool.sqlite"
    found, absent = network(1, 443, mode), network(2, None, mode)
    quality = found.quality
    assert quality is not None
    restricted = network(3, 443, mode).model_copy(
        update={
            "quality": quality.model_copy(update={"field_actions": {"DestinationPort": "redacted"}})
        }
    )
    with SQLiteSpool(path) as spool, reader(path) as source:
        spool.append_batch((found, absent, restricted))
        engine = Engine(AUTH, source)
        child = Predicate(op="eq", field="dst_port", value=443)
        result = engine.execute(Query(where=Predicate(op="not", args=(child,))), BASE)
        assert result.completion is Completion.UNKNOWN
        assert result.unknown == 2 and not result.observations
        exists = Predicate(op="exists", field="dst_port")
        result = engine.execute(Query(where=Predicate(op="not", args=(exists,))), BASE)
        assert result.unknown == 1
        assert [item.evidence_id for item in result.observations] == [absent.event_id]
        selected = engine.execute(Query(evidence_id=restricted.event_id), BASE)
        assert ("dst_port", 443) not in selected.observations[0].fields


def test_three_value_composition(tmp_path: Path) -> None:
    path = tmp_path / "s.sqlite"
    with SQLiteSpool(path) as spool, reader(path) as source:
        spool.append(network(1))
        engine = Engine(AUTH, source)
        port = Predicate(op="ne", field="dst_port", value=1)
        known = Predicate(op="in", field="code", values=(3, 5))
        assert (
            engine.execute(Query(where=Predicate(op="or", args=(port, known))), BASE).unknown == 0
        )
        assert (
            engine.execute(Query(where=Predicate(op="and", args=(port, known))), BASE).unknown == 1
        )


def test_authenticated_pagination_order_and_concurrent_write(tmp_path: Path) -> None:
    path = tmp_path / "spool.sqlite"
    records = [launch(i) for i in range(1, 6)]
    with SQLiteSpool(path) as spool, reader(path) as source:
        spool.append_batch(records)
        engine = Engine(AUTH, source)
        query = Query(page_size=2, order="desc")
        first = engine.execute(query, BASE)
        second = engine.execute(query, BASE, cursor=first.cursor)
        assert [item.evidence_id for item in first.observations] == [
            entry.event_id for entry in records[-1:-3:-1]
        ]
        assert [item.evidence_id for item in second.observations] == [
            entry.event_id for entry in records[-3:-5:-1]
        ]
        assert first.cursor and second.cursor
        with pytest.raises(QueryError, match="invalid_cursor"):
            engine.execute(Query(page_size=2), BASE, cursor=first.cursor)
        with pytest.raises(QueryError, match="invalid_cursor"):
            engine.execute(query, BASE, cursor="x" + first.cursor)
        spool.append(launch(9))
        with pytest.raises(QueryError, match="stale_cursor"):
            engine.execute(query, BASE, cursor=second.cursor)
        completed = engine.execute(query, BASE)
        assert completed.observations[0].observation_time > first.observations[0].observation_time


def test_retention_and_uncertain_time_are_explicit(tmp_path: Path) -> None:
    path = tmp_path / "spool.sqlite"
    with SQLiteSpool(path) as spool, reader(path) as source:
        receipt = spool.append(launch())
        spool.append(launch(3).model_copy(update={"time_basis": TimeBasis.COLLECTOR}))
        spool.register("retention")
        spool.acknowledge("retention", [receipt.sequence])
        assert spool.expire(BASE + timedelta(seconds=2)) == 1
        engine = Engine(AUTH, source)
        result = engine.execute(Query(since=BASE, until=BASE + timedelta(seconds=5)), BASE)
        assert result.completion is Completion.PARTIAL
        assert result.unknown == 1
        assert "possible_retention_gap" in result.limitations


def test_budgets_cancellation_and_timeout(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "s.sqlite"
    with SQLiteSpool(path) as spool, reader(path) as source:
        spool.append_batch((network(1, 443), network(2, 53), network(3, 123)))
        engine = Engine(AUTH, source, budget=Budget(max_groups=1, max_scanned=2))
        aggregation = engine.execute(Query(operation="aggregate", group_by="dst_port"), BASE)
        assert aggregation.groups == ((443, 1),)
        assert "aggregation_cardinality" in aggregation.limitations
        result = engine.execute(Query(), BASE)
        assert result.scanned == 2 and "scan_budget" in result.limitations
        stream = list(engine.pages(Query(page_size=1), BASE))
        assert sum(item.scanned for item in stream) == 2 and stream[-1].cursor is None
        cancel = Event()
        cancel.set()
        assert engine.execute(Query(), BASE, cancel=cancel).completion is Completion.CANCELLED
        clock = iter((100.0, 102.0, 102.0))
        monkeypatch.setattr("humohunt.hunting.engine.monotonic", lambda: next(clock))
        result = engine.execute(Query(), BASE)
        assert (
            result.completion is Completion.TRUNCATED and "execution_deadline" in result.limitations
        )


def test_fail_closed_mixed_tenant_and_missing_sources(tmp_path: Path) -> None:
    path = tmp_path / "s.sqlite"
    with SQLiteSpool(path) as spool, reader(path) as source:
        spool.append_batch((launch(), launch(2, tenant="other")))
        engine = Engine(AUTH, source)
        result = engine.execute(Query(), BASE)
        assert result.completion is Completion.UNKNOWN and not result.observations
        assert not result.scanned and "tenant_binding_violation" in result.limitations
        unavailable = engine.execute(finding_support("behavior", "behavior_" + "a" * 64), BASE)
        assert unavailable.completion is Completion.SOURCE_UNAVAILABLE
        assert not next(
            item for item in engine.capabilities() if item.source == "behavior"
        ).available


def test_graph_scope_cycle_and_join_gap(tmp_path: Path) -> None:
    spool_path, graph_path = tmp_path / "s.sqlite", tmp_path / "g.sqlite"
    first, second = launch(), launch(2)
    one = event(3, 10, {"SourceProcessGUID": GUID, "TargetProcessGUID": OTHER_GUID})
    two = event(4, 10, {"SourceProcessGUID": OTHER_GUID, "TargetProcessGUID": GUID})
    with SQLiteSpool(spool_path) as spool, Graph(graph_path, AUTH.tenant) as graph:
        spool.append(first)
        graph.ingest_batch(((first, AUTH), (second, AUTH), (one, AUTH), (two, AUTH)))
        view = GraphReader(graph_path, AUTH.tenant)
        try:
            with reader(spool_path) as source:
                engine = Engine(AUTH, source, graph=view)
                scope = EntitySelector(kind="process", identifier=GUID)
                result = engine.execute(Query(operation="entity", entity=scope), BASE)
                assert [item.evidence_id for item in result.observations] == [first.event_id]
                assert "graph_reference_unavailable_in_spool" in result.limitations
                assert result.completion is Completion.PARTIAL
                incomplete = Engine(replace(AUTH, boot=None), source, graph=view)
                assert (
                    incomplete.execute(Query(operation="entity", entity=scope), BASE).completion
                    is Completion.UNKNOWN
                )
                process = resolve(AUTH, "process", GUID)
                assert process is not None
                cyclic = engine.execute(
                    Query(
                        operation="graph",
                        root=entity_node(process).id,
                        relationship="accessed_process",
                        graph_depth=3,
                    ),
                    BASE,
                )
                assert len(cyclic.links) == 2
                assert {link.evidence_id for link in cyclic.links} == {one.event_id, two.event_id}
                assert cyclic.completion is Completion.PARTIAL
        finally:
            view.close()


def test_finding_support_uses_graph_reference(tmp_path: Path) -> None:
    graph_path = tmp_path / "g.sqlite"
    evidence = event(2, 1102, {}, channel="Security")
    found = next(
        item.finding
        for item in Detector(load_rules(DETECTIONS)).evaluate(evidence)
        if item.finding is not None
    )
    with Graph(graph_path, AUTH.tenant) as graph:
        graph.ingest(evidence, AUTH)
        graph.ingest_finding(found, AUTH)
        view = GraphReader(graph_path, AUTH.tenant)
        try:
            result = Engine(AUTH, graph=view).execute(
                finding_support("detection", found.finding_id), BASE
            )
            assert result.finding_ids == (found.finding_id,)
            assert result.links[0].evidence_id == evidence.event_id
            assert result.completion is Completion.PARTIAL
        finally:
            view.close()


def test_intelligence_snapshot_and_export_policy(tmp_path: Path) -> None:
    spool_path = tmp_path / "s.sqlite"
    src = Source(id="a", version="1", upstream="a", handling="shareable")
    with (
        SQLiteSpool(spool_path) as spool,
        reader(spool_path) as source,
        Store(tmp_path / "i.sqlite", AUTH.tenant, (src,)) as intel,
    ):
        record = event(3, 22, {"QueryName": "match.example"})
        spool.append(record)
        payload = {
            "id": "attribution",
            "kind": "domain",
            "value": "match.example",
            "modified": BASE.isoformat(),
            "valid_from": BASE.isoformat(),
        }
        intel.import_bytes(
            "a",
            json.dumps(
                {
                    "schema_version": 1,
                    "objects": [
                        dict(payload, handling="shareable"),
                        dict(payload, id="restricted"),
                    ],
                }
            ).encode(),
            "json",
            BASE,
        )
        engine = Engine(AUTH, source, intelligence=intel)
        snap = intel.snapshot(BASE + timedelta(days=1))
        result = engine.execute(
            intelligence_context(record.event_id), BASE, intelligence_snapshot=snap
        )
        assert [item.object_id for item in result.intelligence] == ["attribution"]
        report = serialize(result)
        assert "match.example" not in report and "restricted" not in report
        assert result.completion is Completion.PARTIAL


@pytest.mark.parametrize(
    "payload",
    [
        b'{"schema_version":1,"sql":"SELECT * FROM evidence"}',
        b'{"evidence_id":"a\' OR 1=1 --"}',
        b'{"where":{"op":"eq","field":"cmd_line","value":"secret"}}',
        b'{"where":{"op":"in","field":"code","values":[]}}',
        b'{"where":{"op":"eq","field":"code","value":true}}',
        b'{"schema_version":1,"schema_version":1}',
        b"[" * 300,
        b"x" * 20000,
    ],
)
def test_reject_untrusted_query_shapes(payload) -> None:
    with pytest.raises(QueryError):
        load_query(payload)


def test_planning_depth_and_optional_identity_guard() -> None:
    query = load_query(b'{"where":{"op":"not","args":[{"op":"eq","field":"code","value":1}]}}')
    with pytest.raises(QueryError, match="expression_budget"):
        Engine(AUTH, budget=Budget(max_depth=1)).explain(query)


def test_connection_slots_fail_without_worker_accumulation(tmp_path: Path) -> None:
    path = tmp_path / "s.sqlite"
    with SQLiteSpool(path), reader(path) as source:
        engine = Engine(AUTH, source, budget=Budget(max_concurrent=1))
        assert engine._slots.acquire(blocking=False)
        try:
            result = engine.execute(Query(), BASE)
            assert "concurrent_query_capacity" in result.limitations
        finally:
            engine._slots.release()
        assert engine.execute(Query(), BASE).completion is Completion.COMPLETE_FOR_DECLARED_SCOPE


def test_serialized_budget_omits_oversized_page(tmp_path: Path) -> None:
    path = tmp_path / "s.sqlite"
    with SQLiteSpool(path) as spool, reader(path) as source:
        spool.append_batch(tuple(launch(i) for i in range(12)))
        result = Engine(AUTH, source, budget=Budget(max_result_bytes=4096)).execute(Query(), BASE)
        assert result.completion is Completion.TRUNCATED
        assert result.observations == () and result.cursor is None
        assert "serialized_byte_budget" in result.limitations
        assert len(serialize(result)) <= 4096
