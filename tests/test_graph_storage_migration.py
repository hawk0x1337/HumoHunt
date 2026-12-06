import sqlite3
from contextlib import closing
from dataclasses import asdict
from pathlib import Path

import pytest

from humohunt.graph.migrate import migrate
from humohunt.graph.model import GraphError, Limits, NodeKind, QueryLimits, canonical, digest
from humohunt.graph.project import project, reference_node
from humohunt.graph.store import Graph
from test_correlation_engine import AUTH, GUID, OTHER_GUID, launch

_SCHEMA = Path(__file__).parent / "fixtures" / "graph_v1.sql"


def legacy(path: Path, limits: Limits) -> tuple[str, ...]:
    records = (launch(1, GUID), launch(1, OTHER_GUID), launch(2, GUID))
    with closing(sqlite3.connect(path)) as writer:
        writer.execute("PRAGMA foreign_keys=ON")
        writer.executescript(_SCHEMA.read_text(encoding="utf-8"))
        writer.execute("PRAGMA application_id=1212633670")
        writer.execute("PRAGMA user_version=1")
        writer.execute(
            "INSERT INTO configuration VALUES (?,?)", (AUTH.tenant, limits.model_dump_json())
        )
        for record in records:
            projection = project(record, AUTH)
            evidence, *entities = projection.nodes
            writer.execute(
                "INSERT INTO node(id,kind,reference,fingerprint,asset,boot,metadata,joins) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (
                    evidence.id,
                    evidence.kind,
                    evidence.reference,
                    projection.content_digest,
                    projection.asset,
                    digest([AUTH.asset, AUTH.boot]),
                    canonical(asdict(projection.provenance)),
                    canonical(projection.joins),
                ),
            )
            writer.executemany(
                "INSERT OR IGNORE INTO node(id,kind,reference) VALUES (?,?,?)",
                [(item.id, item.kind, item.reference) for item in entities],
            )
            writer.executemany(
                "INSERT INTO edge VALUES (?,?,?,?,?,?,?)",
                [
                    (
                        edge.source,
                        edge.target,
                        edge.relation,
                        edge.evidence_id,
                        projection.provenance.event_time,
                        edge.stage,
                        edge.inference,
                    )
                    for edge in projection.edges
                ],
            )
        writer.commit()
    return tuple(
        reference_node(AUTH.tenant, NodeKind.EVIDENCE, item.event_id).id for item in records
    )


def test_v1_conversion_matches_reconstruction_and_preserves_source(tmp_path: Path) -> None:
    old, new, rebuilt = (
        tmp_path / filename for filename in ("old.sqlite", "new.sqlite", "rebuilt.sqlite")
    )
    ids = legacy(old, Limits())
    original = old.read_bytes()
    with pytest.raises(GraphError, match="graph_migration_required"):
        Graph(old, AUTH.tenant)
    migrate(old, new, AUTH.tenant, Limits())
    assert old.read_bytes() == original
    with Graph(new, AUTH.tenant) as graph, Graph(rebuilt, AUTH.tenant) as replay:
        replay.ingest_batch(
            ((launch(1, GUID), AUTH), (launch(1, OTHER_GUID), AUTH), (launch(2, GUID), AUTH))
        )
        for key in ids:
            assert graph.lookup(key) == replay.lookup(key)
            assert graph.provenance(key) == replay.provenance(key)
            limits = QueryLimits(depth=3, edges=50, results=50)
            assert graph.traverse(key, limits=limits) == replay.traverse(key, limits=limits)
        assert not graph.ingest(launch(1, GUID), AUTH)
        with pytest.raises(GraphError, match="conflicting_identifier"):
            graph.ingest(launch(1, GUID).model_copy(update={"host": "different"}), AUTH)
        assert graph.expire(ids[0])
        graph.check_integrity()
    with pytest.raises(GraphError, match="migration_destination_exists"):
        migrate(old, new, AUTH.tenant, Limits())


def test_migration_rejects_inconsistent_provenance_without_publishing(tmp_path: Path) -> None:
    old, new = tmp_path / "old.sqlite", tmp_path / "new.sqlite"
    legacy(old, Limits())
    with closing(sqlite3.connect(old)) as writer:
        writer.execute("UPDATE edge SET stamp='invalid'")
        writer.commit()
    original = old.read_bytes()
    with pytest.raises(GraphError, match="migration_source_corruption"):
        migrate(old, new, AUTH.tenant, Limits())
    assert old.read_bytes() == original
    assert not new.exists()


def test_migration_rolls_back_staged_capacity_failure(tmp_path: Path) -> None:
    old, new = tmp_path / "old.sqlite", tmp_path / "new.sqlite"
    limits = Limits(degree=1)
    legacy(old, limits)
    original = old.read_bytes()
    with pytest.raises(GraphError, match="degree_capacity"):
        migrate(old, new, AUTH.tenant, limits)
    assert old.read_bytes() == original
    assert not new.exists()
