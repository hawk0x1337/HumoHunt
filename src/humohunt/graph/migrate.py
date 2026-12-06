"""Explicit, non-destructive conversion of a graph storage v1 snapshot to v2."""

import argparse
import os
import sqlite3
import sys
from collections.abc import Sequence
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from humohunt.graph.model import Edge, GraphError, Limits, Node, NodeKind, Relation
from humohunt.graph.store import (
    _ANALYTICAL,
    _APP_ID,
    _SCOPED,
    Graph,
    _edge_row,
    _lookup_key,
    _stamp,
)

_CHUNK = 128
_LEGACY = 1


def _validate_source(reader: sqlite3.Connection, tenant: str, limits: Limits) -> tuple[int, int]:
    if reader.execute("PRAGMA application_id").fetchone() != (_APP_ID,) or reader.execute(
        "PRAGMA user_version"
    ).fetchone() != (_LEGACY,):
        raise GraphError("unsupported_migration_source")
    if reader.execute("SELECT tenant,limits FROM configuration LIMIT 2").fetchall() != [
        (tenant, limits.model_dump_json()),
    ]:
        raise GraphError("graph_configuration_mismatch")
    if (
        reader.execute("PRAGMA quick_check(1)").fetchone() != ("ok",)
        or reader.execute("PRAGMA foreign_key_check").fetchone() is not None
    ):
        raise GraphError("migration_source_corruption")
    expected = (
        reader.execute("SELECT count(*) FROM node").fetchone()[0],
        reader.execute("SELECT count(*) FROM edge").fetchone()[0],
    )
    if reader.execute("SELECT nodes,edges FROM totals LIMIT 2").fetchall() != [expected]:
        raise GraphError("migration_source_corruption")
    if expected[0] > limits.nodes or expected[1] > limits.edges:
        raise GraphError("graph_capacity")
    invalid_time = reader.execute(
        "SELECT 1 FROM edge e JOIN node n ON n.id=e.evidence "
        "WHERE n.kind<>'evidence' OR json_extract(n.metadata,'$.event_time') IS NOT e.stamp LIMIT 1"
    ).fetchone()
    if invalid_time:
        raise GraphError("migration_source_corruption")
    return expected


def _copy(reader: sqlite3.Connection, graph: Graph, expected: tuple[int, int]) -> None:
    with graph._operation():
        target = graph._db
        target.execute("BEGIN IMMEDIATE")
        for row in reader.execute(
            "SELECT id,kind,reference,fingerprint,asset,boot,metadata,joins FROM node"
        ):
            identifier, kind, reference, fingerprint, asset, boot, metadata, joins = row
            if any(
                value is not None and (not isinstance(value, str) or not _lookup_key(value))
                for value in (identifier, fingerprint, asset, boot)
            ) or not isinstance(identifier, str):
                raise GraphError("migration_source_corruption")
            graph._insert_node(
                Node(identifier, NodeKind(kind), reference),
                fingerprint,
                asset,
                boot,
                metadata,
                joins=joins,
            )
        edge_rows = reader.execute(
            "SELECT source,target,relation,evidence,stamp,stage,inference FROM edge"
        )
        while chunk := edge_rows.fetchmany(_CHUNK):
            graph._insert_edges([_legacy_edge(row) for row in chunk])
        if target.execute("SELECT nodes,edges FROM totals").fetchone() != expected:
            raise GraphError("migration_count_mismatch")
        target.commit()
    graph.check_integrity()


def _legacy_edge(row: Sequence[object]) -> tuple[bytes, bytes, int, bytes, int, int, int]:
    source, target, relation, evidence, timestamp, stage, inference = row
    if not all(isinstance(value, str) for value in (source, target, evidence, timestamp)):
        raise GraphError("migration_source_corruption")
    if (
        not isinstance(relation, str)
        or not isinstance(stage, int)
        or inference not in (_SCOPED, _ANALYTICAL)
    ):
        raise GraphError("migration_source_corruption")
    instant = datetime.fromisoformat(str(timestamp))
    if (
        instant.utcoffset() is None
        or instant.astimezone(UTC).isoformat(timespec="microseconds") != timestamp
    ):
        raise GraphError("migration_source_corruption")
    return _edge_row(
        Edge(
            str(source),
            str(target),
            Relation(relation),
            str(evidence),
            1,
            str(inference),
            stage,
        ),
        _stamp(instant),
    )


def migrate(source: Path, destination: Path, tenant: str, limits: Limits) -> None:
    """Read a consistent v1 snapshot and publish a fresh v2 graph without overwriting."""
    if destination.exists():
        raise GraphError("migration_destination_exists")
    try:
        uri = source.resolve(strict=True).as_uri() + "?mode=ro"
        with (
            closing(sqlite3.connect(uri, uri=True, timeout=0.1)) as reader,
            TemporaryDirectory(prefix=".graph-migration-", dir=destination.parent) as directory,
        ):
            reader.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1024 * 1024)
            reader.execute("BEGIN")
            expected = _validate_source(reader, tenant, limits)
            staged = Path(directory) / "graph.sqlite"
            with Graph(staged, tenant, limits) as graph:
                _copy(reader, graph, expected)
            # Publish atomically without replacing an existing or racing destination.
            os.link(staged, destination)
    except FileExistsError:
        raise GraphError("migration_destination_exists") from None
    except sqlite3.Error:
        raise GraphError("migration_source_unavailable_or_corrupt") from None
    except (ValueError, TypeError, OverflowError):
        raise GraphError("migration_source_corruption") from None
    except OSError:
        raise GraphError("migration_filesystem_failure") from None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--limits-json", default=Limits().model_dump_json())
    args = parser.parse_args()
    try:
        limits = Limits.model_validate_json(args.limits_json)
        migrate(args.source, args.destination, args.tenant, limits)
    except (GraphError, ValueError) as exc:
        parser.exit(1, (str(exc) if isinstance(exc, GraphError) else "invalid_limits") + "\n")
    sys.stdout.write("Graph migrated. Source retained.\n")


if __name__ == "__main__":
    main()
