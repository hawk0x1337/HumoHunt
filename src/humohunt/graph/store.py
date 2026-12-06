"""Bounded SQLite adjacency storage and atomic graph ingestion."""

import json
import sqlite3
from collections import deque
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict
from datetime import UTC, datetime
from itertools import batched
from pathlib import Path
from threading import Lock
from time import monotonic
from typing import Literal, Self

from humohunt.context.entities import Authority, resolve
from humohunt.data.model import NormalizedEvent
from humohunt.graph.findings import AnalyticalFinding, FindingProjection, Support, analytical
from humohunt.graph.model import (
    Edge,
    GraphError,
    Limits,
    Node,
    NodeKind,
    Provenance,
    QueryLimits,
    Relation,
    Traversal,
    canonical,
    digest,
)
from humohunt.graph.project import Projection, entity_node, project, reference_node

_APP_ID = 0x48475246
_FORMAT_VERSION = 2
_DIGEST_LENGTH = 64
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_MIN_STAMP = -(2**63)
_MAX_STAMP = 2**63 - 1
# Disk encoding and external lexical tie order. Append only with a format review.
_RELATIONS = (
    Relation.ACCESSED_PROCESS,
    Relation.ASSOCIATED_WITH,
    Relation.CONNECTED_TO,
    Relation.CREATED_FILE,
    Relation.OBSERVED_ON,
    Relation.PARENT_OF,
    Relation.PART_OF_SEQUENCE,
    Relation.QUERIED_DOMAIN,
    Relation.SUPPORTS_FINDING,
)
_RELATION_CODE = {relation: index for index, relation in enumerate(_RELATIONS)}
_SCOPED, _ANALYTICAL = "scoped_derivation", "analytical_association"
_EDGE_INSERT = "INSERT INTO edge VALUES (?,?,?,?,?,?,?) ON CONFLICT DO NOTHING"
EdgeRow = tuple[bytes, bytes, int, bytes, int, int, int]
_MAX_BATCH = 128
_DEFAULT_LIMITS = Limits()
_DEFAULT_QUERY = QueryLimits()
_SCHEMA = """
CREATE TABLE configuration(tenant TEXT NOT NULL, limits TEXT NOT NULL);
CREATE TABLE totals(nodes INTEGER NOT NULL, edges INTEGER NOT NULL);
INSERT INTO totals VALUES (0, 0);
CREATE TABLE node(
    id BLOB PRIMARY KEY, kind TEXT NOT NULL, reference TEXT, fingerprint BLOB,
    asset BLOB, boot BLOB, metadata TEXT, joins TEXT, degree INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE edge(
    source BLOB NOT NULL REFERENCES node(id), target BLOB NOT NULL REFERENCES node(id),
    relation INTEGER NOT NULL, evidence BLOB NOT NULL REFERENCES node(id),
    stamp INTEGER NOT NULL, stage INTEGER NOT NULL, inference INTEGER NOT NULL,
    PRIMARY KEY(source,stamp,target,relation,evidence,stage)
) WITHOUT ROWID;
CREATE INDEX reverse_edge ON edge(target,stamp,source,relation,evidence,stage);
CREATE INDEX evidence_edge ON edge(evidence,relation);
CREATE TRIGGER add_node AFTER INSERT ON node BEGIN
    UPDATE totals SET nodes=nodes+1;
END;
CREATE TRIGGER remove_node AFTER DELETE ON node BEGIN
    UPDATE totals SET nodes=nodes-1;
END;
CREATE TRIGGER add_edge AFTER INSERT ON edge BEGIN
    UPDATE totals SET edges=edges+1;
    UPDATE node SET degree=degree+1 WHERE id IN(NEW.source,NEW.target);
END;
CREATE TRIGGER remove_edge AFTER DELETE ON edge BEGIN
    UPDATE totals SET edges=edges-1;
    UPDATE node SET degree=degree-1 WHERE id IN(OLD.source,OLD.target);
END;
"""


class Graph:
    """One externally authorized tenant per database. No cross-tenant query interface."""

    def __init__(self, path: Path, tenant: str, limits: Limits = _DEFAULT_LIMITS) -> None:

        if resolve(Authority(tenant), "tenant") is None:
            raise GraphError("invalid_tenant_scope")
        self._tenant = tenant
        self._limits = limits
        self._lock = Lock()
        # A new file receives private POSIX permissions. On Windows use a private parent DACL.
        try:
            path.touch(mode=0o600, exist_ok=False)
        except FileExistsError:
            pass
        except OSError:
            raise GraphError("storage_open_failed") from None
        try:
            self._db = sqlite3.connect(
                path, timeout=0.1, isolation_level=None, check_same_thread=False
            )
        except sqlite3.Error:
            raise GraphError("storage_open_failed") from None
        try:
            self._initialize()
        except BaseException:
            self._db.close()
            raise

    def _initialize(self) -> None:
        db = self._db
        with self._operation():
            db.execute("PRAGMA foreign_keys=ON")
            if db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                raise GraphError("journal_mode_unavailable")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA cache_size=-2048")
            db.execute("PRAGMA temp_store=MEMORY")
            db.execute("BEGIN IMMEDIATE")
            app = db.execute("PRAGMA application_id").fetchone()[0]
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if (
                app == 0
                and version == 0
                and not db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone()
            ):
                statement = ""
                for line in _SCHEMA.splitlines(keepends=True):
                    statement += line
                    if sqlite3.complete_statement(statement):
                        db.execute(statement)
                        statement = ""
                db.execute(
                    "INSERT INTO configuration VALUES (?,?)",
                    (self._tenant, self._limits.model_dump_json()),
                )
                db.execute(f"PRAGMA application_id={_APP_ID}")
                db.execute(f"PRAGMA user_version={_FORMAT_VERSION}")
            elif app == _APP_ID and version == 1:
                raise GraphError("graph_migration_required")
            elif app != _APP_ID or version != _FORMAT_VERSION:
                raise GraphError("unsupported_graph_format")
            if db.execute("SELECT tenant,limits FROM configuration").fetchone() != (
                self._tenant,
                self._limits.model_dump_json(),
            ):
                raise GraphError("graph_configuration_mismatch")
            pages = db.execute(f"PRAGMA max_page_count={self._limits.database_pages}").fetchone()[0]
            if pages > self._limits.database_pages:
                raise GraphError("database_capacity")
            db.commit()

    @contextmanager
    def _operation(self) -> Iterator[None]:
        if not self._lock.acquire(blocking=False):
            raise GraphError("graph_busy")
        try:
            yield
        except sqlite3.Error as exc:
            code = getattr(exc, "sqlite_errorcode", 0) & 255
            reason = {
                sqlite3.SQLITE_BUSY: "graph_busy",
                sqlite3.SQLITE_LOCKED: "graph_busy",
                sqlite3.SQLITE_FULL: "database_capacity",
                sqlite3.SQLITE_CORRUPT: "storage_corruption",
                sqlite3.SQLITE_NOTADB: "storage_corruption",
            }.get(code, "storage_failure")
            raise GraphError(reason) from None
        finally:
            try:
                if self._db.in_transaction:
                    self._db.rollback()
            finally:
                self._lock.release()

    def _insert_node(
        self,
        node: Node,
        fingerprint: str | None = None,
        asset: str | None = None,
        boot: str | None = None,
        metadata: str | None = None,
        *,
        joins: str | None = None,
    ) -> bool:
        db = self._db
        cursor = db.execute(
            "INSERT INTO node(id,kind,reference,fingerprint,asset,boot,metadata,joins) "
            "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING",
            (
                bytes.fromhex(node.id),
                node.kind,
                node.reference,
                _digest_key(fingerprint),
                _digest_key(asset),
                _digest_key(boot),
                metadata,
                joins,
            ),
        )
        if cursor.rowcount:
            return True
        row = db.execute(
            "SELECT kind,reference,fingerprint FROM node WHERE id=?", (bytes.fromhex(node.id),)
        ).fetchone()
        if row != (node.kind, node.reference, _digest_key(fingerprint)):
            raise GraphError("conflicting_identifier")
        return False

    def _insert_edges(self, rows: Sequence[EdgeRow]) -> None:
        if not rows:
            return
        db = self._db
        db.executemany(_EDGE_INSERT, rows)
        endpoints = {key for row in rows for key in row[:2]}
        for chunk in batched(endpoints, _MAX_BATCH):
            placeholders = ",".join("?" for _ in chunk)
            exceeded = db.execute(
                f"SELECT 1 FROM node WHERE id IN ({placeholders}) AND degree>? LIMIT 1",  # noqa: S608 - placeholders only
                (*chunk, self._limits.degree),
            ).fetchone()
            if exceeded:
                raise GraphError("degree_capacity")

    def _edge(self, edge: Edge, stamp: str) -> None:
        self._insert_edges((_edge_row(edge, _stamp(datetime.fromisoformat(stamp))),))

    def _check_totals(self) -> None:
        nodes, edges = self._db.execute("SELECT nodes,edges FROM totals").fetchone()
        if nodes > self._limits.nodes or edges > self._limits.edges:
            raise GraphError("graph_capacity")

    def _apply(
        self,
        projection: Projection,
        authority: Authority,
        *,
        entities_seen: set[Node] | None = None,
        pending: list[EdgeRow] | None = None,
    ) -> bool:
        evidence, *entities = projection.nodes
        boot = digest([authority.asset, authority.boot]) if authority.boot else None
        if not self._insert_node(
            evidence,
            projection.content_digest,
            projection.asset,
            boot,
            canonical(asdict(projection.provenance)),
            joins=canonical(projection.joins),
        ):
            return False
        for node in entities:
            if entities_seen is None or node not in entities_seen:
                self._insert_node(node)
                if entities_seen is not None:
                    entities_seen.add(node)
        stamp = _stamp(datetime.fromisoformat(projection.provenance.event_time))
        rows = [_edge_row(edge, stamp) for edge in projection.edges]
        if pending is None:
            self._insert_edges(rows)
        else:
            pending.extend(rows)
        return True

    def ingest(self, event: NormalizedEvent, authority: Authority) -> bool:
        return self.ingest_batch(((event, authority),))[0]

    def ingest_batch(
        self, entries: Sequence[tuple[NormalizedEvent, Authority]]
    ) -> tuple[bool, ...]:
        if not 1 <= len(entries) <= _MAX_BATCH:
            raise GraphError("batch_capacity")
        try:
            with self._operation():
                self._db.execute("BEGIN IMMEDIATE")
                results = []
                entities_seen: set[Node] = set()
                pending: list[EdgeRow] = []
                for event, authority in entries:
                    if authority.tenant != self._tenant:
                        raise GraphError("tenant_mismatch")
                    results.append(
                        self._apply(
                            project(event, authority),
                            authority,
                            entities_seen=entities_seen,
                            pending=pending,
                        )
                    )
                self._insert_edges(pending)
                self._check_totals()
                self._db.commit()
                return tuple(results)
        except (ValueError, OverflowError, RecursionError):
            raise GraphError("invalid_graph_evidence") from None

    def diagnostics(self) -> dict[str, int]:
        with self._operation():
            nodes, edges = self._db.execute("SELECT nodes,edges FROM totals").fetchone()
            pages = self._db.execute("PRAGMA page_count").fetchone()[0]
            size = self._db.execute("PRAGMA page_size").fetchone()[0]
            return {
                "nodes": nodes,
                "edges": edges,
                "database_bytes": pages * size,
                "page_limit": self._limits.database_pages,
            }

    def check_integrity(self) -> None:
        with self._operation():
            db = self._db
            if (
                db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",)
                or db.execute("PRAGMA foreign_key_check").fetchone() is not None
            ):
                raise GraphError("storage_corruption")

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def ingest_finding(self, finding: AnalyticalFinding, authority: Authority) -> bool:
        asset = resolve(authority, "asset")
        if asset is None or authority.asset is None or authority.tenant != self._tenant:
            raise GraphError("unqualified_scope")
        try:
            record = analytical(finding, self._tenant, authority.asset, authority.boot)
        except (TypeError, ValueError, OverflowError, RecursionError):
            raise GraphError("invalid_analytical_reference") from None
        asset_id = entity_node(asset).id
        boot = digest([authority.asset, authority.boot]) if authority.boot else None
        with self._operation():
            db = self._db
            db.execute("BEGIN IMMEDIATE")
            if not self._insert_node(record.node, record.fingerprint, asset_id, boot):
                db.commit()
                return False
            for support in record.support:
                self._attach(record, support, asset_id, boot)
            self._check_totals()
            db.commit()
            return True

    def _attach(
        self,
        record: FindingProjection,
        support: Support,
        asset: str,
        boot: str | None,
    ) -> None:
        evidence = reference_node(self._tenant, NodeKind.EVIDENCE, support.reference)
        row = self._db.execute(
            "SELECT asset,boot,metadata,joins FROM node WHERE id=?", (bytes.fromhex(evidence.id),)
        ).fetchone()
        if row is None:
            raise GraphError("dependency_missing")
        if row[0] != _digest_key(asset) or (
            record.requires_boot and (boot is None or row[1] != _digest_key(boot))
        ):
            raise GraphError("invalid_analytical_scope")
        if record.join is not None and json.loads(row[3]).get(record.join[0]) != record.join[1]:
            raise GraphError("invalid_analytical_scope")
        provenance = self._decode_provenance(row[2])
        if (
            (support.timestamp is not None and support.timestamp != provenance.event_time)
            or (
                support.time_basis is not None
                and (support.time_basis != provenance.time_quality or provenance.clock_uncertain)
            )
            or (
                support.window is not None
                and not (
                    support.window[0]
                    <= datetime.fromisoformat(provenance.event_time).timestamp()
                    < support.window[1]
                )
            )
        ):
            raise GraphError("invalid_analytical_time")
        relation = (
            Relation.PART_OF_SEQUENCE
            if record.node.kind is NodeKind.CORRELATION
            else Relation.SUPPORTS_FINDING
        )
        self._edge(
            Edge(
                evidence.id,
                record.node.id,
                relation,
                evidence.id,
                inference="analytical_association",
                stage=support.stage,
            ),
            provenance.event_time,
        )
        for ref in support.analytical_ids:
            kind = NodeKind.DETECTION if ref.startswith("finding_") else NodeKind.BEHAVIOR
            source = reference_node(self._tenant, kind, ref)
            if not self._db.execute(
                "SELECT 1 FROM edge WHERE source=? AND target=? AND relation=? AND evidence=?",
                (
                    bytes.fromhex(evidence.id),
                    bytes.fromhex(source.id),
                    _RELATION_CODE[Relation.SUPPORTS_FINDING],
                    bytes.fromhex(evidence.id),
                ),
            ).fetchone():
                raise GraphError("analytical_dependency_missing")
            self._edge(
                Edge(
                    source.id,
                    record.node.id,
                    Relation.PART_OF_SEQUENCE,
                    evidence.id,
                    inference="analytical_association",
                    stage=support.stage,
                ),
                provenance.event_time,
            )

    @staticmethod
    def _decode_provenance(value: str) -> Provenance:
        try:
            data = json.loads(value)
            data["limitations"] = tuple(data["limitations"])
            return Provenance(**data)
        except (ValueError, TypeError, KeyError):
            raise GraphError("provenance_corruption") from None

    def provenance(self, node_id: str) -> Provenance | None:
        with self._operation():
            row = self._db.execute(
                "SELECT metadata FROM node WHERE id=? AND kind=?",
                (_lookup_key(node_id), NodeKind.EVIDENCE),
            ).fetchone()
            return self._decode_provenance(row[0]) if row is not None else None

    def _lookup(self, node_id: str) -> Node | None:
        row = self._db.execute(
            "SELECT kind,reference FROM node WHERE id=?", (_lookup_key(node_id),)
        ).fetchone()
        return Node(node_id, NodeKind(row[0]), row[1]) if row is not None else None

    def lookup(self, node_id: str) -> Node | None:
        with self._operation():
            return self._lookup(node_id)

    def expire(self, node_id: str) -> bool:
        """Remove an explicit observation and its owned edges. Protect retained findings."""
        with self._operation():
            db = self._db
            db.execute("BEGIN IMMEDIATE")
            node = self._lookup(node_id)
            if node is None:
                return False
            key = bytes.fromhex(node.id)
            if node.kind is NodeKind.EVIDENCE:
                if db.execute(
                    "SELECT 1 FROM edge WHERE evidence=? AND relation IN (?,?) LIMIT 1",
                    (
                        key,
                        _RELATION_CODE[Relation.SUPPORTS_FINDING],
                        _RELATION_CODE[Relation.PART_OF_SEQUENCE],
                    ),
                ).fetchone():
                    raise GraphError("retained_finding_dependency")
                adjacent = db.execute(
                    "SELECT source,target FROM edge WHERE evidence=? LIMIT 32", (key,)
                ).fetchall()
                db.execute("DELETE FROM edge WHERE evidence=?", (key,))
                for source, target in adjacent:
                    for related in (source, target):
                        if related != key:
                            db.execute("DELETE FROM node WHERE id=? AND degree=0", (related,))
            elif node.kind in (
                NodeKind.DETECTION,
                NodeKind.BEHAVIOR,
                NodeKind.BASELINE,
                NodeKind.CORRELATION,
            ):
                if db.execute("SELECT 1 FROM edge WHERE source=? LIMIT 1", (key,)).fetchone():
                    raise GraphError("retained_finding_dependency")
                db.execute("DELETE FROM edge WHERE target=?", (key,))
            else:
                raise GraphError("unsupported_expiration")
            db.execute("DELETE FROM node WHERE id=?", (key,))
            db.commit()
            return True

    def traverse(
        self,
        start: str,
        *,
        direction: Literal["in", "out", "both"] = "both",
        limits: QueryLimits = _DEFAULT_QUERY,
        target: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        relation: Relation | None = None,
    ) -> Traversal:
        if direction not in ("in", "out", "both"):
            raise GraphError("invalid_direction")
        lower, upper = _bound(since, _MIN_STAMP), _bound(until, _MAX_STAMP)
        if lower >= upper:
            raise GraphError("invalid_time_bounds")
        with self._operation():
            db = self._db
            deadline = monotonic() + limits.milliseconds / 1000
            db.execute("BEGIN")
            db.set_progress_handler(lambda: int(monotonic() >= deadline), 100)
            try:
                return self._walk(
                    start, direction, limits, target, lower, upper, relation, deadline
                )
            except sqlite3.OperationalError as exc:
                if getattr(exc, "sqlite_errorcode", 0) != sqlite3.SQLITE_INTERRUPT:
                    raise
                return Traversal((), (), True, "query_deadline")
            finally:
                db.set_progress_handler(None, 0)

    def _walk(  # noqa: PLR0912, PLR0917, PLR0915 - bounded BFS with explicit stop reasons
        self,
        start: str,
        direction: str,
        limits: QueryLimits,
        target: str | None,
        lower: int,
        upper: int,
        relation: Relation | None,
        deadline: float,
    ) -> Traversal:
        root = self._lookup(start)
        if root is None:
            return Traversal((), (), True, "root_unavailable")
        nodes = {start: root}
        edges: dict[Edge, None] = {}
        parents: dict[str, str] = {}
        queue = deque([(start, 0)])
        traversed = 0
        reason = None
        path: tuple[str, ...] = ()
        depth_limited = False
        while queue and reason is None:
            current, depth = queue.popleft()
            if current == target:
                chain = [current]
                while chain[-1] != start:
                    chain.append(parents[chain[-1]])
                path = tuple(reversed(chain))
                break
            if monotonic() >= deadline:
                reason = "query_deadline"
                break
            for side, column, other in (("out", "source", "target"), ("in", "target", "source")):
                if direction not in (side, "both"):
                    continue
                # Scan only a bounded slice of an adjacency index, including filtered rows.
                rows = self._db.execute(
                    f"SELECT source,target,relation,evidence,stage,inference FROM edge "  # noqa: S608 - fixed internal column pairs
                    f"WHERE {column}=? AND stamp>=? AND stamp<? "
                    f"ORDER BY stamp,{other},relation,evidence,stage LIMIT ?",
                    (bytes.fromhex(current), lower, upper, limits.edges - traversed + 1),
                )
                for source, dest, relation_value, evidence, stage, inference in rows:
                    if monotonic() >= deadline:
                        reason = "query_deadline"
                        break
                    if traversed == limits.edges:
                        reason = "edge_limit"
                        break
                    traversed += 1
                    if relation is not None and relation_value != _RELATION_CODE[relation]:
                        continue
                    edge = Edge(
                        source.hex(),
                        dest.hex(),
                        _RELATIONS[relation_value],
                        evidence.hex(),
                        1,
                        _ANALYTICAL if inference else _SCOPED,
                        stage,
                    )
                    neighbor = edge.target if side == "out" else edge.source
                    if depth == limits.depth:
                        depth_limited |= edge not in edges
                        continue
                    if edge not in edges and len(edges) == limits.results:
                        reason = "result_limit"
                        break
                    if neighbor not in nodes:
                        if len(nodes) == limits.nodes:
                            reason = "node_limit"
                            break
                        node = self._lookup(neighbor)
                        if node is None:
                            raise GraphError("storage_corruption")
                        nodes[neighbor] = node
                        parents[neighbor] = current
                        queue.append((neighbor, depth + 1))
                    edges[edge] = None
                if reason is not None:
                    break
        if reason is None and depth_limited and not path:
            reason = "depth_limit"
        return Traversal(tuple(nodes.values()), tuple(edges), reason is not None, reason, path)


def _digest_key(value: str | None) -> bytes | None:
    return bytes.fromhex(value) if value is not None else None


def _lookup_key(value: str) -> bytes:
    if len(value) == _DIGEST_LENGTH:
        try:
            key = bytes.fromhex(value)
            if key.hex() == value:
                return key
        except ValueError:
            pass
    return b""


def _stamp(value: datetime) -> int:
    offset = value - _EPOCH
    return (offset.days * 86400 + offset.seconds) * 1_000_000 + offset.microseconds


def _edge_row(edge: Edge, stamp: int) -> EdgeRow:
    return (
        bytes.fromhex(edge.source),
        bytes.fromhex(edge.target),
        _RELATION_CODE[edge.relation],
        bytes.fromhex(edge.evidence_id),
        stamp,
        edge.stage,
        int(edge.inference == _ANALYTICAL),
    )


def _bound(value: datetime | None, fallback: int) -> int:
    if value is None:
        return fallback
    if value.utcoffset() is None:
        raise GraphError("invalid_time_bounds")
    return _stamp(value)
