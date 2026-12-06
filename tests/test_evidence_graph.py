import os
import subprocess
import sys
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest

from humohunt.behavior.engine import Analyzer, Scope
from humohunt.behavior.features import FeatureKind
from humohunt.context.contract import Assessment, AssessmentKind, Lifecycle
from humohunt.context.entities import resolve
from humohunt.correlation.context import Analytics
from humohunt.correlation.engine import Correlator
from humohunt.correlation.rules import load_rules
from humohunt.detection.engine import Detector
from humohunt.detection.rules import load_rules as detection_rules
from humohunt.graph.findings import BaselineObservation
from humohunt.graph.model import GraphError, Limits, NodeKind, QueryLimits, Relation
from humohunt.graph.project import entity_node, reference_node
from humohunt.graph.store import Graph
from humohunt.privacy import PrivacyMode
from test_correlation_engine import (
    AUTH,
    BASE,
    DETECTIONS,
    GUID,
    OTHER_GUID,
    RULES,
    event,
    launch,
    network,
    replay,
)


def ev_id(reference: str) -> str:
    return reference_node(AUTH.tenant, NodeKind.EVIDENCE, reference).id


def test_boot_scope_restart_and_idempotency(tmp_path: Path) -> None:
    path = tmp_path / "graph.sqlite"
    original, later = launch(), launch(10)
    with Graph(path, AUTH.tenant) as graph:
        assert graph.ingest(original, AUTH)
        assert not graph.ingest(original, AUTH)
        with pytest.raises(GraphError, match="conflicting_identifier"):
            graph.ingest(original.model_copy(update={"event_code": 5}), AUTH)
        assert graph.ingest(later, replace(AUTH, boot="next"))
        first = graph.traverse(
            ev_id(original.event_id), direction="out", limits=QueryLimits(depth=1)
        )
        second = graph.traverse(ev_id(later.event_id), direction="out", limits=QueryLimits(depth=1))
        assert {node.id for node in first.nodes if node.kind is NodeKind.PROCESS}.isdisjoint(
            {node.id for node in second.nodes if node.kind is NodeKind.PROCESS}
        )
        assert any(node.kind is NodeKind.PROCESS for node in first.nodes)
    with Graph(path, AUTH.tenant) as graph:
        assert (
            graph.traverse(ev_id(original.event_id), direction="out", limits=QueryLimits(depth=1))
            == first
        )
        graph.check_integrity()
    with pytest.raises(GraphError, match="graph_configuration_mismatch"):
        Graph(path, "other")


def test_dependencies_and_retention(tmp_path: Path) -> None:
    first, second = launch(), network()
    (finding,) = replay(
        Correlator(load_rules(RULES)),
        [
            (first, AUTH, Analytics()),
            (second, AUTH, Analytics()),
        ],
    )
    with Graph(tmp_path / "graph.sqlite", AUTH.tenant) as graph:
        with pytest.raises(GraphError, match="dependency_missing"):
            graph.ingest_finding(finding, AUTH)
        assert graph.diagnostics()["nodes"] == 0
        assert graph.ingest_batch(((first, AUTH), (second, AUTH))) == (True, True)
        with pytest.raises(GraphError, match="invalid_analytical_scope"):
            graph.ingest_finding(replace(finding, entity_scope="wrong"), AUTH)
        assert graph.ingest_finding(finding, AUTH)
        assert not graph.ingest_finding(finding, AUTH)
        fid = reference_node(AUTH.tenant, NodeKind.CORRELATION, finding.finding_id).id
        result = graph.traverse(fid, direction="in", limits=QueryLimits(depth=1))
        assert {edge.relation for edge in result.edges} == {Relation.PART_OF_SEQUENCE}
        assert {graph.provenance(edge.evidence_id).evidence_id for edge in result.edges} == {
            first.event_id,
            second.event_id,
        }
        with pytest.raises(GraphError, match="retained_finding_dependency"):
            graph.expire(ev_id(first.event_id))
        assert graph.expire(fid)
        assert graph.expire(ev_id(first.event_id))
        assert graph.provenance(ev_id(first.event_id)) is None
        graph.check_integrity()


def test_detection_and_private_payload(tmp_path: Path) -> None:
    telemetry = event(
        2,
        1,
        {
            "ProcessId": 33,
            "ProcessGuid": GUID,
            "Image": "powershell.exe",
            "CommandLine": "powershell -EncodedCommand SYNTHETIC_PRIVATE_MARKER",
        },
        mode=PrivacyMode.STRICT,
    )
    path = tmp_path / "graph.sqlite"
    with Graph(path, AUTH.tenant) as graph:
        graph.ingest(telemetry, AUTH)
        findings = [
            item.finding
            for item in Detector(detection_rules(DETECTIONS)).evaluate(telemetry)
            if item.finding is not None
        ]
        for item in findings:
            graph.ingest_finding(item, AUTH)
        assert graph.provenance(ev_id(telemetry.event_id)) is not None
    assert b"SYNTHETIC_PRIVATE_MARKER" not in path.read_bytes()


def test_detection_reference_scope(tmp_path: Path) -> None:
    telemetry = event(2, 1102, {}, channel="Security")
    findings = [
        item.finding
        for item in Detector(detection_rules(DETECTIONS)).evaluate(telemetry)
        if item.finding is not None
    ]
    assert findings
    with Graph(tmp_path / "graph.sqlite", AUTH.tenant) as graph:
        graph.ingest(telemetry, AUTH)
        for item in findings:
            assert graph.ingest_finding(item, AUTH)
            with pytest.raises(GraphError, match="invalid_analytical_scope"):
                graph.ingest_finding(replace(item, tenant_id="other"), AUTH)


def test_cycle_path_filter_and_budget(tmp_path: Path) -> None:
    def access(second: int, source: str, target: str):
        return event(second, 10, {"SourceProcessGUID": source, "TargetProcessGUID": target})

    with Graph(tmp_path / "graph.sqlite", AUTH.tenant) as graph:
        graph.ingest_batch(
            ((access(2, GUID, OTHER_GUID), AUTH), (access(3, OTHER_GUID, GUID), AUTH))
        )
        left, right = resolve(AUTH, "process", GUID), resolve(AUTH, "process", OTHER_GUID)
        assert left is not None and right is not None
        left_id, right_id = entity_node(left).id, entity_node(right).id
        output = graph.traverse(left_id, direction="out", relation=Relation.ACCESSED_PROCESS)
        assert len(output.edges) == 2
        path = graph.traverse(
            left_id, direction="out", relation=Relation.ACCESSED_PROCESS, target=right_id
        )
        assert path.path == (left_id, right_id)
        assert graph.traverse(left_id, direction="out", limits=QueryLimits(edges=1)).incomplete
        assert not graph.traverse(left_id, since=BASE + timedelta(seconds=4)).edges


@pytest.mark.parametrize(
    "limits,reason",
    [
        (Limits(nodes=4), "graph_capacity"),
        (Limits(degree=1), "degree_capacity"),
    ],
)
def test_atomic_resource_rejection(tmp_path: Path, limits: Limits, reason: str) -> None:
    with Graph(tmp_path / "graph.sqlite", AUTH.tenant, limits) as graph:
        with pytest.raises(GraphError, match=reason):
            graph.ingest_batch(((launch(), AUTH), (launch(2), AUTH)))
        assert graph.diagnostics()["nodes"] == 0
        assert graph.diagnostics()["edges"] == 0


def test_privacy_and_unresolved_identity_are_visible(tmp_path: Path) -> None:
    telemetry = event(2, 1, {"ProcessId": 44, "Image": "sample.exe"})
    with Graph(tmp_path / "graph.sqlite", AUTH.tenant) as graph:
        graph.ingest(telemetry, AUTH)
        node_id = ev_id(telemetry.event_id)
        provenance = graph.provenance(node_id)
        assert provenance is not None and "identity_unresolved" in provenance.limitations
        assert all(node.kind is not NodeKind.PROCESS for node in graph.traverse(node_id).nodes)
        with pytest.raises(GraphError, match="tenant_mismatch"):
            graph.ingest(launch(tenant="other"), replace(AUTH, tenant="other"))


@pytest.mark.parametrize("commit", [False, True])
def test_abrupt_exit_preserves_transaction_boundary(tmp_path: Path, commit: bool) -> None:
    path = tmp_path / "graph.sqlite"
    telemetry = launch()
    payload = tmp_path / "event.json"
    payload.write_text(telemetry.model_dump_json(), encoding="utf-8")
    program = """
import os
import sys
from pathlib import Path
from humohunt.behavior.engine import Analyzer, Scope
from humohunt.behavior.features import FeatureKind
from humohunt.context.contract import Assessment, AssessmentKind, Lifecycle
from humohunt.context.entities import Authority
from humohunt.data.model import NormalizedEvent
from humohunt.graph.project import project
from humohunt.graph.store import Graph
graph = Graph(Path(sys.argv[1]), "tenant")
event = NormalizedEvent.model_validate_json(Path(sys.argv[2]).read_bytes())
authority = Authority("tenant", "asset", "boot", "realm")
if sys.argv[3] == "True":
    graph.ingest(event, authority)
else:
    graph._db.execute("BEGIN IMMEDIATE")
    graph._apply(project(event, authority), authority)
os._exit(17)
"""
    completed = subprocess.run(  # noqa: S603 - fixed subprocess crash fixture
        [sys.executable, "-c", program, str(path), str(payload), str(commit)],
        check=False,
        env=os.environ.copy(),
        timeout=15,
    )
    assert completed.returncode == 17
    with Graph(path, AUTH.tenant) as graph:
        graph.check_integrity()
        assert (graph.provenance(ev_id(telemetry.event_id)) is not None) is commit


def test_page_quota_rollback_preserves_committed_evidence(tmp_path: Path) -> None:
    limits = Limits(database_pages=32)
    path = tmp_path / "graph.sqlite"
    with Graph(path, AUTH.tenant, limits) as graph:
        saved = launch()
        assert graph.ingest(saved, AUTH)
        initial = graph.diagnostics()
        batch = tuple((launch(second), AUTH) for second in range(2, 130))
        with pytest.raises(GraphError, match="database_capacity"):
            graph.ingest_batch(batch)
        assert graph.diagnostics() == initial
        graph.check_integrity()
    with Graph(path, AUTH.tenant, limits) as graph:
        assert graph.provenance(ev_id(saved.event_id)) is not None
        assert graph.expire(ev_id(saved.event_id))
        assert graph.ingest(launch(130), AUTH)


@pytest.mark.parametrize(
    "mode, relation",
    [
        (PrivacyMode.STANDARD, Relation.QUERIED_DOMAIN),
        (PrivacyMode.STRICT, None),
    ],
)
def test_dns_visibility(tmp_path: Path, mode: PrivacyMode, relation: Relation | None) -> None:
    evidence = event(2, 22, {"ProcessGuid": GUID, "QueryName": "private.example.test"}, mode=mode)
    with Graph(tmp_path / "graph.sqlite", AUTH.tenant) as graph:
        assert graph.ingest(evidence, AUTH)
        entity = resolve(AUTH, "process", GUID)
        assert entity is not None
        result = graph.traverse(entity_node(entity).id, direction="out")
        relationship_types = {edge.relation for edge in result.edges}
        assert relationship_types == ({relation} if relation is not None else set())


def test_behavior_scope_and_historical_anchor(tmp_path: Path) -> None:
    events = [
        launch(bucket * 10 + second)
        for bucket in range(4)
        for second in range(8 if bucket == 3 else 2)
    ]
    analyzer = Analyzer()
    findings = [
        result.finding
        for item in events
        for result in analyzer.ingest(item, Scope("asset", "boot")).features
        if result.finding is not None
    ]
    assert findings
    assessment = Assessment(
        1,
        AssessmentKind.INSUFFICIENT_HISTORY,
        Lifecycle.LEARNING,
        FeatureKind.EXECUTION,
        "insufficient_samples",
        2,
        1,
        0,
        None,
        None,
        None,
        None,
        "scoped_observation",
    )
    with Graph(tmp_path / "graph.sqlite", AUTH.tenant) as graph:
        graph.ingest_batch(tuple((item, AUTH) for item in events))
        for finding in findings:
            assert graph.ingest_finding(finding, AUTH)
            with pytest.raises(GraphError, match="invalid_analytical_scope"):
                graph.ingest_finding(finding, replace(AUTH, boot="other"))
        baseline = BaselineObservation(assessment, events[0].event_id)
        assert graph.ingest_finding(baseline, AUTH)
        assert not graph.ingest_finding(baseline, AUTH)
        graph.check_integrity()


def test_missing_scope_does_not_merge_same_account_name(tmp_path: Path) -> None:
    evidence = event(2, 4625, {"TargetUserName": "common"}, channel="Security")
    with Graph(tmp_path / "graph.sqlite", AUTH.tenant) as graph:
        graph.ingest(evidence, AUTH)
        result = graph.traverse(ev_id(evidence.event_id), direction="out")
        assert all(node.kind is not NodeKind.ACCOUNT for node in result.nodes)
        with pytest.raises(GraphError, match="unqualified_scope"):
            graph.ingest(evidence, replace(AUTH, asset=None))


def test_malformed_storage_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "graph.sqlite"
    path.write_bytes(b"corrupt graph storage")
    with pytest.raises(GraphError, match="storage_corruption"):
        Graph(path, AUTH.tenant)


@pytest.mark.parametrize(
    ("code", "fields", "expected"),
    [
        (1, {"ParentProcessGuid": OTHER_GUID}, Relation.PARENT_OF),
        (11, {"TargetFilename": "C:\\synthetic\\sample.txt"}, Relation.CREATED_FILE),
        (
            3,
            {
                "DestinationIp": "192.0.2.1",
                "DestinationPort": 443,
                "Protocol": "tcp",
                "Initiated": True,
            },
            Relation.CONNECTED_TO,
        ),
        (
            3,
            {
                "DestinationIp": "192.0.2.1",
                "DestinationPort": 443,
                "Protocol": "tcp",
                "Initiated": False,
            },
            None,
        ),
    ],
)
def test_projected_relationship_matrix(
    tmp_path: Path,
    code: int,
    fields: dict[str, object],
    expected: Relation | None,
) -> None:
    telemetry = event(
        2,
        code,
        {
            "ProcessGuid": GUID,
            "ProcessId": 42,
            "Image": "sample.exe",
            **fields,
        },
    )
    material = {Relation.PARENT_OF, Relation.CREATED_FILE, Relation.CONNECTED_TO}
    with Graph(tmp_path / "graph.sqlite", AUTH.tenant) as graph:
        graph.ingest(telemetry, AUTH)
        result = graph.traverse(ev_id(telemetry.event_id))
        assert {edge.relation for edge in result.edges} & material == (
            {expected} if expected is not None else set()
        )
        assert all(graph.provenance(edge.evidence_id) is not None for edge in result.edges)


def test_sqlite_writer_contention_does_not_commit_partial_state(tmp_path: Path) -> None:
    path = tmp_path / "graph.sqlite"
    telemetry = launch()
    with Graph(path, AUTH.tenant) as writer, Graph(path, AUTH.tenant) as other:
        writer._db.execute("BEGIN IMMEDIATE")
        try:
            with pytest.raises(GraphError, match="graph_busy"):
                other.ingest(telemetry, AUTH)
        finally:
            writer._db.rollback()
        assert other.ingest(telemetry, AUTH)
        assert not writer.ingest(telemetry, AUTH)
        writer.check_integrity()
