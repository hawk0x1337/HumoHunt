"""Project qualified evidence into a small set of provenance-bearing relationships."""

import re
from dataclasses import dataclass
from datetime import UTC

from humohunt.context.entities import Authority, Entity, Kind, resolve
from humohunt.correlation.context import join_key
from humohunt.data.model import FieldAvailability, MappingStatus, NormalizedEvent
from humohunt.graph.model import Edge, GraphError, Node, NodeKind, Provenance, Relation, digest
from humohunt.storage.contract import MAX_RECORD_BYTES

REFERENCE = re.compile(r"[a-z][a-z0-9_]{0,31}_[0-9a-f]{32,64}")
_MAPPING_VERSION = 3
_NETWORK, _OUTBOUND = 3, 2
_FAMILIES = {
    "windows.sysmon": frozenset({1, 3, 5, 10, 11, 22}),
    "windows.security": frozenset({1102, 4624, 4625, 4688, 4689}),
}


@dataclass(frozen=True)
class Projection:
    nodes: tuple[Node, ...]
    edges: tuple[Edge, ...]
    provenance: Provenance
    content_digest: str
    asset: str
    joins: dict[str, str | None]


def entity_node(entity: Entity) -> Node:
    kind = NodeKind.DESTINATION if entity.kind == "destination" else NodeKind(entity.kind)
    return Node(digest([1, entity.tenant, entity.kind, entity.key]), kind)


def reference_node(tenant: str, kind: NodeKind, reference: str) -> Node:
    if not REFERENCE.fullmatch(reference):
        raise GraphError("invalid_reference")
    return Node(digest([1, tenant, kind, reference]), kind, reference)


def _get(event: NormalizedEvent, path: str) -> object:
    value: object = event.ocsf
    for part in path.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def project(  # noqa: PLR0912, PLR0915 - finite mapping matrix
    event: NormalizedEvent, authority: Authority
) -> Projection:
    asset, tenant = resolve(authority, "asset"), resolve(authority, "tenant")
    if asset is None or tenant is None or event.tenant_id != authority.tenant:
        raise GraphError("unqualified_scope")
    if event.event_time.utcoffset() is None:
        raise GraphError("invalid_time")
    serialized = event.model_dump_json()
    if len(serialized.encode()) > MAX_RECORD_BYTES:
        raise GraphError("record_capacity")
    evidence = reference_node(authority.tenant, NodeKind.EVIDENCE, event.event_id)
    asset_node, tenant_node = entity_node(asset), entity_node(tenant)
    nodes = {node.id: node for node in (evidence, asset_node, tenant_node)}
    edges = []
    limitations = set[str]()
    quality = event.quality
    family = event.source_type if event.source_type in _FAMILIES else "unsupported"
    supported = event.event_code in _FAMILIES.get(family, ())
    qualified = (
        supported
        and quality is not None
        and quality.schema_validated
        and quality.mapping_version == _MAPPING_VERSION
        and event.mapping is MappingStatus.MAPPED
    )

    def link(source: Node, target: Node, relation: Relation) -> None:
        nodes[source.id], nodes[target.id] = source, target
        edges.append(Edge(source.id, target.id, relation, evidence.id))

    def available(field: str, path: str) -> object:
        if (
            quality is not None
            and quality.field_availability.get(field) is FieldAvailability.PRESENT
            and field not in quality.field_actions
        ):
            return _get(event, path)
        limitations.add("field_unavailable")
        return None

    def scoped(kind: Kind, field: str, path: str) -> Node | None:
        value = available(field, path)
        entity = resolve(authority, kind, value if isinstance(value, str) else None)
        if entity is None:
            limitations.add("identity_unresolved")
            return None
        node = entity_node(entity)
        link(evidence, node, Relation.ASSOCIATED_WITH)
        return node

    link(evidence, asset_node, Relation.OBSERVED_ON)
    link(evidence, tenant_node, Relation.ASSOCIATED_WITH)
    boot = resolve(authority, "boot")
    if boot is not None:
        link(evidence, entity_node(boot), Relation.ASSOCIATED_WITH)
    if not qualified:
        limitations.add("projection_unqualified")
    elif family == "windows.security":
        if event.event_code in (4624, 4625):
            scoped("account", "TargetUserSid", "user.uid")
    else:
        code = event.event_code
        if code == 10:  # noqa: PLR2004 - Sysmon process access
            source = scoped("process", "SourceProcessGUID", "actor.process.uid")
            target = scoped("process", "TargetProcessGUID", "process.uid")
            if source is not None and target is not None:
                link(source, target, Relation.ACCESSED_PROCESS)
        else:
            path = "process.uid" if code in (1, 5) else "actor.process.uid"
            process = scoped("process", "ProcessGuid", path)
            if code == 1 and process is not None:
                parent = scoped("process", "ParentProcessGuid", "process.parent_process.uid")
                if parent is not None and parent != process:
                    link(parent, process, Relation.PARENT_OF)
                elif parent == process:
                    limitations.add("conflicting_parent_identity")
            relation = {11: Relation.CREATED_FILE, 22: Relation.QUERIED_DOMAIN}.get(code)
            if relation is not None:
                field, path, kind = (
                    ("TargetFilename", "file.path", NodeKind.FILE)
                    if code == 11  # noqa: PLR2004
                    else ("QueryName", "query.hostname", NodeKind.DNS)
                )
                if isinstance(available(field, path), str):
                    observation = Node(digest([evidence.id, kind]), kind)
                    link(evidence, observation, Relation.ASSOCIATED_WITH)
                    if process is not None:
                        link(process, observation, relation)
            if (
                code == _NETWORK
                and available("Initiated", "connection_info.direction_id") == _OUTBOUND
            ):
                ip = available("DestinationIp", "dst_endpoint.ip")
                port = available("DestinationPort", "dst_endpoint.port")
                protocol = available("Protocol", "connection_info.protocol_name")
                destination = resolve(
                    authority,
                    "destination",
                    ip if isinstance(ip, str) else None,
                    port=port if type(port) is int else None,
                    protocol=protocol if isinstance(protocol, str) else None,
                )
                if destination is not None:
                    endpoint = entity_node(destination)
                    link(evidence, endpoint, Relation.ASSOCIATED_WITH)
                    if process is not None:
                        link(process, endpoint, Relation.CONNECTED_TO)
                else:
                    limitations.add("destination_unresolved")
    provenance = Provenance(
        event.event_id,
        family,
        event.event_code if supported else 0,
        quality.mapping_version if quality is not None else None,
        event.event_time.astimezone(UTC).isoformat(timespec="microseconds"),
        event.time_basis,
        quality is None or quality.clock_uncertain or quality.time_fallback,
        "authority_scoped",
        tuple(sorted(limitations)),
    )
    return Projection(
        tuple(nodes.values()),
        tuple(dict.fromkeys(edges)),
        provenance,
        digest(
            [
                authority.tenant,
                authority.asset,
                authority.boot,
                authority.account_authority,
                event.model_dump(mode="json"),
            ]
        ),
        asset_node.id,
        {
            "asset": join_key(event, authority, "asset"),
            "process": join_key(event, authority, "process")
            if qualified and family == "windows.sysmon"
            else None,
            "account": join_key(event, authority, "account")
            if qualified and family == "windows.security"
            else None,
        },
    )
