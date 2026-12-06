"""Version-one query templates. Parameters are validated by the query contract."""

from datetime import datetime
from typing import Literal

from humohunt.hunting.model import EntitySelector, Predicate, Query, QueryError

TEMPLATE_VERSION = 1
EventTemplate = Literal[
    "process_execution",
    "network_activity",
    "authentication",
    "process_access",
    "audit_log_clearing",
    "file_creation",
]


def event_history(
    name: EventTemplate,
    since: datetime,
    until: datetime,
    scope: EntitySelector | None = None,
) -> Query:
    families = {
        "process_execution": (("windows.sysmon", 1), ("windows.security", 4688)),
        "network_activity": (("windows.sysmon", 3),),
        "authentication": (("windows.security", 4624), ("windows.security", 4625)),
        "process_access": (("windows.sysmon", 10),),
        "audit_log_clearing": (("windows.security", 1102),),
        "file_creation": (("windows.sysmon", 11),),
    }
    if name not in families:
        raise QueryError("unknown_template")
    predicates = tuple(
        Predicate(
            op="and",
            args=(
                Predicate(op="eq", field="family", value=family),
                Predicate(op="eq", field="code", value=code),
            ),
        )
        for family, code in families[name]
    )
    return Query(
        operation="evidence" if scope is None else "entity",
        entity=scope,
        since=since,
        until=until,
        where=predicates[0]
        if len(predicates) == 1
        else Predicate(
            op="or",
            args=predicates,
        ),
    )


def process_ancestry(root: str, since: datetime, until: datetime) -> Query:
    return Query(
        operation="graph",
        root=root,
        relationship="parent_of",
        direction="in",
        graph_depth=3,
        since=since,
        until=until,
    )


def finding_support(
    kind: Literal["detection", "behavior", "baseline_assessment", "correlation"],
    identifier: str,
) -> Query:
    return Query(operation="finding", finding_kind=kind, finding_id=identifier)


def intelligence_context(evidence_id: str) -> Query:
    return Query(operation="intelligence", evidence_id=evidence_id)
