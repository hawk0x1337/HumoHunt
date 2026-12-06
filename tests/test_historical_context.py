import json
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path

import pytest

from humohunt.behavior.features import FeatureKind
from humohunt.context.contract import AssessmentKind, Config, ContextError, Lifecycle
from humohunt.context.entities import Authority, Entity, resolve
from humohunt.context.store import BaselineStore, candidate_token
from humohunt.data.model import NormalizedEvent
from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.privacy import PrivacyMode

FEATURE = FeatureKind.EXECUTION
CFG = Config(window_seconds=10, stale_seconds=100)
START = 1767225600


def asset(tenant: str = "tenant", identifier: str = "asset") -> Entity:
    entity = resolve(Authority(tenant, identifier), "asset")
    assert entity is not None
    return entity


def events(
    offset: int, count: int, tenant: str = "tenant", *, strict: bool = False
) -> list[NormalizedEvent]:
    stamp = datetime.fromtimestamp(START + offset, UTC)
    rows = [
        json.dumps(
            {
                "Channel": "Security",
                "EventID": 4688,
                "NewProcessId": index + 1,
                "NewProcessName": "private-path.exe",
                "TimeCreated": stamp.isoformat(),
            }
        ).encode()
        for index in range(count)
    ]
    result = normalize_windows_ndjson(
        BytesIO(b"\n".join(rows) + b"\n"),
        tenant_id=tenant,
        source="synthetic",
        ingest_time=stamp,
        privacy_mode=PrivacyMode.STRICT if strict else PrivacyMode.STANDARD,
    )
    assert len(result.events) == count
    return result.events


def establish(store: BaselineStore, scope: Entity, counts: tuple[int, ...] = (2, 3, 2)) -> None:
    for i, count in enumerate(counts):
        store.observe(scope, FEATURE, START + i * 10, events(i * 10, count, tenant=scope.tenant))
    review = store.snapshot(scope, FEATURE)
    assert not review.reference
    store.promote(scope, FEATURE, candidate_token(review))


@pytest.mark.parametrize(
    ("history", "observed", "outcome"),
    [
        ((2, 3, 2), 2, AssessmentKind.EXPECTED),
        ((4, 6, 4), 7, AssessmentKind.DEVIATION),
        ((4, 6, 8), 8, AssessmentKind.EXPECTED),
        ((1, 1, 1), 8, AssessmentKind.DEVIATION),
        ((7, 8, 9), 2, AssessmentKind.DEVIATION),
        ((6, 7, 8), 6, AssessmentKind.EXPECTED),
        ((3, 5, 7), 8, AssessmentKind.EXPECTED),
        ((10, 10, 10), 14, AssessmentKind.DEVIATION),
    ],
)
def test_independent_labeled_windows(
    tmp_path: Path,
    history: tuple[int, ...],
    observed: int,
    outcome: AssessmentKind,
) -> None:
    scope = asset()
    with BaselineStore(tmp_path / "fixture", CFG) as store:
        establish(store, scope, history)
        result = store.observe(scope, FEATURE, START + 30, events(30, observed))
        assert result.kind is outcome
        assert result.reference_windows == len(history)
        assert result.baseline_version == 1


def test_promotion_requires_review_and_suspicious_windows_are_excluded(tmp_path: Path) -> None:
    scope = asset()
    with BaselineStore(tmp_path / "fixture", CFG) as store:
        establish(store, scope)
        prior = store.snapshot(scope, FEATURE)
        batch = events(30, 2)
        decision = store.observe(
            scope, FEATURE, START + 30, batch, suspicious_ids=frozenset({batch[0].event_id})
        )
        assert decision.decision == "suspicious_excluded"
        for offset in (40, 50, 60):
            decision = store.observe(scope, FEATURE, START + offset, events(offset, 20))
            assert decision.decision == "deviation_excluded"
        current = store.snapshot(scope, FEATURE)
        assert current.reference == prior.reference
        assert not current.candidate
        with pytest.raises(ContextError, match="candidate_not_promotable"):
            store.promote(scope, FEATURE, candidate_token(current))
        with pytest.raises(ContextError, match="candidate_revision_conflict"):
            store.reset(scope, FEATURE, candidate_token(prior))
        reset = store.reset(scope, FEATURE, candidate_token(current))
        assert reset.last_start == START + 60 and not reset.reference


def test_duplicate_restart_late_and_stale_windows(tmp_path: Path) -> None:
    path = tmp_path / "fixture"
    scope = asset()
    batch = events(0, 3)
    with BaselineStore(path, CFG) as store:
        first = store.observe(scope, FEATURE, START, [*batch, batch[0]])
        assert first.kind is AssessmentKind.INSUFFICIENT_HISTORY
        assert first.count == 3
    with BaselineStore(path, CFG) as store:
        assert (
            store.observe(scope, FEATURE, START, list(reversed(batch))).decision
            == "duplicate_window"
        )
        with pytest.raises(ContextError, match="closed_window_conflict"):
            store.observe(scope, FEATURE, START, batch[:1])
        for offset in (10, 20):
            store.observe(scope, FEATURE, START + offset, events(offset, 3))
        store.promote(scope, FEATURE, candidate_token(store.snapshot(scope, FEATURE)))
        assert store.observe(scope, FEATURE, START + 10, events(10, 3)).decision == "late_window"
        stale = store.observe(scope, FEATURE, START + 200, events(200, 3))
        assert stale.lifecycle is Lifecycle.STALE
        assert stale.kind is AssessmentKind.INSUFFICIENT_HISTORY


def test_entity_resolution_uses_scoped_identifiers() -> None:
    context = Authority("tenant", "asset", "boot", "domain")
    guid = "01234567-89ab-cdef-0123-456789abcdef"
    assert resolve(context, "process", "42") is None
    assert resolve(Authority("tenant", "asset"), "process", guid) is None
    assert resolve(context, "process", guid) != resolve(
        Authority("tenant", "asset", "next"), "process", guid
    )
    assert resolve(context, "account", "example-user") is None
    assert resolve(context, "account", "S-1-5-18") != resolve(
        Authority("tenant", "asset", "boot", "other"), "account", "S-1-5-18"
    )
    assert resolve(context, "destination", "192.0.2.1") is None
    assert resolve(context, "destination", "192.0.2.1", port=443, protocol="tcp") != resolve(
        context, "destination", "192.0.2.1", port=80, protocol="tcp"
    )


def test_tenant_isolation_capacity_retention_and_privacy(tmp_path: Path) -> None:
    path = tmp_path / "fixture"
    scope = asset()
    other = asset("other")
    with BaselineStore(path, CFG.model_copy(update={"max_profiles": 1})) as store:
        assert store.observe(scope, FEATURE, START, events(0, 2, strict=True)).count == 2
        assert store.diagnostics("other")["persisted_profiles"] == 0
        assert not store.snapshot(other, FEATURE).candidate
        with pytest.raises(ContextError, match="tenant_mismatch"):
            store.observe(other, FEATURE, START, events(0, 1))
        assert (
            store.observe(other, FEATURE, START, events(0, 1, tenant="other")).kind
            is AssessmentKind.DEGRADED_CONTEXT
        )
        assert store.expire("other", START + 1) == 0
        assert store.expire("tenant", START + 1) == 1
        assert store.observe(other, FEATURE, START + 10, events(10, 1, tenant="other")).count == 1
    assert b"private-path.exe" not in path.read_bytes()


def test_uncertain_evidence_and_corruption(tmp_path: Path) -> None:
    path = tmp_path / "fixture"
    scope = asset()
    record = events(0, 1)[0]
    assert record.quality is not None
    uncertain = record.model_copy(
        update={"quality": record.quality.model_copy(update={"clock_uncertain": True})}
    )
    with BaselineStore(path, CFG) as store:
        outcome = store.observe(scope, FEATURE, START, [record, uncertain])
        assert outcome.kind is AssessmentKind.UNKNOWN
        assert "unreliable_event_time" in outcome.limitations
        assert store.diagnostics("tenant")["persisted_profiles"] == 0
        store.observe(scope, FEATURE, START, [record])
    db = sqlite3.connect(path)
    try:
        db.execute("UPDATE profiles SET payload=?", (b"changed",))
        db.commit()
    finally:
        db.close()
    with BaselineStore(path, CFG) as store, pytest.raises(ContextError, match="context_corruption"):
        store.snapshot(scope, FEATURE)


def test_abrupt_exit_before_promotion_commit(tmp_path: Path) -> None:
    path = tmp_path / "fixture"
    scope = asset()
    with BaselineStore(path, CFG) as store:
        for offset in (0, 10, 20):
            store.observe(scope, FEATURE, START + offset, events(offset, 2))
        before = store.snapshot(scope, FEATURE)
    code = """
import os,sys
from pathlib import Path
from humohunt.behavior.features import FeatureKind
from humohunt.context.contract import Config
from humohunt.context.entities import Authority, resolve
from humohunt.context.store import BaselineStore, _profile_key
store=BaselineStore(Path(sys.argv[1]),Config(window_seconds=10,stale_seconds=100))
scope=resolve(Authority('tenant','asset'),'asset')
key=_profile_key(scope,FeatureKind.EXECUTION)
with store._operation(write=True) as db:
    previous=store._read(db,key)
    store._write(db,key,previous.model_copy(update={'reference':previous.candidate}))
    os._exit(77)
"""
    child = subprocess.run([sys.executable, "-c", code, str(path)], check=False, timeout=15)  # noqa: S603
    assert child.returncode == 77
    with BaselineStore(path, CFG) as store:
        assert store.snapshot(scope, FEATURE) == before


def test_hourly_reference_is_opt_in_and_scoped_to_utc_hour(tmp_path: Path) -> None:
    scope = asset()
    config = CFG.model_copy(update={"hourly": True, "stale_seconds": 86400})
    hour = (START // 3600) % 24
    with BaselineStore(tmp_path / "fixture", config) as store:
        for offset in (0, 10, 20):
            store.observe(scope, FEATURE, START + offset, events(offset, 3))
        with pytest.raises(ContextError, match="utc_hour_required"):
            store.snapshot(scope, FEATURE)
        current = store.snapshot(scope, FEATURE, hour=hour)
        store.promote(scope, FEATURE, candidate_token(current), hour=hour)
        other = store.observe(scope, FEATURE, START + 3600, events(3600, 3))
        assert other.kind is AssessmentKind.INSUFFICIENT_HISTORY
        assert other.utc_hour == (hour + 1) % 24


def test_fresh_ordered_replay_is_equivalent(tmp_path: Path) -> None:
    scope = asset()
    comparisons = []
    for name in ("first", "second"):
        with BaselineStore(tmp_path / name, CFG) as store:
            establish(store, scope)
            comparisons.append(
                (
                    store.observe(scope, FEATURE, START + 30, events(30, 8)),
                    store.snapshot(scope, FEATURE),
                )
            )
    assert comparisons[0] == comparisons[1]


def test_sqlite_page_quota_is_fail_closed(tmp_path: Path) -> None:
    config = CFG.model_copy(update={"max_pages": 32})
    batch = events(0, 1)
    with BaselineStore(tmp_path / "fixture", config) as store:
        with pytest.raises(ContextError, match="context_capacity"):
            for index in range(1024):
                store.observe(asset(identifier=f"asset-{index}"), FEATURE, START, batch)
        metrics = store.diagnostics("tenant")
        assert 0 < metrics["persisted_profiles"] < 1024
        assert metrics["main_database_bytes"] <= 32 * 4096
        assert store.snapshot(asset(identifier="asset-0"), FEATURE).candidate
