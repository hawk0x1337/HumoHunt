import sqlite3
import subprocess
import sys
from collections import namedtuple
from collections.abc import Generator, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event
from typing import Any

import pytest

from humohunt import sensor
from humohunt.data.model import NormalizedEvent
from humohunt.privacy import PrivacyMode
from humohunt.storage import sqlite_spool
from humohunt.storage.contract import StorageError, StoredEvidence
from humohunt.storage.delivery import deliver
from humohunt.storage.sqlite_spool import SQLiteSpool

FIXTURES = Path(__file__).parents[1] / "docs" / "evidence_v1"


def fixture(name: str = "mapped") -> NormalizedEvent:
    return NormalizedEvent.model_validate_json((FIXTURES / f"{name}.json").read_bytes())


def test_replay_idempotency_and_conflicting_batch(tmp_path: Path) -> None:
    original = fixture()
    second = fixture("privacy_restricted")
    path = tmp_path / "spool"
    with SQLiteSpool(path) as spool:
        first = spool.append(original)
        assert first.inserted
        assert not spool.append(original).inserted
        conflicting = original.model_copy(update={"host": "conflicting"})
        with pytest.raises(StorageError, match="evidence_id_conflict"):
            spool.append_batch([second, conflicting])
        assert spool.status()["persisted"] == 1
        assert spool.append(second).sequence > first.sequence
    with SQLiteSpool(path) as reopened:
        assert [item.event for item in reopened.replay()] == [original, second]
        assert reopened.replay(after=first.sequence)[0].event == second
        assert reopened.replay(evidence_id=original.event_id)[0].event == original
        assert reopened.validate() == 2


def test_live_replay_retains_first_commit(tmp_path: Path) -> None:
    original = fixture("privacy_restricted")
    later = original.model_copy(
        update={
            "ingest_time": original.ingest_time + timedelta(seconds=1),
        }
    )
    with SQLiteSpool(tmp_path / "spool") as spool:
        assert spool.append_live(original).inserted
        assert not spool.append_live(later).inserted
        assert spool.replay()[0].event == original
        with pytest.raises(StorageError, match="evidence_id_conflict"):
            spool.append_live(later.model_copy(update={"host": "conflicting"}))


def test_partial_ack_outage_and_retention(tmp_path: Path) -> None:
    with SQLiteSpool(tmp_path / "spool") as spool:
        receipts = spool.append_batch([fixture(), fixture("unmapped")])
        spool.register("one")
        spool.register("two")
        calls = []

        def sink(records: Sequence[StoredEvidence]) -> list[int]:
            calls.append(tuple(item.sequence for item in records))
            if len(calls) == 1:
                raise StorageError("destination_unavailable", retryable=True)
            return [records[0].sequence]

        result = deliver(spool, "one", sink, Event(), initial_delay=0.001, max_delay=0.002)
        assert result.acknowledged == 2
        assert result.attempts == 3
        assert calls == [(receipts[0].sequence, receipts[1].sequence)] * 2 + [
            (receipts[1].sequence,)
        ]
        assert len(spool.pending("two")) == 2
        cutoff = datetime(2030, 1, 1, tzinfo=UTC)
        assert spool.expire(cutoff) == 0
        spool.acknowledge("two", [receipts[0].sequence])
        assert spool.expire(cutoff) == 1
        assert spool.pending("two")[0].event == fixture("unmapped")


def test_capacity_and_corruption(tmp_path: Path) -> None:
    path = tmp_path / "spool"
    with SQLiteSpool(path, capacity=65536) as spool:
        original = fixture()
        with pytest.raises(StorageError, match=r"storage_capacity|ingestion_reserve"):
            for number in range(128):
                spool.append(
                    original.model_copy(
                        update={"event_id": f"fixture-{number}", "source": "x" * 8192}
                    )
                )
        assert spool.status()["storage_bytes"] <= 65536
        assert spool.validate() > 0
    with sqlite3.connect(path) as db:
        db.execute("UPDATE evidence SET payload=? WHERE seq=1", (b"changed",))
    with (
        SQLiteSpool(path, capacity=65536) as spool,
        pytest.raises(StorageError, match="record_corruption"),
    ):
        spool.validate()


@pytest.mark.parametrize("committed", [False, True])
def test_process_exit_recovery(tmp_path: Path, committed: bool) -> None:
    path = tmp_path / "spool"
    code = """
import os, sys
from pathlib import Path
from humohunt import sensor
from humohunt.privacy import PrivacyMode
from humohunt.data.model import NormalizedEvent
from humohunt.storage.sqlite_spool import SQLiteSpool
event = NormalizedEvent.model_validate_json(Path(sys.argv[2]).read_bytes())
spool = SQLiteSpool(Path(sys.argv[1]))
if sys.argv[3] == 'True':
    spool.append(event)
    os._exit(73)
with spool._operation(write=True) as db:
    spool._insert(db, event, live=False)
    os._exit(73)
"""
    child = subprocess.run(  # noqa: S603 - isolated synthetic crash fixture
        [sys.executable, "-c", code, str(path), str(FIXTURES / "mapped.json"), str(committed)],
        check=False,
        timeout=15,
    )
    assert child.returncode == 73
    with SQLiteSpool(path) as spool:
        assert spool.status()["persisted"] == int(committed)
        assert spool.append(fixture()).inserted is not committed


def test_invalid_format_and_retry_limit(tmp_path: Path) -> None:
    with SQLiteSpool(tmp_path / "spool") as spool:
        spool.append(fixture("legacy"))
        spool.register("consumer")
        result = deliver(
            spool,
            "consumer",
            lambda _: [],
            Event(),
            attempts=2,
            initial_delay=0.001,
            max_delay=0.002,
        )
        assert result.status == "retry_exhausted"
        assert spool.status("consumer")["pending"] == 1
    with sqlite3.connect(tmp_path / "spool") as db:
        db.execute("PRAGMA user_version=99")
    with pytest.raises(StorageError, match="unsupported_storage_format"):
        SQLiteSpool(tmp_path / "spool")


@pytest.mark.parametrize("fail", [False, True])
def test_sensor_durable_bookmark_boundary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fail: bool,
) -> None:
    xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        '<Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4688</EventID>'
        "<Channel>Security</Channel><EventRecordID>42</EventRecordID></System>"
        '<EventData><Data Name="NewProcessId">42</Data>'
        '<Data Name="CommandLine">fixture --password synthetic</Data></EventData></Event>'
    )
    original = sensor.supervise
    path = tmp_path / "spool"
    with SQLiteSpool(path) as spool:
        bookmark = tmp_path / f"{spool.spool_id}-{sensor.POSITIONS['Security']}"

    def source(
        channel: str, position: str | None, stop: Event
    ) -> Generator[tuple[str, str], None, None]:
        assert not bookmark.exists()
        yield xml, "test-position"
        if not fail:
            with SQLiteSpool(path) as reopened:
                assert reopened.status()["persisted"] == 1
                payload = reopened.replay()[0].event.model_dump_json()
                assert "fixture --password synthetic" not in payload
                assert bookmark.read_text() == "test-position"

    def supervise(*args: Any, **kwargs: Any) -> dict[str, dict[str, Any]]:
        return original(*args, **kwargs, source=source)

    def fail_commit(self: SQLiteSpool, event: NormalizedEvent) -> None:
        raise StorageError("storage_capacity")

    monkeypatch.setattr(sensor, "supervise", supervise)
    if fail:
        monkeypatch.setattr(SQLiteSpool, "append_live", fail_commit)
    result = sensor._collect_durably(
        ["Security"],
        tmp_path,
        PrivacyMode.STRICT,
        1,
        file=path,
        capacity=64 * 1024 * 1024,
        live_status=False,
    )
    assert result == int(fail)
    assert bookmark.exists() is not fail


def test_store_concurrent_connections(tmp_path: Path) -> None:
    path = tmp_path / "spool"
    event = fixture()
    with SQLiteSpool(path) as first, SQLiteSpool(path) as second, ThreadPoolExecutor(2) as pool:
        receipts = list(pool.map(lambda store: store.append(event), [first, second]))
        assert sum(receipt.inserted for receipt in receipts) == 1
        assert receipts[0].sequence == receipts[1].sequence


def test_sparse_acknowledgment_does_not_skip_earlier_sequence(tmp_path: Path) -> None:
    path = tmp_path / "spool"
    with SQLiteSpool(path) as spool:
        first, second = spool.append_batch([fixture(), fixture("unmapped")])
        spool.register("consumer")
        spool.acknowledge("consumer", [second.sequence])
        assert [row.sequence for row in spool.pending("consumer")] == [first.sequence]
    with SQLiteSpool(path) as spool:
        assert [row.sequence for row in spool.pending("consumer")] == [first.sequence]
        spool.acknowledge("consumer", [first.sequence])
        assert not spool.pending("consumer")
        third = spool.append(fixture("privacy_restricted"))
        assert [row.sequence for row in spool.pending("consumer")] == [third.sequence]


def test_reserve_recovery_and_restart(tmp_path: Path) -> None:
    path = tmp_path / "spool"
    capacity = 128 * 1024
    original = fixture()
    next_event = original
    with SQLiteSpool(path, capacity=capacity) as spool:
        spool.register("required")
        with pytest.raises(StorageError, match="ingestion_reserve"):
            for number in range(128):
                next_event = original.model_copy(update={"event_id": f"near-{number}"})
                spool.append(next_event)
        before = spool.status("required")
        assert before["pending"] > 0
        assert before["reserved_capacity"] == capacity // 8
        assert spool.expire(datetime(2030, 1, 1, tzinfo=UTC)) == 0
        with pytest.raises(StorageError, match="consumer_removal_requires_empty_evidence"):
            spool.unregister_empty("required")
    with SQLiteSpool(path, capacity=capacity) as spool:
        assert spool.status("required")["pending"] == before["pending"]
        pending = spool.pending("required")
        spool.acknowledge("required", [item.sequence for item in pending])
        assert spool.status("required")["pending"] == 0
        assert spool.expire(datetime(2030, 1, 1, tzinfo=UTC)) == len(pending)
        spool.unregister_empty("required")
        assert spool.append(next_event).inserted
        spool.register("new")
        assert [item.event for item in spool.pending("new")] == [next_event]


def test_journal_and_injected_filesystem_headroom(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "spool"
    event = fixture()
    observed: list[int] = []
    original = SQLiteSpool._check_admission

    def sample(self: SQLiteSpool, db: sqlite3.Connection) -> None:
        observed.append(self._journal_bytes())
        original(self, db)

    monkeypatch.setattr(SQLiteSpool, "_check_admission", sample)
    with SQLiteSpool(path) as spool:
        spool.append(event)
        assert observed[0] > 0
        assert spool.status()["journal_bytes"] == 0
        Capacity = namedtuple("Capacity", "total used free")
        monkeypatch.setattr(sqlite_spool, "disk_usage", lambda _: Capacity(1, 1, 0))
        with pytest.raises(StorageError, match="filesystem_headroom"):
            spool.append(fixture("unmapped"))
        assert spool.status()["persisted"] == 1
        assert spool.status()["journal_bytes"] == 0


def test_invalid_ingress_sizes_precede_commit(tmp_path: Path) -> None:
    with SQLiteSpool(tmp_path / "spool") as spool:
        event = fixture()
        with pytest.raises(StorageError, match="invalid_batch_limit"):
            spool.append_batch([event] * 129)
        with pytest.raises(StorageError, match="record_capacity"):
            spool.append(event.model_copy(update={"source": "x" * (256 * 1024)}))
        assert spool.status()["persisted"] == 0


def test_reader_contention_rolls_back_and_can_resume(tmp_path: Path) -> None:
    path = tmp_path / "spool"
    with SQLiteSpool(path) as spool:
        spool.append(fixture())
        reader = sqlite3.connect(path, isolation_level=None)
        try:
            reader.execute("BEGIN")
            reader.execute("SELECT count(*) FROM evidence").fetchone()
            with pytest.raises(StorageError, match="storage_busy") as failure:
                spool.append(fixture("unmapped"))
            assert failure.value.retryable
            assert spool.status()["persisted"] == 1
        finally:
            reader.close()
        assert spool.append(fixture("unmapped")).inserted


def test_driver_load_error_is_deferred_and_sanitized(monkeypatch: pytest.MonkeyPatch) -> None:
    from humohunt.storage import health  # noqa: PLC0415

    def missing(name: str) -> None:
        raise ModuleNotFoundError("synthetic sensitive configuration")

    monkeypatch.setattr(health, "import_module", missing)
    with pytest.raises(
        health.OptionalStorageDriverError, match="configured_external_driver_unavailable"
    ):
        health._driver("psycopg")


@pytest.mark.parametrize("capacity", [64 * 1024, 512 * 1024])
def test_max_consumer_obligations_near_quota(tmp_path: Path, capacity: int) -> None:
    from humohunt.storage.contract import MAX_CONSUMERS  # noqa: PLC0415

    path = tmp_path / "spool"
    cutoff = datetime(2030, 1, 1, tzinfo=UTC)
    names = [f"{index}-" + "c" * 62 for index in range(MAX_CONSUMERS)]
    evidence = fixture("unmapped").model_copy(update={"quality": None, "notes": ()})
    with SQLiteSpool(path, capacity=capacity) as spool:
        for index in range(256):
            next_event = evidence.model_copy(update={"event_id": f"edge-{index}"})
            try:
                spool.append(next_event)
            except StorageError as exc:
                assert exc.code == "ingestion_reserve"
                break
        else:
            pytest.fail("fixture never reached admission limit")
        initial = spool.status()
        assert initial["persisted"] >= 2
        assert initial["acknowledgment_budget"] >= initial["persisted"] * MAX_CONSUMERS * 512
        for name in names:
            spool.register(name)
        with pytest.raises(StorageError, match="consumer_capacity"):
            spool.register("extra")
        seqs = [row.sequence for row in spool.pending(names[0])]
        assert len(seqs) == initial["persisted"]
        for name in names:
            spool.acknowledge(name, seqs[1::2])
        assert [row.sequence for row in spool.pending(names[-1])] == seqs[::2]
        assert spool.expire(cutoff) == len(seqs[1::2])
    with SQLiteSpool(path, capacity=capacity) as spool:
        for name in names:
            assert [row.sequence for row in spool.pending(name)] == seqs[::2]
            spool.acknowledge(name, seqs[::2])
        assert spool.expire(cutoff) == len(seqs[::2])
        assert spool.append(next_event).inserted
        assert all(spool.status(name)["pending"] == 1 for name in names)
