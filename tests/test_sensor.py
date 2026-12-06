import sys
from collections import Counter
from collections.abc import Generator
from pathlib import Path
from threading import Event
from typing import Any

import pytest

from humohunt.privacy import PrivacyMode
from humohunt.sensor import POSITIONS, collect, project, supervise
from humohunt.windows_subscription import SourceError, subscribe

XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4688</EventID>
<Channel>Security</Channel><EventRecordID>42</EventRecordID><Computer>lab</Computer>
<TimeCreated SystemTime="2020-01-01T00:00:00Z"/></System><EventData>
<Data Name="NewProcessId">0x123</Data><Data Name="NewProcessName">fixture.exe</Data>
<Data Name="CommandLine">fixture --password example-secret</Data></EventData></Event>"""


@pytest.mark.parametrize("mode", list(PrivacyMode))
def test_delivery_checkpoint_and_restart(tmp_path: Path, mode: PrivacyMode) -> None:
    checkpoint = tmp_path / "security.bookmark"
    calls = []

    def source(
        channel: str, position: str | None, stop: Event
    ) -> Generator[tuple[str, str], None, None]:
        calls.append(position)
        if position is None:
            yield XML, "position"

    output: list[dict[str, Any]] = []
    for _ in range(2):
        collect(
            "Security", checkpoint, mode, Event(), output.append, counts=Counter(), source=source
        )
    assert calls == [None, "position"]
    assert output[0]["status"] == "accepted"
    assert "example-secret" not in str(output)
    assert output[0]["event"]["event_time"].startswith("2020-01-01")


def test_failed_consumer_closes_source(tmp_path: Path) -> None:
    closed = Event()

    def source(
        channel: str, position: str | None, stop: Event
    ) -> Generator[tuple[str, str], None, None]:
        try:
            yield XML, "position"
        finally:
            closed.set()

    def fail(item: dict[str, Any]) -> None:
        raise OSError("synthetic")

    path = tmp_path / "checkpoint"
    with pytest.raises(OSError, match="synthetic"):
        collect(
            "Security", path, PrivacyMode.STRICT, Event(), fail, counts=Counter(), source=source
        )
    assert closed.is_set()
    assert not path.exists()


def test_xml_declaration_rejected() -> None:
    with pytest.raises(ValueError, match="invalid_xml"):
        project("<!DOCTYPE Event>" + XML, "Security", PrivacyMode.STRICT)


@pytest.mark.skipif(sys.platform != "win32", reason="requires Windows")
@pytest.mark.parametrize("channel", ["Security", "Microsoft-Windows-Sysmon/Operational"])
def test_windows_subscription_open_and_close(channel: str) -> None:
    stop = Event()
    stop.set()
    try:
        assert next(subscribe(channel, None, stop), None) is None
    except SourceError as exc:
        if exc.code in (5, 15007):
            pytest.skip(str(exc))
        raise


@pytest.mark.parametrize("fail_at", [None, 4])
def test_checkpoint_batch_replay_boundary(tmp_path: Path, fail_at: int | None) -> None:
    path = tmp_path / "checkpoint"
    counts: Counter[str] = Counter()
    delivered = 0

    def feed(
        channel: str, position: str | None, stop: Event
    ) -> Generator[tuple[str, str], None, None]:
        for index in range(1, 6):
            yield XML, str(index)

    def sink(item: dict[str, Any]) -> None:
        nonlocal delivered
        delivered += 1
        if delivered == fail_at:
            raise OSError("synthetic")

    def run() -> None:
        collect(
            "Security",
            path,
            PrivacyMode.STRICT,
            Event(),
            sink,
            counts=counts,
            source=feed,
            checkpoint_every=2,
        )

    if fail_at:
        with pytest.raises(OSError, match="synthetic"):
            run()
        assert path.read_text() == "2"
        assert counts["acknowledged"] == 3
        assert counts["checkpointed"] == 2
    else:
        run()
        assert path.read_text() == "5"
        assert counts["acknowledged"] == counts["checkpointed"] == 5
        assert counts["checkpoint_writes"] == 3


@pytest.mark.parametrize("failure", [None, 5])
def test_supervisor_isolates_sources(tmp_path: Path, failure: int | None) -> None:
    channels = list(POSITIONS)
    sysmon = channels[1]
    sysmon_xml = (
        XML.replace("Security-Auditing", "Sysmon")
        .replace(">Security<", f">{sysmon}<")
        .replace(">4688<", ">1<")
        .replace("NewProcessId", "ProcessId")
        .replace("NewProcessName", "Image")
    )

    def feed(
        channel: str, position: str | None, stop: Event
    ) -> Generator[tuple[str, str], None, None]:
        if channel == sysmon and failure is not None:
            raise SourceError(failure)
        yield XML if channel == "Security" else sysmon_xml, channel

    output: list[dict[str, Any]] = []
    reports = supervise(
        channels,
        tmp_path,
        PrivacyMode.STRICT,
        Event(),
        output.append,
        source=feed,
        checkpoint_every=2,
    )
    assert (tmp_path / POSITIONS["Security"]).read_text() == "Security"
    assert reports["Security"]["counts"]["checkpointed"] == 1
    assert "example-secret" not in str(output)
    if failure:
        assert reports[sysmon]["reason"] == "permission_denied"
        assert not (tmp_path / POSITIONS[sysmon]).exists()
    else:
        assert (tmp_path / POSITIONS[sysmon]).read_text() == sysmon
        assert len({item["event"]["event_id"] for item in output}) == 2


def test_supervisor_sink_failure_stops_peers(tmp_path: Path) -> None:
    stop = Event()

    def feed(
        channel: str, position: str | None, stopping: Event
    ) -> Generator[tuple[str | None, str], None, None]:
        yield None, "position"

    def fail(item: dict[str, Any]) -> None:
        raise BrokenPipeError("synthetic")

    reports = supervise(list(POSITIONS), tmp_path, PrivacyMode.STANDARD, stop, fail, source=feed)
    assert stop.is_set()
    assert sum(report["counts"].get("sink_failures", 0) for report in reports.values()) == 1
    assert not list(tmp_path.iterdir())


def test_supervisor_cooperative_stop_flushes_acknowledgment(tmp_path: Path) -> None:
    stop = Event()
    latest: dict[str, Any] = {}

    def feed(
        channel: str, position: str | None, stopping: Event
    ) -> Generator[tuple[str, str], None, None]:
        yield XML, "first"
        yield XML, "second"

    def sink(item: dict[str, Any]) -> None:
        stop.set()

    def status(snapshot: dict[str, Any]) -> None:
        latest.update(snapshot)

    reports = supervise(
        ["Security"],
        tmp_path,
        PrivacyMode.STRICT,
        stop,
        sink,
        checkpoint_every=32,
        source=feed,
        status=status,
    )
    assert (tmp_path / POSITIONS["Security"]).read_text() == "first"
    assert reports["Security"]["counts"]["acknowledged"] == 1
    assert latest["counts"]["checkpointed"] == 1
    assert latest["last_checkpoint_commit"]
    assert latest["last_acknowledged_collection"]


def test_supervisor_reports_blocked_shutdown(tmp_path: Path) -> None:
    stop = Event()
    release = Event()

    def feed(
        channel: str, position: str | None, stopping: Event
    ) -> Generator[tuple[str, str], None, None]:
        yield XML, "first"

    def sink(item: dict[str, Any]) -> None:
        stop.set()
        assert release.wait(6)

    def status(snapshot: dict[str, Any]) -> None:
        if snapshot["state"] == "shutdown_incomplete":
            assert snapshot["pending_workers"] == 1
            assert not (tmp_path / POSITIONS["Security"]).exists()
            release.set()

    reports = supervise(
        ["Security"],
        tmp_path,
        PrivacyMode.STRICT,
        stop,
        sink,
        checkpoint_every=32,
        source=feed,
        status=status,
    )
    assert release.is_set()
    assert reports["Security"]["counts"]["checkpointed"] == 1


def test_supervisor_checkpoint_failure_preserves_ack_count(tmp_path: Path) -> None:
    checkpoint = tmp_path / POSITIONS["Security"]

    def feed(
        channel: str, position: str | None, stopping: Event
    ) -> Generator[tuple[str, str], None, None]:
        checkpoint.mkdir()
        yield XML, "first"

    reports = supervise(
        ["Security"],
        tmp_path,
        PrivacyMode.STRICT,
        Event(),
        lambda _: None,
        source=feed,
    )
    assert reports["Security"]["reason"] == "checkpoint_failed"
    assert reports["Security"]["counts"]["acknowledged"] == 1
    assert "checkpointed" not in reports["Security"]["counts"]
    assert list(tmp_path.iterdir()) == [checkpoint]
