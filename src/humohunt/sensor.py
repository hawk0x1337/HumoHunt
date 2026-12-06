"""Foreground Windows telemetry collection for explicitly configured local channels."""

from __future__ import annotations

# ruff: noqa: T201
import argparse
import hashlib
import json
import os
import sys
from collections import Counter
from collections.abc import Callable, Generator
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import closing
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import Event, Lock
from typing import TYPE_CHECKING, Any
from xml.etree import ElementTree as ET

from humohunt.data.model import NormalizedEvent
from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.data.windows.times import parse_timestamp
from humohunt.privacy import PrivacyMode
from humohunt.storage.contract import StorageError
from humohunt.storage.sqlite_spool import DEFAULT_CAPACITY, SQLiteSpool
from humohunt.windows_subscription import CHANNELS, MAX_XML_BYTES, SourceError, subscribe

if TYPE_CHECKING:
    from humohunt.capture import Recorder

LOG_CLEARED = 1102
RETRIES = 3
MAX_CHECKPOINT_BATCH = 1024
SOURCE_STATUS = {
    5: "permission_denied",
    15007: "missing_channel",
    15011: "stale_bookmark",
}
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
POSITIONS = {
    "Security": "security.bookmark",
    "Microsoft-Windows-Sysmon/Operational": "sysmon.bookmark",
}
PROVIDERS = {
    "Security": "Microsoft-Windows-Security-Auditing",
    "Microsoft-Windows-Sysmon/Operational": "Microsoft-Windows-Sysmon",
}
Source = Callable[[str, str | None, Event], Generator[tuple[str | None, str], None, None]]


def project(
    xml: str, channel: str, _mode: PrivacyMode
) -> tuple[dict[str, str | int | None], int, str]:
    if len(xml.encode("utf-16-le")) > MAX_XML_BYTES or "<!" in xml:
        raise ValueError("invalid_xml")
    event = ET.fromstring(xml)  # noqa: S314
    system = event.find("e:System", NS)
    if system is None or system.findtext("e:Channel", namespaces=NS) != channel:
        raise ValueError("invalid_channel")
    event_id = int(system.findtext("e:EventID", namespaces=NS) or "")
    provider = system.find("e:Provider", NS)
    expected = "Microsoft-Windows-Eventlog" if event_id == LOG_CLEARED else PROVIDERS[channel]
    if event_id not in CHANNELS[channel] or provider is None or provider.get("Name") != expected:
        raise ValueError("invalid_provider_or_event")
    fields: dict[str, str | int | None] = {
        name: node.text
        for node in event.findall("e:EventData/e:Data", NS)
        if (name := node.get("Name")) is not None
        and name not in ("EventTime", "@timestamp", "UtcTime")
    }
    if event_id == LOG_CLEARED:
        ns = "http://manifests.microsoft.com/win/2004/08/windows/eventlog"
        detail = event.find(f"e:UserData/{{{ns}}}LogFileCleared", NS)
        if detail is not None:
            for key in (
                "SubjectUserName",
                "SubjectUserDomain",
                "SubjectDomainName",
                "SubjectUserSid",
                "SubjectLogonId",
            ):
                value = detail.findtext(f"{{{ns}}}{key}")
                if value is not None:
                    fields["SubjectDomainName" if key == "SubjectUserDomain" else key] = value
    created = system.find("e:TimeCreated", NS)
    raw_time = created.get("SystemTime") if created is not None else None
    stamp = parse_timestamp(raw_time)
    fields.update(
        Channel=channel,
        EventID=event_id,
        Version=system.findtext("e:Version", namespaces=NS),
        SourceName=expected,
        Hostname=system.findtext("e:Computer", namespaces=NS),
    )

    if raw_time is not None:
        fields["TimeCreated"] = raw_time if stamp and stamp.tzinfo else ""
    return fields, int(system.findtext("e:EventRecordID", namespaces=NS) or ""), expected


def save_position(path: Path, position: str) -> None:
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(position)
            file.flush()
            os.fsync(file.fileno())
        except BaseException:
            file.close()
            temporary.unlink(missing_ok=True)
            raise
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def collect(  # noqa: PLR0912, PLR0915
    channel: str,
    path: Path,
    mode: PrivacyMode,
    stop: Event,
    emit: Callable[[dict[str, Any]], None],
    *,
    counts: Counter[str],
    source: Source = subscribe,
    checkpoint_every: int = 1,
    observe: Callable[[str, Counter[str]], None] | None = None,
    capture: Recorder | None = None,
) -> None:
    if type(checkpoint_every) is not int or not 1 <= checkpoint_every <= MAX_CHECKPOINT_BATCH:
        raise ValueError("invalid_checkpoint_batch")
    if capture is not None:
        identity = capture.identity
        family = "windows.security" if channel == "Security" else "windows.sysmon"
        if (
            (identity.tenant, identity.channel, identity.privacy, identity.family)
            != ("local", channel, mode.value, family)
            or set(identity.event_codes) != set(CHANNELS[channel])
        ):
            raise ValueError("capture_source_binding_mismatch")
    position = None
    pending = 0
    if path.exists():
        with path.open("rb") as file:
            raw = file.read(MAX_XML_BYTES + 1)
        if not raw or len(raw) > MAX_XML_BYTES:
            raise ValueError("invalid_checkpoint")
        position = raw.decode("utf-8")
    else:
        counts["possible_gap"] += 1

    def publish(state: str) -> None:
        if observe is not None:
            observe(state, counts)

    def flush() -> None:
        nonlocal pending
        if position is None or not pending:
            return
        try:
            save_position(path, position)
        except OSError:
            counts["checkpoint_failures"] += 1
            raise
        counts["checkpointed"] += pending
        counts["checkpoint_writes"] += 1
        pending = 0
        if capture is not None:
            capture.checkpoint(hashlib.sha256(position.encode()).hexdigest())
        publish("checkpoint_committed")

    for attempt in range(RETRIES + 1):
        if stop.is_set():
            flush()
            return
        try:
            stream = (
                subscribe(channel, position, stop, attached=capture.attached)
                if capture is not None and source is subscribe
                else source(channel, position, stop)
            )
            with closing(stream) as events:
                for xml, bookmark in events:
                    counts["received"] += 1
                    publish("event_received")
                    if stop.is_set():
                        break
                    now = datetime.now(UTC)
                    output: dict[str, Any] = {
                        "channel": channel,
                        "collected_at": now.isoformat(),
                        "policy_version": 1,
                    }
                    try:
                        if xml is None:
                            raise ValueError("oversized")  # noqa: TRY301
                        fields, record_id, provider = project(xml, channel, mode)
                    except (ValueError, ET.ParseError):
                        output.update(status="rejected", reason="invalid_or_oversized_event")
                    else:
                        fields["EventRecordID"] = record_id
                        result = normalize_windows_ndjson(
                            BytesIO(json.dumps(fields).encode() + b"\n"),
                            source=channel,
                            tenant_id="local",
                            ingest_time=now,
                            privacy_mode=mode,
                        )
                        output.update(record_id=record_id, provider=provider)
                        if result.events:
                            output.update(
                                status="accepted", event=result.events[0].model_dump(mode="json")
                            )
                        else:
                            output.update(status="quarantined", reason="normalization_rejected")
                    counts[output["status"]] += 1
                    try:
                        emit(output)
                    except InterruptedError:
                        if not stop.is_set():
                            raise
                        break
                    counts["acknowledged"] += 1
                    if capture is not None:
                        if output["status"] == "accepted":
                            capture.acknowledged(output["event"]["event_id"])
                        else:
                            capture.limited()
                    position = bookmark
                    pending += 1
                    publish("acknowledged")
                    if pending == checkpoint_every:
                        flush()
                flush()
                return
        except SourceError as exc:
            if capture is not None:
                capture.interrupted(unavailable=exc.code in (5, 15007))
            counts["subscription_failures"] += 1
            counts[SOURCE_STATUS.get(exc.code, "subscription_error")] += 1
            counts["possible_gap"] += 1
            if exc.code in (5, 87, 15007, 15011, 15012) or attempt == RETRIES:
                raise
            publish(SOURCE_STATUS.get(exc.code, "reconnecting"))
            if stop.wait(0.25 * 2**attempt):
                flush()
                return
            counts["reconnects"] += 1


def supervise(  # noqa: PLR0915
    channels: list[str],
    directory: Path,
    mode: PrivacyMode,
    stop: Event,
    emit: Callable[[dict[str, Any]], None],
    *,
    checkpoint_every: int = 1,
    source: Source = subscribe,
    status: Callable[[dict[str, Any]], None] | None = None,
    checkpoint_names: dict[str, str] | None = None,
    capture: dict[str, Recorder] | None = None,
) -> dict[str, dict[str, Any]]:
    if not channels or len(set(channels)) != len(channels) or set(channels) - CHANNELS.keys():
        raise ValueError("invalid_channel_configuration")
    if capture is not None and (set(capture) - set(channels)):
        raise ValueError("capture_channel_configuration")
    sink_lock = Lock()
    status_lock = Lock()

    def run(channel: str) -> dict[str, Any]:  # noqa: PLR0915
        counts: Counter[str] = Counter()
        reason = "stopped"
        failed_at = None
        last_ack = None
        observed: dict[str, Any] = {"channel": channel, "visibility": "unknown"}
        recorder = capture.get(channel) if capture is not None else None

        def observe(state: str, current: Counter[str]) -> None:
            if status is None:
                return
            now = datetime.now(UTC).isoformat()
            observed["state"] = state
            observed["counts"] = dict(current)
            if state == "event_received":
                observed["last_successful_source_operation"] = now
                if observed.get("possible_gap_start") and not observed.get("recovery_observed_at"):
                    observed["recovery_observed_at"] = now
            elif state == "acknowledged":
                observed["last_acknowledged_collection"] = last_ack
            elif state == "checkpoint_committed":
                observed["last_checkpoint_commit"] = now
            elif state in (
                "reconnecting",
                "permission_denied",
                "missing_channel",
                "stale_bookmark",
                "subscription_error",
                "checkpoint_failed",
                "shared_sink_failed",
                "source_processing_failed",
            ):
                observed["last_failure_reason"] = state
                if observed.get("recovery_observed_at") or "possible_gap_start" not in observed:
                    observed["possible_gap_start"] = now
                    observed["recovery_observed_at"] = None
            with status_lock:
                status(dict(observed))

        def acknowledge(item: dict[str, Any]) -> None:
            nonlocal last_ack
            with sink_lock:
                if stop.is_set():
                    raise InterruptedError("shutdown_before_ack")
                try:
                    emit(item)
                except Exception as exc:
                    counts["sink_failures"] += 1
                    if isinstance(exc, StorageError):
                        counts[f"sink_{exc.code}"] += 1
                    stop.set()
                    raise OSError("shared_sink_failed") from exc
                last_ack = item["collected_at"]

        try:
            observe("starting", counts)
            collect(
                channel,
                directory / (checkpoint_names or POSITIONS)[channel],
                mode,
                stop,
                acknowledge,
                counts=counts,
                source=source,
                observe=observe,
                checkpoint_every=checkpoint_every,
                capture=recorder,
            )
        except SourceError as exc:
            reason = SOURCE_STATUS.get(exc.code, "subscription_error")
        except InterruptedError:
            reason = "stopped_before_ack"
        except Exception:  # noqa: BLE001
            reason = "source_processing_failed"
            if counts["sink_failures"]:
                reason = "shared_sink_failed"
            elif counts["checkpoint_failures"]:
                reason = "checkpoint_failed"
        finally:
            if recorder is not None:
                recorder.close()
        if reason != "stopped":
            failed_at = datetime.now(UTC).isoformat()
        observe(reason, counts)
        return {
            "reason": reason,
            "failure_observed_at": failed_at,
            "recovery": "pending" if failed_at else "idle",
            "possible_gap": (
                {"start_observed_at": failed_at, "end_observed_at": None, "reason": reason}
                if failed_at
                else None
            ),
            "last_acknowledged_collection": last_ack,
            "visibility": "unknown",
            "counts": dict(counts),
        }

    with ThreadPoolExecutor(max_workers=len(channels), thread_name_prefix="hunt-sensor") as pool:
        workers = {channel: pool.submit(run, channel) for channel in channels}
        try:
            waiting = set(workers.values())
            while waiting and not stop.is_set():
                _, waiting = wait(waiting, timeout=0.1)
            if waiting:
                _, waiting = wait(waiting, timeout=2)
                if waiting and status is not None:
                    with status_lock:
                        status({"state": "shutdown_incomplete", "pending_workers": len(waiting)})
            return {channel: worker.result() for channel, worker in workers.items()}
        except BaseException:
            stop.set()
            raise


def _collect_durably(
    channels: list[str],
    directory: Path,
    mode: PrivacyMode,
    checkpoint_every: int,
    *,
    file: Path,
    capacity: int,
    live_status: bool,
) -> int:
    with SQLiteSpool(file, capacity=capacity) as store:

        def persist(item: dict[str, Any]) -> None:
            if item["status"] == "accepted":
                store.append_live(NormalizedEvent.model_validate(item["event"]))
            else:
                store.record_diagnostic(item["status"], item["reason"])

        names = {channel: f"{store.spool_id}-{POSITIONS[channel]}" for channel in channels}
        reports = supervise(
            channels,
            directory,
            mode,
            Event(),
            persist,
            checkpoint_every=checkpoint_every,
            checkpoint_names=names,
            status=(lambda item: print(json.dumps(item), file=sys.stderr, flush=True))
            if live_status
            else None,
        )
    print(json.dumps(reports), file=sys.stderr)
    return int(any(report["reason"] != "stopped" for report in reports.values()))


def main() -> int:  # noqa: PLR0911, PLR0912, PLR0915
    parser = argparse.ArgumentParser(prog="python -m humohunt.sensor")
    parser.add_argument("command", choices=("capabilities", "validate-config", "collect"))
    parser.add_argument("--channel", choices=CHANNELS, required=True, action="append")
    parser.add_argument("--privacy", choices=[mode.value for mode in PrivacyMode], default="strict")
    parser.add_argument("--state-dir", type=Path)
    parser.add_argument(
        "--checkpoint-every",
        type=int,
        choices=range(1, MAX_CHECKPOINT_BATCH + 1),
        metavar="1..1024",
        default=1,
    )
    parser.add_argument(
        "--live-status", action="store_true", help="emit status snapshots to stderr"
    )
    parser.add_argument("--spool", type=Path, help="durable SQLite storage in a private directory")
    parser.add_argument("--spool-capacity", type=int, default=DEFAULT_CAPACITY)
    args = parser.parse_args()
    if len(set(args.channel)) != len(args.channel):
        parser.error("duplicate channel")
    if args.command != "collect" and len(args.channel) != 1:
        parser.error("select one channel for diagnostics")
    if args.command != "capabilities" and (args.state_dir is None or not args.state_dir.is_dir()):
        parser.error("--state-dir must point to an existing private directory")
    if args.spool is not None:
        if args.command != "collect":
            parser.error("--spool requires collect")
        try:
            return _collect_durably(
                args.channel,
                args.state_dir,
                PrivacyMode(args.privacy),
                args.checkpoint_every,
                file=args.spool,
                capacity=args.spool_capacity,
                live_status=args.live_status,
            )
        except StorageError as exc:
            print(exc.code, file=sys.stderr)
            return 1
        except KeyboardInterrupt:
            return 130
    if args.command == "collect" and (len(args.channel) > 1 or args.live_status):
        try:
            reports = supervise(
                args.channel,
                args.state_dir,
                PrivacyMode(args.privacy),
                Event(),
                lambda item: print(json.dumps(item), flush=True),
                checkpoint_every=args.checkpoint_every,
                status=(lambda snapshot: print(json.dumps(snapshot), file=sys.stderr, flush=True))
                if args.live_status
                else None,
            )
        except KeyboardInterrupt:
            return 130
        print(json.dumps(reports), file=sys.stderr)
        return int(any(report["reason"] != "stopped" for report in reports.values()))
    channel = args.channel[0]
    if args.command == "capabilities":
        stop = Event()
        stop.set()
        try:
            next(subscribe(channel, None, stop), None)
            status = "available"
        except SourceError as exc:
            status = SOURCE_STATUS.get(exc.code, "unavailable")
        print(json.dumps({"channel": channel, "status": status, "audit_configuration": "unknown"}))
        return 0
    if args.command != "collect":
        print(json.dumps({"channel": channel, "status": "unknown", "event_ids": CHANNELS[channel]}))
        return 0
    counts: Counter[str] = Counter()
    try:
        collect(
            channel,
            args.state_dir / POSITIONS[channel],
            PrivacyMode(args.privacy),
            Event(),
            lambda item: print(json.dumps(item), flush=True),
            counts=counts,
            checkpoint_every=args.checkpoint_every,
        )
    except KeyboardInterrupt:
        return 130
    except SourceError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except (ValueError, OSError):
        print("sensor_processing_failed", file=sys.stderr)
        return 1
    finally:
        print(json.dumps(counts), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
