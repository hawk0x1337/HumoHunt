import io
from datetime import UTC, datetime
from pathlib import Path

import pytest

from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.data.streaming import StateLimitError, stream_windows_ndjson
from humohunt.privacy import PrivacyMode

FILES = sorted((Path(__file__).resolve().parents[2] / "fixtures/otrf").glob("*.ndjson"))


@pytest.mark.parametrize("mode", list(PrivacyMode))
@pytest.mark.parametrize("path", FILES, ids=lambda path: path.stem)
def test_equivalence(path: Path, mode: PrivacyMode) -> None:
    stamp = datetime(2020, 1, 1, tzinfo=UTC)
    data = path.read_bytes() + b"\n{\n" + b"z" * (1 << 20) + b"x\n"
    legacy = normalize_windows_ndjson(
        io.BytesIO(data), source="s", tenant_id="t", ingest_time=stamp, privacy_mode=mode
    )
    outputs: dict[str, list[object]] = {"event": [], "duplicate": [], "quarantine": []}
    result = stream_windows_ndjson(
        io.BytesIO(data),
        lambda k, v: outputs[k].append(v),
        source="s",
        tenant_id="t",
        ingest_time=stamp,
        privacy_mode=mode,
    )
    assert outputs["event"] == legacy.events
    assert outputs["quarantine"] == legacy.quarantine
    assert result.time == legacy.time
    assert result.privacy == legacy.privacy
    assert result.read == legacy.read
    assert result.mapped_by_code == legacy.mapped_by_code
    assert set(outputs["duplicate"]) == {
        (k, n) for k, lines in legacy.duplicates.items() for n in lines
    }


def test_budget_returns_only_prefix() -> None:
    data = b'{"Channel":"Security","EventID":1}\n{"Channel":"Security","EventID":2}'
    seen: list[str] = []
    with pytest.raises(StateLimitError, match="unique"):
        stream_windows_ndjson(
            io.BytesIO(data), lambda k, v: seen.append(k), source="s", tenant_id="t", max_unique=1
        )
    assert seen == ["event"]


def test_sink_failure_propagates() -> None:
    def fail(kind: str, value: object) -> None:
        raise OSError("sink unavailable")

    with pytest.raises(OSError, match="sink unavailable"):
        stream_windows_ndjson(io.BytesIO(b"{"), fail, source="s", tenant_id="t")


def test_offset_budget_precedes_emission() -> None:
    row = (
        b'{"EventID":1,"Channel":"Security","Hostname":"h"'
        + b',"UtcTime":"2020-01-01 01:00:00","EventTime":"2020-01-01 02:00:00"}\n'
    )
    seen: list[str] = []
    with pytest.raises(StateLimitError, match="offset"):
        stream_windows_ndjson(
            io.BytesIO(row * 2),
            lambda k, v: seen.append(k),
            source="s",
            tenant_id="t",
            max_time_samples=1,
        )
    assert not seen


def test_empty_and_invalid_budget() -> None:
    stream = io.BytesIO()
    result = stream_windows_ndjson(stream, lambda k, v: None, source="s", tenant_id="t")
    assert result.events == result.quarantine == result.duplicates == 0
    with pytest.raises(ValueError, match="positive"):
        stream_windows_ndjson(stream, lambda k, v: None, source="s", tenant_id="t", max_unique=0)
