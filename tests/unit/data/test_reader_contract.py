import hashlib
import io
import sys

import pytest

from humohunt.data.model import QuarantineRecord
from humohunt.data.ndjson import ParsedLine, ReadStats, iter_ndjson


def test_invalid_limit_preserves_stream() -> None:
    stream = io.BytesIO(b"{}")
    with pytest.raises(ValueError, match="positive"):
        list(iter_ndjson(stream, "fixture", ReadStats(), max_line_bytes=-1))
    assert stream.tell() == 0


def test_mixed_encoding_damage() -> None:
    stats = ReadStats()
    (item,) = iter_ndjson(io.BytesIO(b'{"v":"\xef\xbf\xbd\xff"}'), "fixture", stats)
    assert isinstance(item, ParsedLine)
    assert item.record.decode_errors
    assert stats.decode_errors == 1


def test_integer_conversion_failure_preserves_next_record() -> None:
    limit = sys.get_int_max_str_digits()
    if not limit:
        pytest.skip("interpreter integer conversion limit disabled")
    stream = io.BytesIO(b'{"n":' + b"1" * (limit + 1) + b"}\n{}")
    first, second = iter_ndjson(stream, "fixture", ReadStats())
    assert isinstance(first, QuarantineRecord)
    assert isinstance(second, ParsedLine)
    assert second.record.line_no == 2


def test_quarantine_hash_covers_whole_payload_across_chunk_boundaries() -> None:
    for size in range(5, 19):
        payload = b"x" * size
        for ending in (b"", b"\n", b"\r\n"):
            (item,) = iter_ndjson(
                io.BytesIO(payload + ending), "fixture", ReadStats(), max_line_bytes=4
            )
            assert isinstance(item, QuarantineRecord)
            assert item.raw_sha256 == hashlib.sha256(payload).hexdigest()


def test_payload_at_limit_accepts_crlf() -> None:
    (item,) = iter_ndjson(io.BytesIO(b"{}\r\n"), "fixture", ReadStats(), max_line_bytes=2)
    assert isinstance(item, ParsedLine)
