"""
Bounded NDJSON framing (threats T12, T13).

Framing rules:
- exactly one record per physical line (``\\n``; a trailing ``\\r`` is stripped). JSON strings
  cannot contain raw newlines, so a record can never be split into several events, and text that
  only *looks* like several JSON objects on one line is a single invalid record, not several events;
- lines longer than ``max_line_bytes`` are quarantined unparsed (the reader never buffers more
  than the limit for a line: the rest of an oversize line is skipped in chunks);
- bytes are decoded as UTF-8 with replacement; the flag is kept so decode damage is measurable;
- blank lines are skipped and counted.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import IO, Any

from huntagent.data.model import QuarantineReason, QuarantineRecord, RawRecord

DEFAULT_MAX_LINE_BYTES = 1 << 20  # 1 MiB
MAX_EXCERPT = 512
MAX_JSON_DEPTH = 32


@dataclass
class ReadStats:
    lines: int = 0
    blank: int = 0
    records: int = 0
    quarantined: int = 0
    decode_errors: int = 0
    reasons: dict[str, int] = field(default_factory=dict)

    def quarantine(self, reason: QuarantineReason) -> None:
        self.quarantined += 1
        self.reasons[reason.value] = self.reasons.get(reason.value, 0) + 1


@dataclass(frozen=True)
class ParsedLine:
    record: RawRecord
    obj: dict[str, Any]


def _excerpt(text: str) -> str:
    return text if len(text) <= MAX_EXCERPT else text[:MAX_EXCERPT] + "...[truncated]"


def _depth_ok(value: Any, limit: int = MAX_JSON_DEPTH) -> bool:
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > limit:
            return False
        if isinstance(node, dict):
            stack.extend((v, depth + 1) for v in node.values())
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in node)
    return True


def _read_bounded_line(stream: IO[bytes], limit: int) -> tuple[bytes, bool] | None:
    """Returns (line_without_newline, oversize) or None at EOF. Never buffers more than limit+1."""
    data = stream.readline(limit + 1)
    if not data:
        return None
    if data.endswith(b"\n") or len(data) <= limit:
        return data.rstrip(b"\n"), False
    # Oversize: discard the remainder of the physical line in bounded chunks.
    while True:
        chunk = stream.readline(limit)
        if not chunk or chunk.endswith(b"\n"):
            break
    return data[:limit], True


def iter_ndjson(
    stream: IO[bytes],
    source: str,
    stats: ReadStats,
    *,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
) -> Iterator[ParsedLine | QuarantineRecord]:
    line_no = 0
    while (item := _read_bounded_line(stream, max_line_bytes)) is not None:
        line_no += 1
        stats.lines += 1
        data, oversize = item
        if data.endswith(b"\r"):
            data = data[:-1]
        raw_sha = hashlib.sha256(data).hexdigest()
        if oversize:
            stats.quarantine(QuarantineReason.OVERSIZE)
            yield QuarantineRecord(
                source=source, line_no=line_no, reason=QuarantineReason.OVERSIZE,
                detail=f"line exceeds {max_line_bytes} bytes", raw_sha256=raw_sha,
                raw_excerpt=_excerpt(data[:MAX_EXCERPT].decode("utf-8", errors="replace")),
            )  # fmt: skip
            continue
        if not data.strip():
            stats.blank += 1
            continue
        text = data.decode("utf-8", errors="replace")
        decode_errors = "�" in text and b"\xef\xbf\xbd" not in data
        if decode_errors:
            stats.decode_errors += 1
        try:
            obj = json.loads(text)
        except (json.JSONDecodeError, RecursionError) as exc:
            stats.quarantine(QuarantineReason.INVALID_JSON)
            yield QuarantineRecord(
                source=source, line_no=line_no, reason=QuarantineReason.INVALID_JSON,
                detail=type(exc).__name__, raw_sha256=raw_sha, raw_excerpt=_excerpt(text),
            )  # fmt: skip
            continue
        if not isinstance(obj, dict) or not _depth_ok(obj):
            reason = (
                QuarantineReason.NOT_AN_OBJECT
                if not isinstance(obj, dict)
                else QuarantineReason.BAD_FIELD_VALUE
            )
            stats.quarantine(reason)
            yield QuarantineRecord(
                source=source, line_no=line_no, reason=reason,
                detail="top-level JSON value is not an object or nests too deeply",
                raw_sha256=raw_sha, raw_excerpt=_excerpt(text),
            )  # fmt: skip
            continue
        stats.records += 1
        yield ParsedLine(
            RawRecord(source=source, line_no=line_no, raw=text, raw_sha256=raw_sha,
                      decode_errors=decode_errors),
            obj,
        )  # fmt: skip
