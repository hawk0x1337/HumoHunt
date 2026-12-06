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

from humohunt.data.model import QuarantineReason, QuarantineRecord, RawRecord

DEFAULT_MAX_LINE_BYTES = 1 << 20  # 1 MiB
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


def _read_bounded_line(stream: IO[bytes], limit: int) -> tuple[bytes, str | None] | None:
    """Return payload or a bounded prefix and the digest of the entire oversized payload."""
    data = stream.readline(limit + 2)
    if not data:
        return None
    payload = data.removesuffix(b"\n").removesuffix(b"\r")
    if len(payload) <= limit:
        return payload, None
    digest = hashlib.sha256()
    chunk = data
    while not chunk.endswith(b"\n"):
        following = stream.readline(limit)
        if not following:
            break
        if following == b"\n":
            break
        digest.update(chunk)
        chunk = following
    digest.update(chunk.removesuffix(b"\n").removesuffix(b"\r"))
    return data[:limit], digest.hexdigest()


def iter_ndjson(
    stream: IO[bytes],
    source: str,
    stats: ReadStats,
    *,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
) -> Iterator[ParsedLine | QuarantineRecord]:
    if max_line_bytes < 1:
        raise ValueError("max_line_bytes must be positive")
    line_no = 0
    while (item := _read_bounded_line(stream, max_line_bytes)) is not None:
        line_no += 1
        stats.lines += 1
        data, oversize_digest = item
        raw_sha = oversize_digest or hashlib.sha256(data).hexdigest()
        if oversize_digest is not None:
            stats.quarantine(QuarantineReason.OVERSIZE)
            yield QuarantineRecord(
                source=source, line_no=line_no, reason=QuarantineReason.OVERSIZE,
                detail=f"line exceeds {max_line_bytes} bytes", raw_sha256=raw_sha,
                raw_excerpt="",
            )  # fmt: skip
            continue
        if not data.strip():
            stats.blank += 1
            continue
        try:
            text = data.decode("utf-8")
            decode_errors = False
        except UnicodeDecodeError:
            text = data.decode("utf-8", errors="replace")
            decode_errors = True
            stats.decode_errors += 1
        try:
            obj = json.loads(text)
        except (ValueError, RecursionError) as exc:
            stats.quarantine(QuarantineReason.INVALID_JSON)
            yield QuarantineRecord(
                source=source, line_no=line_no, reason=QuarantineReason.INVALID_JSON,
                detail=type(exc).__name__, raw_sha256=raw_sha, raw_excerpt="",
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
                raw_sha256=raw_sha, raw_excerpt="",
            )  # fmt: skip
            continue
        stats.records += 1
        yield ParsedLine(
            RawRecord(source=source, line_no=line_no, raw=text, raw_sha256=raw_sha,
                      decode_errors=decode_errors),
            obj,
        )  # fmt: skip
