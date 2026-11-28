"""
Structured logging (structlog) with secret redaction — one JSON object per line.

Both structlog loggers and stdlib loggers (uvicorn, database drivers) go through the same
processor chain, so every record is redacted, bounded and JSON-escaped (threat T12, CWE-117).

Redaction:
- keys whose name tokens denote credentials (``password``, ``db_password``, ``apiKey`` …) are
  masked at any nesting depth; look-alike keys (``passport``, ``bypass``) are not;
- credentials embedded in values are masked: URL userinfo (``scheme://user:pw@host``) and
  ``password=…``-style pairs — including inside formatted exception text;
- every string is truncated, containers are bounded in size and depth.
"""

from __future__ import annotations

import logging
import re
import sys
from collections.abc import Collection, Mapping, MutableMapping
from itertools import pairwise
from typing import Any

import structlog

REDACTED = "***REDACTED***"
MAX_VALUE_LENGTH = 2048
MAX_KEY_LENGTH = 128
MAX_ITEMS = 100
MAX_DEPTH = 6

# A key is sensitive if one of its tokens (split on _ - . and camelCase) is a credential word.
_SENSITIVE_TOKENS = frozenset(
    {
        "password", "passwd", "pwd", "passphrase", "secret", "token", "apikey", "privatekey",
        "authorization", "auth", "cookie", "credential", "credentials", "dsn", "sessionid",
    }
)  # fmt: skip
_TOKEN_SPLIT = re.compile(r"[_\-.\s]+|(?<=[a-z0-9])(?=[A-Z])")
_URL_USERINFO = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*://[^:/\s@]*:)[^@\s/]+@")
_INLINE_SECRET = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization)(\s*[=:]\s*)"
    r"(\"[^\"]*\"|'[^']*'|[^\s,;&\"']+)"
)


def _is_sensitive_key(key: str) -> bool:
    tokens = [t.lower() for t in _TOKEN_SPLIT.split(key) if t]
    joined_pairs = {a + b for a, b in pairwise(tokens)}  # api_key -> apikey
    return any(t in _SENSITIVE_TOKENS for t in tokens) or bool(joined_pairs & _SENSITIVE_TOKENS)


def _scrub_text(text: str) -> str:
    text = _URL_USERINFO.sub(rf"\1{REDACTED}@", text)
    text = _INLINE_SECRET.sub(rf"\1\2{REDACTED}", text)
    if len(text) > MAX_VALUE_LENGTH:
        text = text[:MAX_VALUE_LENGTH] + f"...[truncated {len(text) - MAX_VALUE_LENGTH}]"
    return text


def _sanitize_mapping(value: Mapping[Any, Any], depth: int) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for i, (k, v) in enumerate(value.items()):
        if i >= MAX_ITEMS:
            out["..."] = f"[{len(value) - MAX_ITEMS} more]"
            break
        key = str(k)[:MAX_KEY_LENGTH]
        out[key] = REDACTED if _is_sensitive_key(key) else _sanitize(v, depth + 1)
    return out


def _sanitize_collection(value: Collection[Any], depth: int) -> list[Any]:
    items = [_sanitize(v, depth + 1) for v in list(value)[:MAX_ITEMS]]
    if len(value) > MAX_ITEMS:
        items.append(f"[{len(value) - MAX_ITEMS} more]")
    return items


def _sanitize(value: Any, depth: int = 0) -> Any:
    """Recursively redacts and bounds any loggable value; unknown objects become scrubbed text."""
    if depth > MAX_DEPTH:
        return "[max depth]"
    if isinstance(value, Mapping):
        return _sanitize_mapping(value, depth)
    if isinstance(value, list | tuple | set | frozenset):
        return _sanitize_collection(value, depth)
    if value is None or isinstance(value, bool | int | float):
        return value
    text = (
        repr(bytes(value[: MAX_VALUE_LENGTH + 1]))
        if isinstance(value, bytes | bytearray)
        else str(value)
    )
    return _scrub_text(text)


def redact_sensitive(
    _logger: Any, _method: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    """structlog processor: redacts, bounds and stringifies the whole event recursively."""
    # ProcessorFormatter bookkeeping keys must keep their objects; they are removed before render.
    meta = {k: event_dict.pop(k) for k in _STRUCTLOG_META_KEYS if k in event_dict}
    sanitized = _sanitize(dict(event_dict))
    event_dict.clear()
    event_dict.update(sanitized)
    event_dict.update(meta)
    return event_dict


_STRUCTLOG_META_KEYS = ("_record", "_from_structlog")


def _shared_processors() -> list[structlog.typing.Processor]:
    return [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.format_exc_info,  # before redaction: exception text is scrubbed too
        redact_sensitive,
    ]


class _StdoutHandler(logging.StreamHandler):  # type: ignore[type-arg]  # stream type is dynamic
    """Writes to whatever ``sys.stdout`` is at emit time (survives stdout redirection)."""

    def __init__(self) -> None:
        super().__init__(sys.stdout)

    @property
    def stream(self) -> Any:
        return sys.stdout

    @stream.setter
    def stream(self, _value: Any) -> None:
        return


def configure_logging(level: str = "INFO", *, json: bool = True) -> None:
    """Configures structlog and routes all stdlib logging through the same chain."""
    log_level = logging.getLevelNamesMapping()[level.upper()]
    renderer: structlog.typing.Processor = (
        structlog.processors.JSONRenderer() if json else structlog.dev.ConsoleRenderer(colors=False)
    )
    structlog.configure(
        processors=[*_shared_processors(), renderer],
        wrapper_class=structlog.make_filtering_bound_logger(log_level),
        logger_factory=structlog.PrintLoggerFactory(file=sys.stdout),
        cache_logger_on_first_use=False,
    )

    handler = _StdoutHandler()
    handler.setFormatter(
        structlog.stdlib.ProcessorFormatter(
            foreign_pre_chain=[structlog.stdlib.add_logger_name, *_shared_processors()],
            processors=[structlog.stdlib.ProcessorFormatter.remove_processors_meta, renderer],
        )
    )
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(log_level)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uv_logger = logging.getLogger(name)
        uv_logger.handlers.clear()
        uv_logger.propagate = True


def get_logger(name: str) -> structlog.typing.FilteringBoundLogger:
    logger: structlog.typing.FilteringBoundLogger = structlog.get_logger(name)
    return logger
