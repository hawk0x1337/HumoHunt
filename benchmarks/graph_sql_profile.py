"""Opt-in SQLite instrumentation. Keep profiling runs separate from throughput runs."""

import sqlite3
from collections import Counter
from contextlib import closing, suppress
from pathlib import Path
from time import perf_counter_ns, process_time_ns
from typing import Any

_connect = sqlite3.connect


class JournalConnection(sqlite3.Connection):
    journal: Path
    max_journal: int = 0

    def commit(self) -> None:
        with suppress(FileNotFoundError):
            self.max_journal = max(self.max_journal, self.journal.stat().st_size)
        super().commit()


class ProfileConnection(JournalConnection):
    def execute(self, sql: str, parameters: Any = (), /) -> sqlite3.Cursor:
        started = perf_counter_ns()
        cpu = process_time_ns()
        try:
            return super().execute(sql, parameters)
        finally:
            self._record(sql, started, cpu)

    def executemany(self, sql: str, parameters: Any, /) -> sqlite3.Cursor:
        started = perf_counter_ns()
        cpu = process_time_ns()
        try:
            return super().executemany(sql, parameters)
        finally:
            self._record(sql, started, cpu)

    def _record(self, sql: str, started: int, cpu: int) -> None:
        kind = " ".join(sql.split()[:4])
        STATS[kind + " calls"] += 1
        STATS[kind + " wall_ns"] += perf_counter_ns() - started
        STATS[kind + " cpu_ns"] += process_time_ns() - cpu

    def commit(self) -> None:
        started = perf_counter_ns()
        cpu = process_time_ns()
        try:
            super().commit()
        finally:
            self._record("commit", started, cpu)


STATS: Counter[str] = Counter()


def connect(path: Path, **kwargs: Any) -> ProfileConnection:
    connection = _connect(path, factory=ProfileConnection, **kwargs)
    connection.journal = path.with_name(path.name + "-journal")
    connection.set_trace_callback(_trace)
    return connection


def connect_journal(path: Path, **kwargs: Any) -> JournalConnection:
    connection = _connect(path, factory=JournalConnection, **kwargs)
    connection.journal = path.with_name(path.name + "-journal")
    return connection


def _trace(statement: str) -> None:
    # SQLite presents trigger executions as additional trace callbacks of the parent.
    STATS["sqlite_trace_callbacks"] += 1


def allocation(path: Path) -> dict[str, int]:
    with closing(_connect(path)) as connection:
        try:
            return dict(connection.execute("SELECT name,sum(pgsize) FROM dbstat GROUP BY name"))
        except sqlite3.OperationalError:
            return {}
