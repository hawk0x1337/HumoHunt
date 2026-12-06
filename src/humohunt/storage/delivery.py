"""Bounded delivery attempts for a registered destination."""

import math
import random
from dataclasses import dataclass
from threading import Event

from humohunt.storage.contract import MAX_BATCH, DeliverySink, EvidenceStore, StorageError


@dataclass(frozen=True)
class DeliveryResult:
    attempts: int
    acknowledged: int
    status: str


def deliver(  # noqa: PLR0912
    store: EvidenceStore,
    consumer: str,
    sink: DeliverySink,
    stop: Event,
    *,
    limit: int = 32,
    attempts: int = 4,
    initial_delay: float = 0.25,
    max_delay: float = 5.0,
) -> DeliveryResult:
    """Drain at most one initial batch. Retry only items without committed acknowledgments."""
    if type(limit) is not int or not 1 <= limit <= MAX_BATCH:
        raise StorageError("invalid_batch_limit")
    if not 1 <= attempts <= 8 or type(attempts) is not int:  # noqa: PLR2004
        raise StorageError("invalid_retry_limit")
    if not math.isfinite(max_delay) or not 0 < initial_delay <= max_delay <= 60:  # noqa: PLR2004
        raise StorageError("invalid_retry_delay")
    if stop.is_set():
        return DeliveryResult(0, 0, "stopped")
    pending = store.pending(consumer, limit=limit)
    if not pending:
        return DeliveryResult(0, 0, "empty")
    acknowledged = 0
    for attempt in range(1, attempts + 1):
        try:
            sequences = sink(tuple(pending))
        except StorageError as exc:
            if not exc.retryable:
                raise
        else:
            offered = {item.sequence for item in pending}
            if len(sequences) > len(pending) or any(
                type(seq) is not int or seq not in offered for seq in sequences
            ):
                raise StorageError("invalid_sink_acknowledgment")
            confirmed = set(sequences)
            if confirmed:
                store.acknowledge(consumer, sorted(confirmed))
                acknowledged += len(confirmed)
                pending = [item for item in pending if item.sequence not in confirmed]
                if not pending:
                    return DeliveryResult(attempt, acknowledged, "delivered")
        if stop.is_set():
            return DeliveryResult(attempt, acknowledged, "stopped")
        if attempt < attempts:
            delay = min(max_delay, initial_delay * 2 ** (attempt - 1))
            if stop.wait(random.uniform(delay / 2, delay)):  # noqa: S311 - retry jitter
                return DeliveryResult(attempt, acknowledged, "stopped")
    return DeliveryResult(attempts, acknowledged, "retry_exhausted")
