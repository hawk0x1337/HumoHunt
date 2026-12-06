import ctypes
import json
import runpy
import tempfile
import threading
import time
from pathlib import Path
from threading import Event, Thread

from humohunt.privacy import PrivacyMode
from humohunt.sensor import POSITIONS, supervise


def benchmark(rate, seconds, share, pause):
    channels = list(POSITIONS)
    fixture = runpy.run_path("tests/test_sensor.py")["XML"]
    sysmon = (
        fixture.replace("Security-Auditing", "Sysmon")
        .replace(">Security<", f">{channels[1]}<")
        .replace(">4688<", ">1<")
        .replace("NewProcessId", "ProcessId")
        .replace("NewProcessName", "Image")
    )
    counts = {c: [0] * 10001 for c in channels}
    snapshots = []
    finished = Event()
    start = time.perf_counter()
    cpu = time.process_time()

    def resources():
        while True:
            buffer = ctypes.create_string_buffer(8 + 8 * ctypes.sizeof(ctypes.c_size_t))
            ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(-1), buffer, len(buffer))
            handles = ctypes.c_ulong()
            ctypes.windll.kernel32.GetProcessHandleCount(ctypes.c_void_p(-1), ctypes.byref(handles))

            snapshots.append(
                [
                    round(time.perf_counter() - start, 3),
                    ctypes.c_size_t.from_buffer(buffer, 8).value,
                    ctypes.c_size_t.from_buffer(buffer, 8 + ctypes.sizeof(ctypes.c_size_t)).value,
                    handles.value,
                    threading.active_count(),
                ]
            )
            if finished.wait(30):
                break

    def feed(channel, position, stop):
        side = channels.index(channel)
        for i in range(rate * seconds):
            if (i % 100 < share) != (side == 0):
                continue
            time.sleep(max(0, start + i / rate - time.perf_counter()))
            yield (fixture if side == 0 else sysmon).replace(">42<", f">{i + 1}<"), str(i)

    def sink(item):
        ms = int(1000 * (time.perf_counter() - start - (item["record_id"] - 1) / rate))
        counts[item["channel"]][min(10000, max(0, ms))] += 1
        if pause:
            time.sleep(pause)

    monitor = Thread(target=resources)
    monitor.start()
    try:
        with tempfile.TemporaryDirectory(dir=".") as directory:
            reports = supervise(
                channels,
                Path(directory),
                PrivacyMode.STRICT,
                Event(),
                sink,
                checkpoint_every=32,
                source=feed,
            )
            leftovers = sum(p.suffix != ".bookmark" for p in Path(directory).iterdir())
    finally:
        finished.set()
        monitor.join()

    def quantiles(bins):
        pending = [0.5, 0.95, 0.99]
        result = []
        total = sum(bins)
        current = 0
        for ms, n in enumerate(bins):
            current += n
            while pending and current >= total * pending[0]:
                result.append(ms)
                pending.pop(0)
        return result

    return {
        "rate": rate,
        "seconds": seconds,
        "share": share,
        "pause": pause,
        "wall": time.perf_counter() - start,
        "cpu": time.process_time() - cpu,
        "reports": reports,
        "latency_ms": {c: quantiles(b) for c, b in counts.items()},
        "snapshots": snapshots,
        "temporary_leftovers": leftovers,
    }


SUSTAINED_SECONDS = 900

if __name__ == "__main__":
    import sys

    seconds = int(sys.argv[1])
    results = (
        [benchmark(250, seconds, 50, 0)]
        if seconds >= SUSTAINED_SECONDS
        else [
            benchmark(250, seconds, s, p)
            for s, p in [(50, 0), (90, 0), (99, 0), (99, 0.002)]
            for _ in range(2)
        ]
    )
    print(json.dumps(results, indent=2))  # noqa: T201
