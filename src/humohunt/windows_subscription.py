"""Local Windows Event Log pull subscriptions with one outstanding event."""

from collections.abc import Callable, Generator
from contextlib import ExitStack
from ctypes import WinDLL, byref, create_unicode_buffer, get_last_error
from ctypes.wintypes import BOOL, DWORD, HANDLE, LPCWSTR, LPVOID
from threading import Event
from typing import Any

CHANNELS = {
    "Microsoft-Windows-Sysmon/Operational": (1, 3, 5, 10, 11, 22),
    "Security": (1102, 4624, 4625, 4688, 4689),
}
INSUFFICIENT_BUFFER = 122
MAX_XML_BYTES = 256 * 1024


class SourceError(RuntimeError):
    def __init__(self, code: int) -> None:
        super().__init__(f"win_event_error_{code}")
        self.code = code


def subscribe(
    channel: str, checkpoint: str | None, stop: Event, *,
    attached: Callable[[], object] | None = None,
) -> Generator[tuple[str | None, str], None, None]:
    """Yield XML and bookmark pairs. Closing the iterator releases native handles."""
    ids = CHANNELS[channel]
    api = WinDLL("wevtapi", use_last_error=True)
    kernel = WinDLL("kernel32", use_last_error=True)
    signatures = (
        (
            api.EvtSubscribe,
            HANDLE,
            (HANDLE, HANDLE, LPCWSTR, LPCWSTR, HANDLE, LPVOID, LPVOID, DWORD),
        ),
        (api.EvtNext, BOOL, (HANDLE, DWORD, LPVOID, DWORD, DWORD, LPVOID)),
        (api.EvtRender, BOOL, (HANDLE, HANDLE, DWORD, DWORD, LPVOID, LPVOID, LPVOID)),
        (api.EvtCreateBookmark, HANDLE, (LPCWSTR,)),
        (api.EvtUpdateBookmark, BOOL, (HANDLE, HANDLE)),
        (api.EvtClose, BOOL, (HANDLE,)),
        (kernel.CreateEventW, HANDLE, (LPVOID, BOOL, BOOL, LPCWSTR)),
        (kernel.CloseHandle, BOOL, (HANDLE,)),
    )
    for function, result, arguments in signatures:
        function.restype = result
        function.argtypes = arguments

    def checked(value: Any) -> Any:
        if not value:
            raise SourceError(get_last_error())
        return value

    def render(handle: Any, flag: int) -> str | None:
        size, properties = DWORD(), DWORD()
        if (
            not api.EvtRender(None, handle, flag, 0, None, byref(size), byref(properties))
            and get_last_error() != INSUFFICIENT_BUFFER
        ):
            raise SourceError(get_last_error())
        if not 0 < size.value <= MAX_XML_BYTES:
            return None
        buffer = create_unicode_buffer(size.value // 2)
        checked(api.EvtRender(None, handle, flag, size, buffer, byref(size), byref(properties)))
        return buffer.value

    with ExitStack() as cleanup:
        signal = checked(kernel.CreateEventW(None, False, False, None))
        cleanup.callback(kernel.CloseHandle, signal)
        bookmark = checked(api.EvtCreateBookmark(checkpoint))
        cleanup.callback(api.EvtClose, bookmark)
        predicate = " or ".join(f"EventID={code}" for code in ids)
        flags = (3 if checkpoint else 1) | 0x10000
        subscription = checked(
            api.EvtSubscribe(
                None,
                signal,
                channel,
                f"*[System[({predicate})]]",
                bookmark if checkpoint else None,
                None,
                None,
                flags,
            )
        )
        cleanup.callback(api.EvtClose, subscription)
        if attached is not None:
            attached()
        while not stop.is_set():
            handle, returned = HANDLE(), DWORD()
            if not api.EvtNext(subscription, 1, byref(handle), 250, 0, byref(returned)):
                code = get_last_error()
                if code in (259, 1460):
                    stop.wait(0.1)
                    continue
                raise SourceError(code)
            try:
                xml = render(handle, 1)
                checked(api.EvtUpdateBookmark(bookmark, handle))
                position = render(bookmark, 2)
                if position is None:
                    raise SourceError(122)
            finally:
                api.EvtClose(handle)
            yield xml, position
