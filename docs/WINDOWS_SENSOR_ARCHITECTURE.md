# Windows Sensor Architecture

ADR 04. Use the local Windows Event Log pull API through ctypes. This keeps the Python deployment and reuses the existing OCSF mapper. pywin32 would add a binary dependency. A native C++ helper would add a separate executable and manual resource ownership. Rust would improve memory safety in helper code but still require Windows FFI and a second build and deployment pipeline. Throughput differences between these designs have not been measured.

EvtSubscribe selects future events or resumes strictly after a bookmark. EvtNext retrieves one handle. EvtRender uses a size probe and a 256 KiB allocation ceiling. EvtUpdateBookmark produces the next position. EvtClose and CloseHandle release resources. EvtQuery is appropriate for finite historical queries and is outside this collector.

- [Microsoft subscription API](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtsubscribe)
- [Microsoft bookmark API](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtcreatebookmark)
Phase 04.1 maintains one channel per process. Independent processes require separate channel checkpoint names and independent sinks. See LIVE_PROCESSING_CONTRACT.md for batch replay.
Phase 04.2 adds a bounded two-worker foreground supervisor. See PHASE_04_2_REPORT.md.
Phase 04.3 exposes bounded live worker status via the supervise callback and sensor collect --live-status. See PHASE_04_QUALIFICATION.md.
