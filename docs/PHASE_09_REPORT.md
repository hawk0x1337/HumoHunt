# Phase 09 Entity Context and Baseline Engine

A vendor-neutral SQLite historical context store implements tenant-scoped profiles, incremental bounded window records, reviewed candidate promotion, recovery, aging, and conservative assessment. It reuses Evidence v1 and Phase 08 feature extraction with no change to the evidence spool, detectors or behavioral engine.

The eight independent determinate count scenarios have four expected and four deviation outcomes, with zero false positives and zero false negatives relative to their synthetic threshold labels. They include both upper and lower deviations and varied reference spreads. Separate insufficient-history outcomes cover cold start and staleness. Uncertain clock, duplicate and out-of-order submissions are evaluated separately from the binary scenario count. The fixtures do not establish production accuracy.

Phase 06 remains PARTIAL. Lightweight packaging, native Windows delivery and handle lifecycle, real external storage, hard physical quota qualification and HUMO-001 remain production release gates. Phase 10 has not started.
See BASELINE_BENCHMARK_REPORT.md for the 1k/10k/100k measurements, independent recovery, saturation, combined throughput and paced 250/1000 EPS runs.
Final available suite: 326 passed, 0 failed, 0 skipped, 4 known native/storage cases deselected. All 17 targeted context cases, Ruff lint and format, mypy, independent import and CLI smoke checks passed. Phase 09 PASS for the supported offline contract. Engineering readiness for Phase 10 READY. Production NOT READY.
