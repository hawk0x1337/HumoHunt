# Performance Budgets

These are provisional engineering targets. Qualification reports must identify the test hardware, Windows build, Python and dependency versions, enabled profile, privacy mode, event mix, checkpoint policy and sink behavior.

| Measure | Proposed target and qualification boundary |
|---|---|
| Lightweight working set | ≤60 MiB during the defined reference workload |
| Idle working set | ≤40 MiB where feasible, after startup settles |
| Idle CPU | ≤0.5% of one logical core, using process CPU time divided by elapsed time |
| Sustained input | 1,000 EPS with separate offered, acknowledged and committed counts |
| Burst input | 5,000 EPS. Record burst duration, backlog and drain time |
| Delivery latency | P99 ≤20 ms at 250 EPS, measured from scheduled arrival to the documented acknowledgment boundary |
| Startup | ≤2 seconds from process launch to readiness for configured input |
| Accounting | Zero unaccounted events in controlled qualification workloads |
| Final stability | 168 hours with periodic resource samples and documented health, restart and recovery outcomes |

Use a seeded mixed Windows telemetry fixture at 250 EPS as the initial lightweight latency and working-set reference. Run STANDARD and STRICT separately. Measure process working set, CPU, queue occupancy, disk use, threads and handles, acknowledgment latency and commits. Publish fixture mix, workload length and reproducible commands before interpreting pass/fail. Run native and synthetic trials separately.

The Phase 04.3 synthetic run achieved approximately 250 EPS for 15 minutes with a 44.76 MiB peak working set. It predates final live-status and shutdown changes and establishes no native, idle, startup, 1,000-EPS sustained, 5,000-EPS burst or 168-hour qualification. Preserve privacy, evidence and security invariants during every optimization.
Measure database and rollback-journal usage separately during spool qualification. Admission samples do not establish an absolute physical footprint.
Historical baseline qualification measures closed-window durable commit and replay recovery separately from Phase 08 evaluation. Profile and main-file limits are application limits. Journal and physical quotas are deployment-specific.

The optional evidence graph has its own durable-writer targets. Evaluate 1,500 durable EPS, a 120-second 1,000-EPS offer without growing backlog, at most 300 MiB of main-file allocation at the reference 100,000-event scale, batch P99 at most 100 ms and bounded query P99 at most 2 ms. Use the same 64-record batches, graph contents, durability and hardware for comparisons. Distinguish isolated and contended query latency. The graph does not run in the Lightweight Sensor profile. [Phase 11.1 results](PHASE_11_OPTIMIZATION_REPORT.md)
