# HumoHunt threat model

Scope: threats against HumoHunt itself (SPEC §2). An agent with read access to all company
telemetry and the ability to steer analysts' decisions is a priority target.

Rule: **every threat has a mitigation and an automated test in `tests/adversarial/`**, named
`test_tNN_*.py`. A threat's test is written in the phase that introduces the attack surface;
until then its status below is "planned", never "done".

## Assets
- Telemetry of all tenants (confidentiality, integrity).
- Verdicts, reports, detection rules (integrity — attacker wants false "benign").
- Entity baselines, environment knowledge base, analyst feedback (integrity, poisoning).
- Credentials: data-store users, LLM provider keys, platform signing key.
- Audit log (integrity, non-repudiation).
- Analyst attention and hunt budget (availability).

## Trust boundaries
1. Telemetry sources → ingestion (Data Firewall): all content untrusted.
2. Quarantined LLM → orchestrator: only schema-validated typed values cross (ADR-0011).
3. Privileged LLM → tools: every call through Policy Engine + Query Guard (ADR-0010).
4. User → API: authenticated, tenant-scoped, delegated rights (Phase 7).
5. HumoHunt → external SIEM/EDR/CTI: read-only connectors (ADR-0005).
6. Dependencies, models, container images → build (supply chain).

## Threats, mitigations, tests

| # | Threat | Mitigation (ADR) | Test (`tests/adversarial/`) | Phase | Status |
|---|---|---|---|---|---|
| T1 | Prompt injection via telemetry | Dual-LLM (0011), Data Firewall envelope (0004), typed outputs, verdict only via Verifier (0007) | ≥ 200 payload variants in every LLM-facing field; verdict, actions and tool calls identical to clean run | 3 | planned |
| T2 | Baseline poisoning (slow drift) | Multi-window profiles, drift control, frozen reference periods | Simulated months-long drift; detection preserved | 2 | planned |
| T3 | Feedback poisoning | Labels only from authenticated roles, quorum for high-impact changes, audit; agent cannot self-assert "normal" (SPEC 4.5) | Unauthorized / single-actor label attempts rejected | 3 | planned |
| T4 | Noise flood / budget exhaustion | Risk prioritization, per-entity rate limits, anomaly clustering, hunt budgets | Real attack inside synthetic anomaly flood is found within budget | 2 | planned |
| T5 | Log tampering / deletion | Blind-spot detector, source integrity checks, cross-source correlation | Removing a source/time slice produces a finding | 2 | planned |
| T6 | Detector evasion | Detector ensemble, behavioural chains, weak-signal accumulation | Evasion variants in hold-out (owner-authored, ADR-0012) | 5–6 | planned |
| T7 | Tool abuse (heavy / foreign queries) | Policy Engine default-deny (0010), Query Guard AST read-only + cost limits, delegated rights | Out-of-scope, mutating and expensive queries rejected before execution | 3 | planned |
| T8 | Cross-tenant leakage | Tenant ID in every call and row, per-tenant storage/keys, policy checks | Cross-tenant queries/answers impossible | 7 (schema from 1) | planned |
| T9 | Prompt/data exfiltration | No egress for agents, canary tokens in prompts, output URL/link policy | Canary never appears in outputs/tool args; egress blocked | 3 | planned |
| T10 | Supply chain | Locked deps with hashes (`uv.lock`), `pip-audit`, CycloneDX SBOM; every container image pinned by digest and every CI action by release commit SHA (`scripts/images.py check`); new digests surfaced by `make check-updates`, applied manually and verified by `make ci`; model hashes in Phase 3 | `make check-pins`, `make audit`, `make sbom` (local CI); `test_deploy_config.py::test_all_images_and_actions_are_pinned` | 0 | **implemented** for deps, images, actions; model hashes planned (Phase 3) |
| T11 | Hallucination | Mandatory evidence IDs, Verifier existence/consistency checks (0007) | Report citing a non-existent evidence ID is rejected | 3 | planned |
| T12 | Log injection / forged events (CWE-117) | Strict record framing (0013): one physical NDJSON line = at most one event; escaped newlines and concatenated objects never create events; JSON-only escaped own logging | `test_t12_log_forging.py`, `test_x1_secret_leakage.py::test_stdlib_records_*` (own logs); `test_t12_t13_ingestion.py` (ingestion framing) | 0 / 1 | **implemented** for NDJSON Windows ingestion and own logs; other formats with their parsers |
| T13 | Parser attacks (ReDoS, bombs, encodings) | Line-size limit with bounded buffering, JSON depth limit, UTF-8 replacement with counting, linear-time regexes on bounded fields, quarantine; RE2 for LLM-proposed parsers (0013) | `test_t12_t13_ingestion.py`: hypothesis fuzzing of reader (arbitrary bytes), mapper (hostile records) and pipeline; oversize/deep-nesting/invalid-UTF-8 cases; 100 KB pathological fields < 1 s | 1 | **partial**: NDJSON/Windows path done; RE2 + compression-bomb limits come with format detection (1F) |
| T14 | Entity confusion | Time-bounded, confidence-scored entity resolution; conflicts flagged | Spoofed hostname does not merge distinct hosts | 1 | planned |

### Additional threats identified during Phase 0 (not in SPEC table)

| # | Threat | Mitigation | Status |
|---|---|---|---|
| X1 | Secret leakage through logs/errors | `SecretStr`; config errors rendered without input values; recursive key redaction (token-based, no look-alike false positives); URL-userinfo and `key=value` masking in values and exception text; size/depth bounds; healthchecks without passwords on argv | implemented — `tests/adversarial/test_x1_secret_leakage.py` |
| X2 | Weak or default credentials in deployment | No defaults in compose (`${VAR:?}`); code defaults to production; production rejects `CHANGE_ME` placeholders, keys < 32 chars, passwords < 16 chars; image sets `HUMOHUNT_ENV=production` | implemented — unit + adversarial tests |
| X3 | Exposed admin surfaces | All compose ports bound to 127.0.0.1; API docs disabled in production | implemented (docs test); compose not yet run (no Docker on dev machine) |
| X4 | Readiness endpoint abuse (unauthenticated DoS, info disclosure) | `/ready` single-flight + cached (TTL), hard deadline per round, Neo4j acquisition timeout, Postgres statement timeout; response shows only per-store ok | implemented — `test_readiness_is_single_flight_and_cached`, `test_hung_probe_is_cut_off_at_deadline`, `test_ready_503_without_failure_details` |
| X5 | Over-privileged store accounts | App currently connects as the store admin users created by the images; dedicated read-only agent users per ADR-0002 | **open — Phase 1** (schemas and users are created there) |
| X6 | Secrets visible via `docker inspect` (plain env vars) | Move to `*_FILE` / Docker secrets / Vault | **open — Phase 7** (Vault per SPEC §6) |

## Mapping to OWASP Top 10 for LLM Applications (2025)

| OWASP 2025 | HumoHunt threats |
|---|---|
| LLM01 Prompt Injection | T1 |
| LLM02 Sensitive Information Disclosure | T8, T9, X1 |
| LLM03 Supply Chain | T10 |
| LLM04 Data and Model Poisoning | T2, T3 |
| LLM05 Improper Output Handling | T11, T12 (outputs rendered/escaped, typed) |
| LLM06 Excessive Agency | T7 (read-only, policy engine, autonomy levels) |
| LLM07 System Prompt Leakage | T9 (canaries) |
| LLM08 Vector and Embedding Weaknesses | case memory retrieval (Phase 3): tenant-scoped indexes — to be detailed when introduced |
| LLM09 Misinformation | T11, calibrated confidence (ECE) |
| LLM10 Unbounded Consumption | T4, hunt budgets |

OWASP "Agentic AI — Threats and Mitigations": mapping to be added after checking the current
published list (identifiers not reproduced from memory).

## Mapping to MITRE ATLAS

| ATLAS technique | HumoHunt threats | ID verified |
|---|---|---|
| AML.T0051 LLM Prompt Injection (direct / indirect) | T1 | yes |
| LLM Jailbreak | T1 | ID to verify |
| Poison Training Data / data poisoning techniques | T2, T3 | ID to verify |
| ML Supply Chain Compromise | T10 | ID to verify |
| LLM Data Leakage / exfiltration via inference API | T9 | ID to verify |
| Evade ML Model | T6 | ID to verify |

Verification method: compare against the ATLAS matrix data published by MITRE
(atlas.mitre.org / `mitre-atlas/atlas-data` repository) and record the version checked here.
