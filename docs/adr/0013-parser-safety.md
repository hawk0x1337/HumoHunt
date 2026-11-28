# ADR-0013: Parser safety for untrusted log input

- Status: Accepted (2026-11-28)
- Implements: SPEC 3.5; threats T12, T13

## Context
Parsers consume attacker-controlled bytes: catastrophic-backtracking regexes (ReDoS), huge fields,
compression bombs, invalid encodings and record-splitting tricks are realistic attacks against
the ingestion layer itself.

## Decision
1. **Regex engine.** Patterns applied to untrusted data — and every LLM-proposed parser — use a
   linear-time engine (RE2 via its Python binding; package and API confirmed in Phase 1 before
   use). Python `re` is allowed only for trusted, constant patterns reviewed in code and covered
   by a ReDoS test. Patterns needing backreferences/lookaround are rejected.
2. **Hard limits** (configurable, enforced before parsing): record size, field size, nesting
   depth, fields per record, decompressed size and ratio, recursion depth of deobfuscation,
   per-record CPU time budget.
3. **Record framing** is done by the transport format (length/newline/JSON boundaries) before
   field parsing; one input record yields at most one parsed event unless the format defines
   multiple, and embedded newlines never create new events (T12).
4. **Encodings:** decode with explicit charset detection and `errors="replace"`, keep the raw
   bytes and their hash; invalid sequences are counted as a metric.
5. **Quarantine, not loss:** anything rejected by limits or parsing goes to quarantine with reason.
6. **Fuzzing:** every parser has property-based tests (hypothesis) asserting: no crash outside the
   declared exception type, bounded time, bounded output size. Coverage-guided fuzzing
   (atheris) runs as a scheduled CI job when Phase 1 parsers exist.
7. **LLM-proposed parsers** are data, not code: Grok/RE2 patterns only (never Python), validated on
   a sample for coverage and field correctness, ReDoS-free by construction, versioned, and enabled
   only after tests pass.

## Consequences
- Some legitimate regex features are unavailable; parsers are written to fit RE2.
- Slight CPU overhead for limit checks; measured in Phase 1.5 benchmarks.
