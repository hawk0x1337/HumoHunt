# Hypothesis lifecycle and replay

An admitted candidate is READY_FOR_PLANNING when its required observation kinds have qualified local context. Missing or unsuitable observations yield PENDING_EVIDENCE. A missing required source yields DEFERRED. Eligibility remains scoped to planning. Lifecycle has no confirmed-compromise state.

New qualified context can update an equivalent active candidate, merge distinct supporting references and satisfy requirements. Converged retries return DUPLICATE without advancing the revision. Scope, proposition subtype, policy or window changes form a distinct candidate. Operator INVALIDATED and SUPERSEDED transitions are explicit. Terminal records prevent reactivation until their anchor-relative expiration. Expired records move into bounded history. Objective-driven hypotheses remain distinct from evidence-driven groups.

The engine requires nondecreasing explicit evaluation time. Age and expiry guards prevent old observations from generating fresh copies after their eligibility window. Default bounds are 2,048 tracked candidates per engine and tenant, 64 per entity, 12 candidates per input, 16 references per support class, four requirements per candidate, 4,096 pending executable requirements and 128 historical versions. Additional context references are bounded per requirement. Per-engine tenant bounds assume a single engine instance per tenant. Capacity rejection is explicit; existing state is retained.

Restart discards in-memory state. Semantic recovery uses ordered replay from independently retained evidence, approved snapshots, and caller-recorded operator transitions. There is no automatic persistence, spool acknowledgment or storage allocation in this phase.
