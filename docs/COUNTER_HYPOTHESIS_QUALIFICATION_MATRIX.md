# Counter-hypothesis qualification matrix

The implementation exposes ten Hypothesis v1 profile values. The request's historical category covers both behavioral detection and historical deviation. Proactive hunting is an authorized entry route into an existing profile. The matrix exercises it separately through authentication.

Each row tests the original, two named alternatives, and the shared third alternative, a potentially security-relevant cause. Alternative wording below is abbreviated. The labels refer to synthetic independent reviews over real local fixture observations. They establish how the comparison handles reviewed directions. They establish no organizational approval or intent.

## Propositions and fixture anchors

| Scenario | Supported profile and original proposition | Two profile-specific alternatives | Real fixture anchor |
| --- | --- | --- | --- |
| interpreter | Interpreter. Could execution serve an authorized task? | Authorized automation. Wrong execution context. | Security 4688 interpreter observation |
| network | Network. Could an expected workload explain the connection? | Expected application traffic. Independent process and network observations. | Sysmon 3 network observation |
| auth | Authentication. Could expected account activity explain failures? | Expected account workflow. Separate account or session contexts. | Security 4625 authentication failure |
| access | Process access. Could an authorized tool explain access? | Diagnostic or endpoint tooling. Different process instance. | Sysmon 10 access observation |
| file | File creation. Could deployment or user activity explain the write? | Deployment automation. Expected application write. | Sysmon 11 file creation |
| audit | Audit log. Could authorized maintenance explain clearing? | Reviewed administration. Collection or retention limits. | Security 1102 clearing |
| baseline | Historical deviation. Could expected workload change explain deviation? | Historical change. Changed sampling or retention window. | Security 4625 with independently supplied baseline fixture |
| behavior | Behavior with detection. Does observed behavior warrant investigation? | Workload change. Visibility change. | Sysmon 3 burst with actual behavior and detection findings |
| sequence | Correlated sequence. Could authorized activity explain the sequence? | Coincidence. Routine automation. | Real interpreter/network correlation, with unresolved related-entity scope |
| intel | Intelligence context. Could local context explain the reviewed match? | Stale, conflicting or shared intelligence. Legitimate shared infrastructure. | Sysmon 22 DNS observation plus a pinned local intelligence generation |
| proactive | Authorized authentication objective. Could expected account activity explain failures? | Expected account workflow. Separate account or session contexts. | Security 4625 within the explicitly authorized window |

## Independent labels and observed outcomes

For every row with an accepted anchor, the first named alternative was labeled SUPPORT, the original CONTRADICTION, and the security-relevant alternative BOTH. The expected assessments were SUPPORTED, CONTRADICTED and MIXED_EVIDENCE. The second named alternative initially had only nondiscriminating evidence. A separate run gave it supporting and contradictory reviews. Where the anchor matched its discriminator, it became MIXED_EVIDENCE. Where no qualified discriminator existed, both reviews were rejected. Reversing receipt and review order and duplicating reviews preserved the original comparison. The no-source leg remained DEGRADED_CONTEXT and yielded no contradiction. The separate no-observation, nondegraded policy case returned INSUFFICIENT_EVIDENCE, and an observation without directional reviews returned UNRESOLVED.

| Scenario | Expected versus actual assessment and evidence handling | Follow-up capability and observed outcome | Remaining visibility | Verdict |
| --- | --- | --- | --- | --- |
| interpreter | Anchor-backed labels matched. Attribution reviews accepted only on the qualified execution origin. | Scoped execution context dispatched after graph availability. Unreviewed results remained nondiscriminating. | Independent snapshots and graph coverage | PASS |
| network | Anchor-backed labels matched. Competing support shared the same evidence ID. | Scoped network context dispatched after graph availability. | Graph context establishes no causal linkage | PASS |
| auth | Anchor-backed labels matched. Both workflow and attribution could retain competing support. | Scoped authentication context dispatched after graph availability. | Account attribution remains independent of the fixture review | PASS |
| access | Anchor-backed labels matched. Process-instance reviews retained exact origins. | Scoped access context dispatched after graph availability. | PID alone establishes no process-instance authority | PASS |
| file | Anchor-backed labels matched. Automation and expected writes could retain competing support. | Scoped file context dispatched after graph availability. | No deployment authorization inferred | PASS |
| audit | Anchor-backed labels matched. Opposing directions survived ordering and deduplication. | Scoped audit context dispatched after graph availability. | No maintenance approval inferred | PASS |
| baseline | Authentication anchor supported the first alternative and preserved original opposition. The second review lacked a qualified timely-evidence binding. | Scoped context dispatched. Sampling-window discriminator remained unresolved. | Caller-bound historical reference and unavailable timely-evidence discriminator | PARTIAL |
| behavior | Network anchor supported the first alternative and preserved original opposition. The second review lacked a qualified field-context binding. | Scoped context dispatched. Visibility-change discriminator remained unresolved. | Behavior and detection findings share underlying observations | PARTIAL |
| sequence | Expected degraded. Actual planner withheld execution and no support or contradiction was fabricated. | No discriminating plan. Zero dispatches with either source configuration. | Related-entity scope remains unresolved under the existing planner | PARTIAL |
| intel | DNS anchor supported the application alternative and preserved reviewed opposition. Intelligence freshness review could not bind to a qualifying observational origin. | Indexed prerequisite and pinned intelligence path dispatched when available. | Intelligence match and generation metadata establish no actor intent | PARTIAL |
| proactive | Anchor-backed labels matched. Original opposition and plausible alternatives coexisted. | Authorized scoped authentication context dispatched. The unavailable source leg issued no queries. | A proactive request confers no additional scope | PASS |

A PASS applies to the tested supported comparison and follow-up contract. Independent real-world adjudication of intent or authority remains outside the fixture. Positive follow-up means verified query dispatch, with any collected reference retaining its own snapshot. It does not imply visibility became complete or a proposition was resolved.

## Phase 17.2 boundary witnesses

| Profile | New evidence witness | Actual comparison | Remaining dependency | Verdict |
| --- | --- | --- | --- | --- |
| sequence | Replay establishes an ordered process association with verified evidence IDs, scope digest and time basis. Other process, boot, time order or missing stage fails the chain. | Zero dispatched steps and DEGRADED_CONTEXT. | Grant-bound resolution of the related entity into a scoped, reviewable receipt. | PARTIAL |
| baseline | Real promoted cohorts, stale and insufficient history, invalid period membership, and a fixed current sample tested against different reference cohorts. | The actual deviation anchor remains observed. Timing reviews lack an independently bound historical window. Caller-bound statistics remain explicit. | Qualified reference-window provenance and comparable sampling evidence. | PARTIAL |
| behavior | A graph-only reference fails the spool join. Restoring the exact observation clears the local discrepancy. Missing source, interrupted reader and STRICT fixtures preserve their boundaries. | The comparison preserves diagnostics and returns DEGRADED_CONTEXT without either reviewed direction. | Phase 18 capture, coverage and continuity evidence across observation periods. | PARTIAL |
| intel | Current, expired-at-evaluation, revoked, conflicting, unverified and unknown outcomes have explicit local witnesses. Pinned history remains deterministic after revocation. | DNS and snapshot references remain visible. Both directions of the freshness review remain ineligible. | Shareable lifecycle provenance binding a specific source assertion and revision to observation and evaluation times. | PARTIAL |

The other profile rows and supported follow-up verdict remain as previously qualified. [Phase 17.2 finalization](PHASE_17_FINALIZATION.md)

## Phase 17.3 bridge

| Profile | Qualified bridge result | Remaining comparative limit | Verdict |
| --- | --- | --- | --- |
| sequence | Verified support for the ordered relationship on the actual retained stages. Stale, unauthorized and fabricated references yielded no proof. | Existing coincidence and automation explanations still lack reviewed discriminators beyond temporal association. Contradictory and mixed sequence reviews are unqualified. | PARTIAL |
| baseline | Independently attested reference windows and retained counts supported or contradicted sampling sensitivity in separate local fixtures. | Direction is qualified for the selected cohorts. Cross-cohort mixed comparative review remains unqualified. | PARTIAL |
| behavior | Attested interruption supported local coverage change. Stable windows contradicted it, and unknown windows remained degraded. | Phase 18 must supply independently verified capture-health and completeness intervals for actual longitudinal operation. Standalone observations cannot produce those intervals. | PARTIAL |
| intel | Actual pinned and live shareable revisions supported or contradicted a lifecycle limitation for one observed DNS anchor. | Mixed multi-lineage bridge qualification remains open. Intent and the broader infrastructure explanation require separate review. | PARTIAL |

The supported follow-up verdict is unchanged. The bridge exposes narrowly qualified propositions and leaves the original alternative verdicts as independently reviewed outcomes. [Evidence Qualification v1](EVIDENCE_QUALIFICATION_CONTRACT.md) · [Phase 17.3 report](PHASE_17_3_REPORT.md)

## Phase 17.4 comparative dependency resolution

| Profile | New qualification | Residual acceptance |
| --- | --- | --- |
| sequence | A genuine different-process observation substituted for an original stage produced insufficient evidence. Real original stages still replay the ordered relationship. | Causal contradiction needs an independent authorized observation of the broader explanation. Sequence order alone cannot supply the review. |
| baseline | A single retained observation window compared against three distinct reviewed cohorts produced mixed evidence. The proof retains each cohort's window handles, revision and result. | Broader historical explanations remain subject to independently attested comparability and the existing reviewed evidence boundary. |
| behavior | Existing source contracts were checked for attributable closed intervals. Sensor visibility stays unknown and possible gaps remain open. | A separately authorized Phase 18 capture interval and continuity producer is required before operational requalification. |
| intel | Two reviewed source lineages preserved expired and active states across pinned and live generations on the same real DNS observation. The result was mixed. | Lifecycle evidence remains distinct from intent or a shared-infrastructure verdict. |

The approved roadmap remains unchanged. [Phase 17.4 dependency resolution](PHASE_17_DEPENDENCY_RESOLUTION.md)
