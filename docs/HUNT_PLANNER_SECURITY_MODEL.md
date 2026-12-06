# Hunt planner security model

The independent authorization boundary supplies a trusted grant revision, tenant, asset and optional boot, target hypothesis ID, profile, allowed requirements, observation window, active grant interval and any verified retained evidence bindings. The planner resolves the trusted authority separately from the hypothesis and checks the opaque scope digest. Boot-scoped authorization produces a boot query even when Hypothesis v1 supplied an asset-scoped advisory query. Narrower opaque related entities produce an explicit identity gap. The caller must re-establish authorization and source bindings before every handoff.

Untrusted hypothesis prose and rationale do not enter the plan. Fixed profiles and allowlisted requirements generate the actual Query v1 requests. A hypothesis-supplied request must match the supported advisory shape and cannot widen the plan. Cross-tenant references, out-of-scope windows, unapproved selectors, mismatched evidence bindings and injected dependencies fail closed. Authorization metadata and source views originate from the trusted local integration. A plan hash alone confers no authority.

Missing, restricted, expired or unsupported data remains a gap. No generated query requests a hidden field, raw payload, command execution, arbitrary SQL, unscoped graph traversal, or external service access. The intelligence path expects only the Query v1 shareable attribution projection. Hypothesis evidence IDs remain sensitive and require normal storage and transport controls.

Future executors must independently enforce read-only Query v1, action-level authorization, source snapshot constraints and limits on retained bytes and intermediate results. Structural CLI inspection is separate from authorization revalidation.
