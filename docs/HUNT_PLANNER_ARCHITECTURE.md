# Hunt planner architecture

The optional `humohunt.hunt_planner` module takes a Hypothesis v1 record, an independent authorization grant, Hunting Query v1 capabilities and optional trusted source views. `analysis` resolves the grant scope, checks the hypothesis envelope, evaluates evidence requirements and distinguishes unsupported and unavailable sources. `engine` generates canonical candidates, chooses bounded steps and binds source conditions. `validation` checks the dependency DAG, aggregate reservations and result shape. The module emits an immutable Hunt Plan v1 and does not execute it.

The supported execution paths are boot- or asset-scoped evidence context through graph and spool, a standalone indexed freshness check for an authorized retained evidence ID, and a compound intelligence review on an independently authorized evidence ID. An opaque related entity digest cannot be translated safely into a Query v1 account or process selector, so those searches require later qualified resolution. The planner never falls back from a missing graph path to a tenant-wide sequence scan.

Hunt Plan v1 is an optional offline consumer contract. It adds no worker process, database writes, network calls, external AI, or native collector dependencies. Existing evidence, graph and sensor behavior stays independent of planning. [Plan format and handoff](HUNT_PLAN_SPECIFICATION.md)

