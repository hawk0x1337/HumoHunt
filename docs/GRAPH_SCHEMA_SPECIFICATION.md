# Graph schema and physical storage

The public graph contract remains v1. Physical SQLite storage is v2 with the same application ID and a new user version. Open requires the original tenant and admission limits. Unknown formats and mismatched bindings fail closed. A v1 file requires explicit copy migration before opening with the current writer. Preserve the old graph until migration is verified. [Migration procedure](GRAPH_STORAGE_PROFILING.md)

| Node kinds | Identity |
|---|---|
| Tenant, asset, boot | Authority-scoped tuple |
| Process | Tenant, asset, boot and verified GUID representation |
| Account | Tenant, authority and SID |
| Destination | Tenant, asset, protocol, canonical address and port. An endpoint observation category with no device identity |
| File observation, DNS observation | One node per evidence ID and kind |
| Evidence | Existing Evidence v1 ID, preserved as the node's reference |
| Detection, behavior, correlation | Existing finding reference, separated by kind and tenant |
| Historical assessment | Graph v1 digest of tenant, asset, evidence anchor and supplied assessment |

Identifiers are deterministic digests with a tenant and kind domain. File paths, DNS names, IP addresses, SIDs and process GUIDs do not appear as plaintext graph attributes. Observed identity still depends on the authenticity of the input and its supplied scope. Digests and graph structures can reveal membership and linkage to a party with access and candidate inputs. Keep the database and exports inside the evidence access boundary.
