# STIX 2.1 support matrix

This constrained local importer recognizes STIX 2.1 bundle framing and a finite pattern and relationship subset. Full STIX validation and STIX-to-graph conversion are outside its contract. [OASIS STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html)

| Construct | Treatment |
|---|---|
| Indicator | One bracketed single equality against IPv4, IPv6, domain, URL or a quoted SHA-256, SHA-1 or MD5 file-hash property. Pattern and literal lengths are bounded. |
| Compound operators and pattern extensions | Rejected, including AND, OR, LIKE, MATCHES, ISSUBSET, qualifiers and escaped literals. CIDR and subdomain selectors are available explicitly through native JSON. |
| Actor, campaign, malware, attack pattern | Reference targets only. STIX names, free text and remote URLs are not persisted. |
| Relationship | Non-revoked, untimed `indicates` from an indicator to one supported target present in the same bundle. The original relationship ID is retained. |
| ATT&CK references | A single `mitre-attack` technique ID on an attack-pattern target remains a source assertion. Multiple conflicting technique IDs are rejected. |
| Markings, extensions and defanged data | Rejected. |
| Other objects and patterns | Rejected. Unsupported properties that do not affect the supported interpretation are ignored. No automatic retrieval of linked data. |

The importer applies the same 2 MiB, depth 12, 1,024-object and 16-reference limits as native JSON. Adapter implementations can supply bounded importer pages and cursors through `ImportAdapter`. TAXII pagination/authentication, MISP attribute mapping and OpenCTI object translation are external adapter responsibilities. [OASIS TAXII 2.1](https://docs.oasis-open.org/cti/taxii/v2.1/os/taxii-v2.1-os.html)
