# Intelligence schema v1

Native input is UTF-8 JSON of the form `{"schema_version":1,"objects":[...]}`. Each assertion contains `id`, `kind`, `value`, offset-aware `modified`, and offset-aware `valid_from`. Optional properties are `published`, `valid_until`, `revoked`, `assertion` (context, benign, suspicious), `confidence` (0–100), `handling` (local_only or shareable), and up to 16 typed `references`. Import timestamps are supplied by the caller and stored separately. Unknown native fields and duplicate JSON keys are rejected. The importer accepts up to 2 MiB, 12 nesting levels and 1,024 objects per atomic page.

| Indicator | Normalization and lookup |
|---|---|
| IP | Exact IPv4 or IPv6 in canonical representation. Zone identifiers are rejected. IPv4-mapped IPv6 stays IPv6. |
| CIDR | Canonical network prefix, with no host bits. IPv4 /8–/32 or IPv6 /16–/128. |
| Exact domain | Lowercase ASCII labels with at most one final root dot removed. A-label spellings can be supplied as ASCII. Unicode U-label conversion is unsupported. |
| Subdomain | Strict descendants only, evaluated at label boundaries. |
| URL | Absolute ASCII HTTP(S), exact spelling retained. No userinfo, fragment, or invalid escapes. No URL evidence path is supported by Mapping v3. |
| File hash | Lowercase hex with exact length for SHA-256, SHA-1 or MD5. Equality asserts a match against the supplied fingerprint only. |

Actor, malware, campaign, attack-pattern and external references are bounded typed identifiers. Imported strings are assertions or selectors. The store neither executes content nor dereferences references.

Physical SQLite storage v1 uses a fixed application identifier. External assertions retain their original object IDs with source and version context. Unknown formats fail closed. Rebuild a new file and explicitly switch consumers for policy or physical schema changes. [STIX subset](STIX_SUPPORT_MATRIX.md)
