# Detection Rule Specification

Rules use JSON schema_version 1 with at most 64 entries and a 256 KiB file limit. Each entry declares its ID, positive integer version, name, description, severity, families, required field list, postfix expression, optional ATT&CK references, provenance and enabled state. ATT&CK reference syntax is validated. The loaded rule author remains responsible for the meaning of a reference.

The fixed registry exposes process_name, command_line, access_mask, destination_port, file_name, status, query_name and log_name. Families are the existing six Sysmon and five Security event codes. The engine admits up to 32 postfix instructions per rule and up to eight separately required fields. Binary instructions pop two operands and unary not pops one. Validation rejects unbalanced expressions, duplicate rule IDs, unknown fields and unsupported operations.

Conditions use eq, ne, exists, contains, prefix, suffix, glob, lt, le, gt, ge and in. Text is case-sensitive and candidate values are limited to 4,096 characters. Glob allows exactly one star between literal prefix and suffix segments. It uses bounded string comparisons and accepts no regular expression syntax. Membership allows up to 16 literal values. No rule-supplied code runs.

The explicit enabled flag controls compilation. Detector.replacement validates the whole candidate before it can be adopted. Content under the same active ID and version cannot change. Enabled state may change at the same version. Keep immutable approved version history outside the runtime. The engine does not persist an approval or rollback registry.
