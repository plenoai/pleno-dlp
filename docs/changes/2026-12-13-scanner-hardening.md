Owners: Scanner maintainers, PII maintainers, telemetry maintainers

Distinguish Japanese and English personal names from department and shared contact labels (closes #1121), refine email and phone detection, and mask PII and sensitive numbers before saving crash reports and builtin feedback. Report truncated stdin scans with a nonzero exit code, filter raw matches from detector metadata, check JWT object syntax offline, and check percent-decoded Unicode text. Tighten inline allowance boundaries, retain native GitHub match positions, and reduce unintended placeholder suppression.
