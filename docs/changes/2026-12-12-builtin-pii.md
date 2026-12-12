Owners: core-engineer, detector-engineer, qa

Add opt-in `--pii-engine=builtin` for offline mixed Japanese/English PII checks in the standard Go binary. Reuse `PIIAnonymize` with per-scan engine selection, fully masked displays, byte-accurate repeated matches, bounded reader windows, and PII-specific SARIF metadata. Keep PII scanning off by default and retain the existing optional engines.
