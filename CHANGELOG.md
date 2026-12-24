# Changelog

## v1.0.0 - 2026-12-24
- First release. Audits a declared multi-agent delegation graph with 19 rules:
  scope/tool widening, confused-deputy grants, delegation cycles, depth abuse,
  credential passthrough, untrusted delegates reaching sensitive tools or data
  directly or transitively, missing approval gates, expiry and audit logging.
- Text, JSON and CSV reports, 0-100 score with A-F grade, `--fail-on` CI gate.
- 40 unit tests, three sample declarations (clean / exposed / critical).
