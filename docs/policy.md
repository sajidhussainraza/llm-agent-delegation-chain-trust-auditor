# Policy

Pass `--policy policy.json` to override any subset of the defaults.
Unspecified keys keep their default values.

| Key | Default | Meaning |
|---|---|---|
| `max_delegation_depth` | `3` | Longest allowed delegation chain, in hops. |
| `max_grant_minutes` | `480` | Longest allowed grant lifetime. |
| `sensitive_tools` | shell, exec, code_execution, file_write, file_delete, http_post, send_email, payment, transfer_funds, database_write, deploy, browser, credential_access | Tools treated as sensitive. |
| `sensitive_scopes` | admin, write, delete, payments, credentials, production, pii, secrets | Scope names (or `resource:action` suffixes) treated as sensitive. |
| `sensitive_data_classes` | pii, secrets, financial, credentials, health | Data classes that must not reach untrusted agents. |
| `untrusted_trust_levels` | untrusted, external, third_party, unknown | Trust values treated as untrusted. |
| `require_approval_for_sensitive` | `true` | Sensitive grants need `approval_gate: true`; sensitive tools need `approval_required_for`. |
| `require_expiry` | `true` | Every grant needs `expires_minutes`. |
| `require_audit_logging` | `true` | Declaration needs `audit_logging: true`. |

See `examples/policy.json` for a stricter two-hop, four-hour policy.
