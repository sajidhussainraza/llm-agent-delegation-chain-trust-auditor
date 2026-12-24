# Declaration format

A declaration is one JSON object describing a multi-agent system before it runs.

## Top level

| Field | Required | Meaning |
|---|---|---|
| `system` | no | Human-readable system name used in the report. |
| `audit_logging` | no | `true` if every delegation, grant and approval is logged. |
| `agents` | yes | Non-empty list of agent objects. |
| `delegations` | no | List of delegation (grant) objects. |

## Agent

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Unique agent identifier. |
| `trust` | no | `trusted`, or an untrusted level: `untrusted`, `external`, `third_party`, `unknown`. Omitted trust is treated as `unknown`, which is untrusted. |
| `can_delegate` | no | `false` means the agent must never delegate. |
| `tools` | no | Tools the agent itself holds. |
| `scopes` | no | Scopes the agent itself holds, e.g. `tickets:read`. |
| `approval_required_for` | no | Sensitive tools that need recorded approval before use. |

## Delegation

| Field | Required | Meaning |
|---|---|---|
| `from` / `to` | yes | Delegator and delegate agent ids. Both must be declared. |
| `tools` | no | Tools granted by this delegation. Must be a subset of the delegator's tools. |
| `scopes` | no | Scopes granted. Must be covered by the delegator's scopes (`admin`/`*` cover all; `ops:write` covers `ops:read`). |
| `data_classes` | no | Data classes handed over, e.g. `public`, `internal`, `pii`, `secrets`, `financial`, `health`. |
| `approval_gate` | no | `true` if a human or policy approval is recorded before this grant takes effect. Required for sensitive grants. |
| `expires_minutes` | no | Grant lifetime. Required by default policy; capped by `max_grant_minutes`. |
| `credential_mode` | no | Use `scoped_token`. `passthrough`, `shared`, `shared_secret` and `forwarded` are critical findings. |

The grant is what the delegation *says*; the delegate agent's own `tools`
are what it can actually *do*. When those differ on sensitive tools, the
auditor reports a confused-deputy finding.
