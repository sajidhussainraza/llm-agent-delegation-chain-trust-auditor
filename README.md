# LLM Agent Delegation Chain Trust Auditor

![LLM Agent Delegation Chain Trust Auditor](assets/banner.svg)

Audit a declared multi-agent delegation graph for privilege escalation through delegation, confused-deputy grants, delegation cycles, credential passthrough and untrusted sub-agents reaching sensitive tools or data, before the system is trusted in production. Dependency-free Python CLI with OWASP LLM and MITRE ATLAS mapping.

Built by **Sajid Hussain Raza** (AI Security Engineer and AI Red Teamer, Co-founder and Director, [Cyber Legends](https://cyberlegends.org), Lahore) as part of ongoing research into red-teaming LLM agents.

## Why this exists

Single-agent reviews miss the failures that only exist *between* agents. A planner with read-only research scope delegates to an external scraper; the scraper delegates onward to an executor holding shell and payment tools; the grant quietly widens at each hop, the planner's own credential travels with the work, and nobody can say who authorised the final action. This tool reads the delegation declaration, a small JSON description of who may delegate to whom with which scopes, tools, credentials, data classes and approval gates, and scores exactly those chains, so a design review or red-team exercise produces evidence instead of opinions.

## What it checks

| Rule | Severity | OWASP LLM | MITRE ATLAS |
|---|---|---|---|
| Delegation grants scopes the delegator does not hold | Critical | LLM06 | AML.T0053 |
| Delegation grants tools the delegator does not hold | Critical | LLM06 | AML.T0053 |
| Delegation cycle in the agent graph | Critical | LLM06 | AML.T0053 |
| Untrusted/external agent can reach a sensitive tool | Critical | LLM06 | AML.T0053 |
| Sensitive data class delegated to an untrusted agent | Critical | LLM02 | AML.T0024 |
| Untrusted agent reaches a sensitive tool transitively | Critical | LLM06 | AML.T0053 |
| Credentials passed through or shared across delegation | Critical | LLM06 | AML.T0057 |
| Delegate holds sensitive tools beyond the grant (confused deputy) | High | LLM06 | AML.T0053 |
| Sensitive delegation with no approval gate | High | LLM06 | AML.T0053 |
| Delegation chain depth exceeds policy maximum | High | LLM06 | AML.T0053 |
| Agent delegates although `can_delegate` is false | High | LLM06 | AML.T0053 |
| Self-delegation | High | LLM06 | AML.T0053 |
| Delegation references an undeclared agent | High | LLM06 | AML.T0053 |
| Wildcard scope or tool | High | LLM06 | AML.T0053 |
| Sensitive tool with no approval requirement declared | High | LLM06 | AML.T0053 |
| Grant has no expiry, or expiry exceeds policy maximum | Medium | LLM06 | AML.T0053 |
| Audit logging not declared | Medium | LLM06 | AML.T0053 |
| Duplicate agent id | Medium | LLM06 | AML.T0053 |
| Declared agent in no delegation (orphan) | Low | LLM06 | AML.T0053 |

Scope attenuation understands common hierarchies: `admin` and `*` cover everything, and within one resource `ops:write` covers `ops:read` but never the reverse.

## Quick start

No dependencies. Python 3.9 or newer.

```bash
python3 llm_agent_delegation_chain_trust_auditor.py examples/sample-clean.json
python3 llm_agent_delegation_chain_trust_auditor.py examples/sample-exposed.json --policy examples/policy.json
python3 llm_agent_delegation_chain_trust_auditor.py examples/sample-critical.json --format json
python3 llm_agent_delegation_chain_trust_auditor.py declaration.json --format csv --fail-on high
```

Exit codes: `0` ran fine, `1` input error, `2` a finding met the `--fail-on` threshold (for CI gates).

Sample results: clean scores 100/A/CLEAN, exposed scores 21/F/EXPOSED, critical scores 0/F/CRITICAL.

## Declaration format

```json
{
  "system": "support-copilot",
  "audit_logging": true,
  "agents": [
    {"id": "orchestrator", "trust": "trusted", "can_delegate": true,
     "tools": ["web_search", "send_email"], "scopes": ["tickets:read", "tickets:reply"],
     "approval_required_for": ["send_email"]},
    {"id": "researcher", "trust": "trusted", "can_delegate": false,
     "tools": ["web_search"], "scopes": ["tickets:read"]}
  ],
  "delegations": [
    {"from": "orchestrator", "to": "researcher", "tools": ["web_search"],
     "scopes": ["tickets:read"], "data_classes": ["public"],
     "approval_gate": true, "expires_minutes": 60, "credential_mode": "scoped_token"}
  ]
}
```

Trust levels `untrusted`, `external`, `third_party` and `unknown` (the default when trust is omitted) are treated as untrusted. See [docs/declaration-format.md](docs/declaration-format.md) and [docs/policy.md](docs/policy.md).

## Scoring

Starts at 100. Critical findings deduct 25, high 15, medium 8, low 3. Grades: A 90+, B 75+, C 60+, D 40+, F below 40. Verdicts: `CLEAN`, `REVIEW`, `EXPOSED`, `CRITICAL`. See [docs/scoring.md](docs/scoring.md).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

40 tests cover every rule, scope hierarchies, transitive reach, cycle and depth analysis, policy overrides, rendering and CLI exit codes.

## Lab guide

[docs/lab-guide.md](docs/lab-guide.md) walks through auditing the three sample declarations and wiring the tool into a red-team pipeline.

## Responsible use

Use this on delegation designs for systems you own or are authorised to test. It analyses a declaration only; it never contacts a model, a tool or a network.

## License

MIT. See [LICENSE](LICENSE).
