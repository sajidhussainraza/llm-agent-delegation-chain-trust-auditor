# Lab guide

A 20-minute hands-on pass over the three sample declarations.

## 1. Clean baseline

```bash
python3 llm_agent_delegation_chain_trust_auditor.py examples/sample-clean.json
```

Expect 100/A/CLEAN. Note why: grants attenuate at every hop, the sensitive
`send_email` tool stays with the orchestrator behind an approval
requirement, grants expire, credentials are scoped tokens, audit logging
is on.

## 2. Exposed operations assistant

```bash
python3 llm_agent_delegation_chain_trust_auditor.py examples/sample-exposed.json --policy examples/policy.json
```

Expect an EXPOSED verdict. Find the confused-deputy finding: the grant says
`shell`, but the fixer agent itself also holds `database_write` and
`deploy`. Fix the declaration (narrow the fixer's tools, add approval
requirements, an approval gate, an expiry, audit logging) until it scores
CLEAN. That edit loop is the design review this tool is built for.

## 3. Critical autonomous agent

```bash
python3 llm_agent_delegation_chain_trust_auditor.py examples/sample-critical.json --format json
```

Expect 0/F/CRITICAL. Trace each critical finding back to one design
decision: the external scraper in the middle of the chain, credential
passthrough, scope and tool widening into the executor, the
executor-to-planner edge that closes a cycle, and sensitive data handed to
an external agent.

## 4. Wire it into a pipeline

```bash
python3 llm_agent_delegation_chain_trust_auditor.py declaration.json --format csv --fail-on high
```

Exit code 2 fails the build on high or critical findings. Keep the
declaration in version control next to the agent code, and update it in
the same pull request whenever a tool, scope or delegation changes, so the
audit always reviews the system you actually run.
