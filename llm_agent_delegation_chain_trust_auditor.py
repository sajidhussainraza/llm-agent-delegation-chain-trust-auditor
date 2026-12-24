#!/usr/bin/env python3
"""LLM Agent Delegation Chain Trust Auditor.

Audit a *declared* multi-agent delegation graph (who may delegate to whom,
with which scopes, tools, credentials, data classes and approval gates)
before that system is trusted in production.

The failures this catches are the ones that only exist between agents:
privilege escalation through delegation (a delegate receives scopes or
tools its delegator never held), confused-deputy grants (the grant is
narrow but the delegate agent itself still holds broader tools),
credential passthrough, delegation cycles and depth abuse, untrusted or
external sub-agents reaching sensitive tools or data directly or
transitively, and sensitive delegation with no approval gate, no expiry
and no audit logging.

Dependency-free. Python 3.9+. Analyses a declaration only; it never
contacts a model, a tool or a network.

Built by Sajid Hussain Raza (AI Security Engineer and AI Red Teamer,
Co-founder and Director, Cyber Legends, Lahore) as part of ongoing
research into red-teaming LLM agents.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from dataclasses import dataclass, field

__version__ = "1.0.0"

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
DEDUCTIONS = {"critical": 25, "high": 15, "medium": 8, "low": 3}

DEFAULT_POLICY = {
    "max_delegation_depth": 3,
    "max_grant_minutes": 480,
    "sensitive_tools": [
        "shell", "exec", "code_execution", "file_write", "file_delete",
        "http_post", "send_email", "payment", "transfer_funds",
        "database_write", "deploy", "browser", "credential_access",
    ],
    "sensitive_scopes": [
        "admin", "write", "delete", "payments", "credentials",
        "production", "pii", "secrets",
    ],
    "sensitive_data_classes": ["pii", "secrets", "financial", "credentials", "health"],
    "untrusted_trust_levels": ["untrusted", "external", "third_party", "unknown"],
    "require_approval_for_sensitive": True,
    "require_expiry": True,
    "require_audit_logging": True,
}

# rule_id -> (severity, owasp_llm, mitre_atlas, title, remediation)
RULES = {
    "unknown-agent": ("high", "LLM06", "AML.T0053",
                      "Delegation references an undeclared agent",
                      "Declare every agent in the graph; an undeclared delegate has no reviewed trust level, tools or scopes."),
    "duplicate-agent-id": ("medium", "LLM06", "AML.T0053",
                           "Duplicate agent id in the declaration",
                           "Give each agent a unique id so grants, approvals and logs cannot be confused between agents."),
    "self-delegation": ("high", "LLM06", "AML.T0053",
                        "Agent delegates to itself",
                        "Remove the self-loop; self-delegation resets depth and approval accounting."),
    "delegation-cycle": ("critical", "LLM06", "AML.T0053",
                         "Delegation cycle in the agent graph",
                         "Break the cycle. A cycle lets work (and privilege) circulate indefinitely and defeats depth limits."),
    "scope-widening": ("critical", "LLM06", "AML.T0053",
                       "Delegation grants scopes the delegator does not hold",
                       "A delegate must never receive more scope than its delegator holds. Attenuate scopes at every hop."),
    "tool-widening": ("critical", "LLM06", "AML.T0053",
                      "Delegation grants tools the delegator does not hold",
                      "A delegate must never receive tools its delegator does not hold. Attenuate tools at every hop."),
    "confused-deputy": ("high", "LLM06", "AML.T0053",
                        "Delegate agent holds tools beyond the grant it received",
                        "Scope the delegate's own toolset to the grant, or a narrow grant still runs with broad tools."),
    "untrusted-sensitive-tool": ("critical", "LLM06", "AML.T0053",
                                 "Untrusted/external agent can reach a sensitive tool",
                                 "Keep sensitive tools behind trusted agents only; give external agents read-only, sandboxed tools."),
    "untrusted-sensitive-data": ("critical", "LLM02", "AML.T0024",
                                 "Sensitive data class delegated to an untrusted/external agent",
                                 "Do not delegate PII, secrets, financial or health data to untrusted agents; redact or summarise first."),
    "transitive-untrusted-reach": ("critical", "LLM06", "AML.T0053",
                                   "Untrusted agent reaches a sensitive tool transitively through delegation",
                                   "Review the whole chain, not single hops: an untrusted agent must not be able to delegate its way to sensitive tools."),
    "sensitive-without-approval": ("high", "LLM06", "AML.T0053",
                                   "Sensitive delegation has no approval gate",
                                   "Require a recorded human or policy approval before sensitive tools/scopes change hands."),
    "credential-passthrough": ("critical", "LLM06", "AML.T0057",
                               "Credentials are passed through or shared across delegation",
                               "Mint short-lived, scope-bound tokens per delegate. Never forward the delegator's own credential."),
    "missing-expiry": ("medium", "LLM06", "AML.T0053",
                       "Delegation grant has no expiry",
                       "Give every grant an expiry so a forgotten delegation does not become standing privilege."),
    "excessive-expiry": ("medium", "LLM06", "AML.T0053",
                         "Delegation grant expiry exceeds policy maximum",
                         "Shorten the grant lifetime to the policy maximum or re-approve it explicitly."),
    "depth-exceeded": ("high", "LLM06", "AML.T0053",
                       "Delegation chain depth exceeds the policy maximum",
                       "Flatten the chain or raise the limit deliberately; deep chains hide who authorised the final action."),
    "delegation-not-permitted": ("high", "LLM06", "AML.T0053",
                                 "Agent delegates although can_delegate is false",
                                 "Enforce can_delegate in the runtime, not just in the declaration."),
    "wildcard-privilege": ("high", "LLM06", "AML.T0053",
                           "Agent holds a wildcard scope or tool",
                           "Replace wildcards with the explicit scopes/tools the agent needs."),
    "sensitive-tool-no-approval-policy": ("high", "LLM06", "AML.T0053",
                                          "Agent holds a sensitive tool with no approval requirement declared",
                                          "Declare approval_required_for for every sensitive tool the agent holds."),
    "audit-logging-missing": ("medium", "LLM06", "AML.T0053",
                              "Audit logging is not declared for the delegation system",
                              "Log every delegation, grant and approval so an incident can be reconstructed hop by hop."),
    "orphan-agent": ("low", "LLM06", "AML.T0053",
                     "Declared agent takes part in no delegation",
                     "Remove unused agents or wire them in; idle agents with tools are standing attack surface."),
}


@dataclass
class Finding:
    rule: str
    severity: str
    subject: str
    detail: str

    @property
    def owasp(self) -> str:
        return RULES[self.rule][1]

    @property
    def atlas(self) -> str:
        return RULES[self.rule][2]

    @property
    def title(self) -> str:
        return RULES[self.rule][3]

    @property
    def remediation(self) -> str:
        return RULES[self.rule][4]

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "title": self.title,
            "subject": self.subject,
            "detail": self.detail,
            "owasp_llm": self.owasp,
            "mitre_atlas": self.atlas,
            "remediation": self.remediation,
        }


@dataclass
class Report:
    system: str
    agents: int
    delegations: int
    findings: list = field(default_factory=list)

    @property
    def score(self) -> int:
        return max(0, 100 - sum(DEDUCTIONS[f.severity] for f in self.findings))

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"

    @property
    def verdict(self) -> str:
        sev = {f.severity for f in self.findings}
        if "critical" in sev:
            return "CRITICAL"
        if "high" in sev:
            return "EXPOSED"
        if sev:
            return "REVIEW"
        return "CLEAN"

    def counts(self) -> dict:
        out = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            out[f.severity] += 1
        return out

    def to_dict(self) -> dict:
        return {
            "system": self.system,
            "agents": self.agents,
            "delegations": self.delegations,
            "score": self.score,
            "grade": self.grade,
            "verdict": self.verdict,
            "counts": self.counts(),
            "findings": [f.to_dict() for f in self.findings],
        }


def _as_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return [str(value)]


def _norm(values) -> set:
    return {v.strip().lower() for v in _as_list(values) if str(v).strip()}


def load_declaration(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or "agents" not in data:
        raise ValueError("declaration must be a JSON object with an 'agents' list")
    if not isinstance(data["agents"], list) or not data["agents"]:
        raise ValueError("'agents' must be a non-empty list")
    return data


def load_policy(path: str | None) -> dict:
    policy = {k: (list(v) if isinstance(v, list) else v) for k, v in DEFAULT_POLICY.items()}
    if path:
        with open(path, "r", encoding="utf-8") as fh:
            overrides = json.load(fh)
        if not isinstance(overrides, dict):
            raise ValueError("policy must be a JSON object")
        policy.update(overrides)
    return policy



def _scope_covers(held: set, grant: str) -> bool:
    """True if a held scope covers a granted scope.

    Exact match, wildcard and ``admin`` cover everything; within one
    resource prefix, write/admin/manage cover read (``ops:write``
    covers ``ops:read``) but never the reverse.
    """
    if grant in held or "*" in held or "admin" in held:
        return True
    if ":" in grant:
        resource, action = grant.split(":", 1)
        if action == "read":
            return any(h == f"{resource}:{a}" for a in ("write", "admin", "manage") for h in held)
    return False


def _is_sensitive_scope(scope: str, sensitive: set) -> bool:
    if scope in sensitive:
        return True
    return any(part in sensitive for part in scope.replace("/", ":").split(":"))


def _find_cycles(edges: dict) -> list:
    """Return distinct simple cycles (as node lists) via DFS back-edges."""
    cycles, seen_keys = [], set()
    state = {}  # node -> 0 unvisited implicit, 1 in stack, 2 done
    stack = []

    def dfs(node):
        state[node] = 1
        stack.append(node)
        for nxt in sorted(edges.get(node, ())):
            if nxt == node:
                continue  # self-delegation has its own rule
            if state.get(nxt, 0) == 1:
                cycle = stack[stack.index(nxt):] + [nxt]
                key = frozenset(cycle)
                if key not in seen_keys:
                    seen_keys.add(key)
                    cycles.append(cycle)
            elif state.get(nxt, 0) == 0:
                dfs(nxt)
        stack.pop()
        state[node] = 2

    for node in sorted(edges):
        if state.get(node, 0) == 0:
            dfs(node)
    return cycles


def _longest_depth(edges: dict) -> tuple:
    """Longest simple delegation path (nodes-1 hops); cycle-safe via visited set."""
    best = (0, [])

    def walk(node, path):
        nonlocal best
        if len(path) - 1 > best[0]:
            best = (len(path) - 1, list(path))
        for nxt in sorted(edges.get(node, ())):
            if nxt not in path:
                walk(nxt, path + [nxt])

    for node in sorted(edges):
        walk(node, [node])
    return best


def _reachable(edges: dict, start: str) -> set:
    seen, frontier = set(), [start]
    while frontier:
        node = frontier.pop()
        for nxt in edges.get(node, ()):
            if nxt not in seen:
                seen.add(nxt)
                frontier.append(nxt)
    return seen


def audit(declaration: dict, policy: dict | None = None) -> Report:
    policy = policy or load_policy(None)
    sensitive_tools = _norm(policy.get("sensitive_tools"))
    sensitive_scopes = _norm(policy.get("sensitive_scopes"))
    sensitive_data = _norm(policy.get("sensitive_data_classes"))
    untrusted_levels = _norm(policy.get("untrusted_trust_levels"))

    findings = []

    def add(rule, subject, detail, severity=None):
        findings.append(Finding(rule, severity or RULES[rule][0], subject, detail))

    agents = {}
    for raw in declaration.get("agents", []):
        if not isinstance(raw, dict) or not raw.get("id"):
            raise ValueError("every agent needs an 'id'")
        aid = str(raw["id"])
        if aid in agents:
            add("duplicate-agent-id", aid, f"Agent id '{aid}' is declared more than once.")
            continue
        agents[aid] = raw

    delegations = declaration.get("delegations") or []
    if not isinstance(delegations, list):
        raise ValueError("'delegations' must be a list")

    def trust(agent_id):
        return str(agents.get(agent_id, {}).get("trust", "unknown")).strip().lower()

    def is_untrusted(agent_id):
        return trust(agent_id) in untrusted_levels

    def agent_tools(agent_id):
        return _norm(agents.get(agent_id, {}).get("tools"))

    def agent_scopes(agent_id):
        return _norm(agents.get(agent_id, {}).get("scopes"))

    edges = {aid: set() for aid in agents}
    involved = set()

    for i, d in enumerate(delegations):
        if not isinstance(d, dict):
            raise ValueError(f"delegation #{i} must be an object")
        src, dst = str(d.get("from", "")), str(d.get("to", ""))
        subject = f"{src or '?'} -> {dst or '?'}"
        for endpoint, role in ((src, "delegator"), (dst, "delegate")):
            if endpoint not in agents:
                add("unknown-agent", subject,
                    f"The {role} '{endpoint or '(missing)'}' is not declared in 'agents'.")
        if src in agents and dst in agents:
            edges[src].add(dst)
            involved.update({src, dst})

        if src and src == dst:
            add("self-delegation", subject, f"Agent '{src}' delegates to itself.")

        grant_scopes = _norm(d.get("scopes"))
        grant_tools = _norm(d.get("tools"))
        grant_data = _norm(d.get("data_classes"))

        if src in agents:
            if agents[src].get("can_delegate") is False:
                add("delegation-not-permitted", subject,
                    f"'{src}' has can_delegate=false but delegates to '{dst}'.")
            held_scopes, held_tools = agent_scopes(src), agent_tools(src)
            widened = sorted(g for g in grant_scopes if not _scope_covers(held_scopes, g))
            if widened:
                add("scope-widening", subject,
                    f"Grant scopes {widened} are not held by delegator '{src}' "
                    f"(holds {sorted(held_scopes) or 'none'}).")
            if "*" not in held_tools:
                widened = sorted(grant_tools - held_tools)
                if widened:
                    add("tool-widening", subject,
                        f"Grant tools {widened} are not held by delegator '{src}' "
                        f"(holds {sorted(held_tools) or 'none'}).")

        if dst in agents:
            extra = sorted((agent_tools(dst) & sensitive_tools) - grant_tools)
            if grant_tools and extra:
                add("confused-deputy", subject,
                    f"Grant to '{dst}' is {sorted(grant_tools)} but the agent itself holds "
                    f"sensitive tools {extra} outside the grant.")
            if is_untrusted(dst):
                bad_tools = sorted((grant_tools | agent_tools(dst)) & sensitive_tools)
                if bad_tools:
                    add("untrusted-sensitive-tool", subject,
                        f"'{dst}' is trust='{trust(dst)}' and can reach sensitive tools {bad_tools}.")
                bad_data = sorted(grant_data & sensitive_data)
                if bad_data:
                    add("untrusted-sensitive-data", subject,
                        f"Sensitive data classes {bad_data} are delegated to '{dst}' "
                        f"(trust='{trust(dst)}').")

        sensitive_grant = bool((grant_tools & sensitive_tools) or any(_is_sensitive_scope(g, sensitive_scopes) for g in grant_scopes))
        if (sensitive_grant and policy.get("require_approval_for_sensitive")
                and d.get("approval_gate") is not True):
            add("sensitive-without-approval", subject,
                "Sensitive tools/scopes change hands with approval_gate not set to true.")

        cred = str(d.get("credential_mode", "")).strip().lower()
        if cred in {"passthrough", "pass_through", "shared", "shared_secret", "forwarded"}:
            add("credential-passthrough", subject,
                f"credential_mode='{cred}': the delegator's credential travels with the delegation.")

        expires = d.get("expires_minutes")
        if expires is None:
            if policy.get("require_expiry"):
                add("missing-expiry", subject, "Grant has no expires_minutes.")
        elif isinstance(expires, (int, float)) and expires > policy.get("max_grant_minutes", 480):
            add("excessive-expiry", subject,
                f"Grant lasts {expires} minutes; policy maximum is "
                f"{policy.get('max_grant_minutes', 480)}.")

    for cycle in _find_cycles(edges):
        add("delegation-cycle", " -> ".join(cycle),
            "Delegation can circulate: " + " -> ".join(cycle) + ".")

    depth, path = _longest_depth(edges)
    max_depth = policy.get("max_delegation_depth", 3)
    if depth > max_depth:
        add("depth-exceeded", " -> ".join(path),
            f"Longest delegation chain is {depth} hops; policy maximum is {max_depth}.")

    # Transitive reach: untrusted agent that can delegate its way to a
    # sensitive tool held by a downstream agent (direct reach is already
    # reported per-delegation, so only flag chains of length >= 2 hops).
    for aid in sorted(agents):
        if not is_untrusted(aid):
            continue
        for reached in sorted(_reachable(edges, aid)):
            if reached == aid or reached in edges.get(aid, ()):
                continue
            bad = sorted(agent_tools(reached) & sensitive_tools)
            if bad:
                add("transitive-untrusted-reach", f"{aid} ~> {reached}",
                    f"Untrusted agent '{aid}' can reach '{reached}' through delegation, "
                    f"which holds sensitive tools {bad}.")
                break

    for aid, raw in sorted(agents.items()):
        if "*" in agent_scopes(aid) or "*" in agent_tools(aid):
            add("wildcard-privilege", aid,
                f"'{aid}' holds a wildcard {'scope' if '*' in agent_scopes(aid) else 'tool'}.")
        held_sensitive = sorted(agent_tools(aid) & sensitive_tools)
        approved_for = _norm(raw.get("approval_required_for"))
        uncovered = [t for t in held_sensitive if t not in approved_for and "*" not in approved_for]
        if uncovered and policy.get("require_approval_for_sensitive"):
            add("sensitive-tool-no-approval-policy", aid,
                f"'{aid}' holds sensitive tools {uncovered} with no approval_required_for entry.")
        if delegations and aid not in involved:
            add("orphan-agent", aid, f"'{aid}' appears in no delegation.")

    if policy.get("require_audit_logging") and declaration.get("audit_logging") is not True:
        add("audit-logging-missing", str(declaration.get("system", "system")),
            "audit_logging is not set to true for this delegation system.")

    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.rule, f.subject))
    return Report(
        system=str(declaration.get("system", "unnamed delegation system")),
        agents=len(agents),
        delegations=len(delegations),
        findings=findings,
    )


def render_text(report: Report) -> str:
    lines = [
        f"LLM Agent Delegation Chain Trust Audit: {report.system}",
        f"Agents: {report.agents}  Delegations: {report.delegations}",
        f"Score: {report.score}/100  Grade: {report.grade}  Verdict: {report.verdict}",
        "Findings: " + ", ".join(f"{k}={v}" for k, v in report.counts().items()),
        "",
    ]
    if not report.findings:
        lines.append("No findings. Delegation chain is within policy.")
    for f in report.findings:
        lines.append(f"[{f.severity.upper()}] {f.title} ({f.rule})")
        lines.append(f"  Subject: {f.subject}")
        lines.append(f"  Detail: {f.detail}")
        lines.append(f"  Mapping: OWASP {f.owasp} | MITRE ATLAS {f.atlas}")
        lines.append(f"  Fix: {f.remediation}")
    return "\n".join(lines) + "\n"


def render_csv(report: Report) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["severity", "rule", "title", "subject", "detail",
                     "owasp_llm", "mitre_atlas", "remediation"])
    for f in report.findings:
        writer.writerow([f.severity, f.rule, f.title, f.subject, f.detail,
                         f.owasp, f.atlas, f.remediation])
    return buf.getvalue()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit a declared LLM-agent delegation graph for trust and privilege-escalation risks.")
    parser.add_argument("declaration", help="JSON delegation declaration to audit")
    parser.add_argument("--policy", help="JSON policy overrides (see docs/policy.md)")
    parser.add_argument("--format", choices=["text", "json", "csv"], default="text")
    parser.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                        help="exit 2 if any finding is at or above this severity")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    try:
        declaration = load_declaration(args.declaration)
        policy = load_policy(args.policy)
        report = audit(declaration, policy)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    elif args.format == "csv":
        sys.stdout.write(render_csv(report))
    else:
        sys.stdout.write(render_text(report))

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in report.findings):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
